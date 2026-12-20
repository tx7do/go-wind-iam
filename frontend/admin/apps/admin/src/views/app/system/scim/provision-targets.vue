<script lang="ts" setup>
import type { VxeGridProps } from '#/adapter/vxe-table';
import type {
  identityservicev1_OrgUnit as OrgUnit,
  ProvisionTarget,
} from '#/generated/api/admin/service/v1';

import { h, onMounted, reactive, ref } from 'vue';

import { Page } from '@vben/common-ui';
import { LucideSend, LucideTrash2 } from '@vben/icons';
import { $t } from '@vben/locales';

import {
  Alert,
  Button,
  Drawer,
  Form,
  FormItem,
  Input,
  message,
  Select,
  Switch,
  Tag,
  Tooltip,
} from 'ant-design-vue';

import { useVbenVxeGrid } from '#/adapter/vxe-table';
import {
  createProvisionTargetApi,
  deleteProvisionTargetApi,
  fetchListOrgUnits,
  formatPushResult,
  listProvisionTargetsApi,
  PaginationQuery,
  pushAllToTargetApi,
  setProvisionTargetEnabledApi,
} from '#/api';
import TableActions, { type TableAction } from '#/components/TableActions.vue';
import TableAddButton from '#/components/TableAddButton.vue';

defineOptions({ name: 'ScimProvisionTargetManagement' });

const orgUnits = ref<OrgUnit[]>([]);

// ── 新建目标抽屉 ──
const drawerOpen = ref(false);
const creating = ref(false);
const form = reactive({
  baseUrl: '',
  enabled: true,
  name: '',
  orgUnitId: undefined as number | string | undefined,
  token: '',
});

// ── 推送结果展示（全量推送后显示）──
const lastPush = ref<{ message: string; ok: boolean } | null>(null);
/** 全量推送进行中的目标 id（确认键 loading） */
const pushingId = ref<string>('');

/** 展示用时间：proto 时间戳经 protojson 是字符串，空值显示 - */
function fmtTime(v: unknown) {
  if (!v) return '-';
  const d = new Date(String(v));
  if (Number.isNaN(d.getTime())) return String(v);
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

/** 组织单元 id → 名称（推送范围为空表示全租户） */
function orgUnitName(id: string | undefined) {
  if (!id || id === '0') return $t('page.provisionTargets.all');
  const found = orgUnits.value.find((ou) => ou.id === id);
  return found?.name ?? `#${id}`;
}

const gridOptions: VxeGridProps<ProvisionTarget> = {
  toolbarConfig: { custom: true, refresh: true, zoom: true },
  height: 'auto',
  pagerConfig: { enabled: false },
  rowConfig: { isHover: true, keyField: 'id' },
  stripe: true,
  // 全量小列表：整表取回后走 proxy 返回形状，开关/推送/删除后 reload 复用同一链路
  proxyConfig: {
    ajax: {
      query: async () => {
        const items = await listProvisionTargetsApi();
        return { items: items ?? [], total: items?.length ?? 0 };
      },
    },
  },
  columns: [
    { title: $t('page.provisionTargets.name'), field: 'name', width: 150 },
    {
      title: $t('page.provisionTargets.baseUrl'),
      field: 'baseUrl',
      slots: { default: 'baseUrl' },
    },
    {
      title: $t('page.provisionTargets.scope'),
      field: 'orgUnitId',
      width: 160,
      slots: { default: 'orgUnitId' },
    },
    {
      title: $t('page.provisionTargets.enabled'),
      field: 'enabled',
      width: 90,
      slots: { default: 'enabled' },
    },
    {
      title: $t('page.provisionTargets.lastSynced'),
      field: 'lastSyncedAt',
      width: 170,
      slots: { default: 'lastSyncedAt' },
    },
    {
      title: $t('page.provisionTargets.lastError'),
      field: 'lastError',
      width: 200,
      slots: { default: 'lastError' },
    },
    {
      title: $t('ui.table.action'),
      field: 'action',
      width: 190,
      slots: { default: 'action' },
    },
  ],
};

const [Grid, gridApi] = useVbenVxeGrid({ gridOptions });

async function loadOrgUnits() {
  try {
    const resp = await fetchListOrgUnits(
      new PaginationQuery({
        paging: { page: 1, pageSize: 500 },
        formValues: { status: 'ON' },
      }),
    );
    orgUnits.value = resp.items ?? [];
  } catch {
    // 组织单元加载失败不影响目标列表展示
    orgUnits.value = [];
  }
}

onMounted(loadOrgUnits);

function openCreate() {
  form.name = '';
  form.baseUrl = '';
  form.token = '';
  form.enabled = true;
  form.orgUnitId = undefined;
  drawerOpen.value = true;
}

async function onCreate() {
  const name = form.name.trim();
  const baseUrl = form.baseUrl.trim();
  if (!name || !baseUrl) {
    message.warning($t('page.provisionTargets.nameRequired'));
    return;
  }
  if (!/^https?:\/\//i.test(baseUrl)) {
    message.warning($t('page.provisionTargets.urlInvalid'));
    return;
  }
  creating.value = true;
  try {
    await createProvisionTargetApi({
      baseUrl,
      enabled: form.enabled,
      name,
      orgUnitId: form.orgUnitId ? String(form.orgUnitId) : '0',
      token: form.token.trim(),
    });
    message.success($t('page.provisionTargets.created'));
    drawerOpen.value = false;
    await gridApi.reload();
  } finally {
    creating.value = false;
  }
}

async function onToggleEnabled(row: Record<string, any>, checked: boolean) {
  await setProvisionTargetEnabledApi(row.id ?? '', checked);
  message.success(
    checked
      ? $t('page.provisionTargets.enabledMsg')
      : $t('page.provisionTargets.disabledMsg'),
  );
  await gridApi.reload();
}

async function onDelete(row: Record<string, any>) {
  await deleteProvisionTargetApi(row.id ?? '');
  message.success($t('page.provisionTargets.deleted'));
  await gridApi.reload();
}

/** 全量对账推送：把租户下全部用户与组织单元推给该目标 */
async function onPushAll(row: Record<string, any>) {
  const id = row.id ?? '';
  pushingId.value = id;
  lastPush.value = null;
  try {
    const resp = await pushAllToTargetApi(id);
    const ok = Number(resp.failed ?? 0) === 0;
    const text = formatPushResult(
      resp,
      (key: string, params?: Record<string, any>) =>
        $t(key, params as never) as string,
    );
    lastPush.value = {
      message: $t('page.provisionTargets.pushTargetPrefix', {
        name: row.name,
        text,
      }),
      ok,
    };
    if (ok) {
      message.success(`${$t('page.provisionTargets.pushDone')}：${text}`);
    } else {
      message.warning(`${$t('page.provisionTargets.pushPartial')}：${text}`);
    }
    await gridApi.reload();
  } finally {
    pushingId.value = '';
  }
}

/* 操作列描述符：全量推送确认键带请求 loading（pushingId 驱动重渲染）、删除 Popconfirm 确认 */
function buildRowActions(row: Record<string, any>): TableAction[] {
  return [
    {
      key: 'pushAll',
      label: $t('page.provisionTargets.pushAll'),
      icon: h(LucideSend),
      confirm: {
        title: $t('page.provisionTargets.pushConfirm'),
        okLoading: pushingId.value === row.id,
      },
      onClick: onPushAll,
    },
    {
      key: 'delete',
      label: $t('common.delete'),
      icon: h(LucideTrash2),
      danger: true,
      confirm: { title: $t('page.provisionTargets.deleteConfirm') },
      onClick: onDelete,
    },
  ];
}
</script>

<template>
  <Page :title="$t('page.provisionTargets.moduleName')" auto-content-height>
    <div class="flex h-full min-h-0 flex-col gap-3">
      <p class="text-muted-foreground text-sm">
        {{ $t('page.provisionTargets.description') }}
      </p>

      <Alert
        v-if="lastPush"
        class="mb-3"
        :show-icon="true"
        :type="lastPush.ok ? 'success' : 'warning'"
        closable
        :message="lastPush.message"
        @close="lastPush = null"
      />

      <div class="min-h-0 flex-1">
      <Grid>
        <template #toolbar-tools>
          <TableAddButton
            :text="$t('page.provisionTargets.add')"
            @click="openCreate"
          />
        </template>
        <template #baseUrl="{ row }">
          <code class="font-mono text-xs">{{ row.baseUrl }}</code>
        </template>
        <template #orgUnitId="{ row }">
          {{ orgUnitName(row.orgUnitId) }}
        </template>
        <template #enabled="{ row }">
          <Switch
            :checked="row.enabled"
            @change="(v: any) => onToggleEnabled(row, Boolean(v))"
          />
        </template>
        <template #lastSyncedAt="{ row }">
          {{ fmtTime(row.lastSyncedAt) }}
        </template>
        <template #lastError="{ row }">
          <Tooltip v-if="row.lastError" :title="row.lastError">
            <Tag color="red" class="max-w-full truncate">
              {{ row.lastError }}
            </Tag>
          </Tooltip>
          <span v-else class="text-muted-foreground">-</span>
        </template>
        <template #action="{ row }">
          <TableActions :row="row" :actions="buildRowActions(row)" />
        </template>
      </Grid>
      </div>
    </div>

    <Drawer
      :open="drawerOpen"
      :title="$t('page.provisionTargets.createTitle')"
      width="520"
      @close="drawerOpen = false"
    >
      <Form layout="vertical">
        <FormItem :label="$t('page.provisionTargets.nameLabel')" required>
          <Input
            v-model:value="form.name"
            :placeholder="$t('page.provisionTargets.namePlaceholder')"
          />
        </FormItem>
        <FormItem :label="$t('page.provisionTargets.baseUrl')" required>
          <Input
            v-model:value="form.baseUrl"
            placeholder="https://downstream.example.com/scim/v2"
          />
        </FormItem>
        <FormItem :label="$t('page.provisionTargets.tokenLabel')">
          <Input
            v-model:value="form.token"
            :placeholder="$t('page.provisionTargets.tokenPlaceholder')"
          />
        </FormItem>
        <FormItem :label="$t('page.provisionTargets.scopeLabel')">
          <Select
            v-model:value="form.orgUnitId"
            :options="
              orgUnits.map((ou) => ({
                label: ou.name ?? String(ou.id),
                value: ou.id,
              }))
            "
            allow-clear
            :placeholder="$t('page.provisionTargets.all')"
            show-search
            option-filter-prop="label"
          />
        </FormItem>
        <FormItem :label="$t('page.provisionTargets.enabled')">
          <Switch v-model:checked="form.enabled" />
        </FormItem>
      </Form>
      <template #footer>
        <Button @click="drawerOpen = false">{{ $t('common.cancel') }}</Button>
        <Button
          :loading="creating"
          class="ml-2"
          type="primary"
          @click="onCreate"
        >
          {{ $t('common.confirm') }}
        </Button>
      </template>
    </Drawer>
  </Page>
</template>
