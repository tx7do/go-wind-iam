<script lang="ts" setup>
import type { VxeGridProps } from '#/adapter/vxe-table';
import type {
  identityservicev1_OrgUnit as OrgUnit,
  ProvisionTarget,
} from '#/generated/api/admin/service/v1';

import { h, onMounted, reactive, ref } from 'vue';

import { Page } from '@vben/common-ui';
import { LucideSend, LucideTrash2 } from '@vben/icons';

import {
  Alert,
  Button,
  Card,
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
  if (!id || id === '0') return '全部';
  const found = orgUnits.value.find((ou) => ou.id === id);
  return found?.name ?? `#${id}`;
}

const gridOptions: VxeGridProps<ProvisionTarget> = {
  toolbarConfig: { custom: true, refresh: true, zoom: true },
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
    { title: '名称', field: 'name', width: 150 },
    {
      title: '下游 SCIM 地址',
      field: 'baseUrl',
      slots: { default: 'baseUrl' },
    },
    {
      title: '推送范围',
      field: 'orgUnitId',
      width: 160,
      slots: { default: 'orgUnitId' },
    },
    {
      title: '启用',
      field: 'enabled',
      width: 90,
      slots: { default: 'enabled' },
    },
    {
      title: '最后同步',
      field: 'lastSyncedAt',
      width: 170,
      slots: { default: 'lastSyncedAt' },
    },
    {
      title: '最近错误',
      field: 'lastError',
      width: 200,
      slots: { default: 'lastError' },
    },
    {
      title: '操作',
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
    message.warning('请填写名称与下游 SCIM 地址');
    return;
  }
  if (!/^https?:\/\//i.test(baseUrl)) {
    message.warning('下游 SCIM 地址需以 http:// 或 https:// 开头');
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
    message.success('出向推送目标已创建');
    drawerOpen.value = false;
    await gridApi.reload();
  } finally {
    creating.value = false;
  }
}

async function onToggleEnabled(row: Record<string, any>, checked: boolean) {
  await setProvisionTargetEnabledApi(row.id ?? '', checked);
  message.success(checked ? '已启用' : '已停用');
  await gridApi.reload();
}

async function onDelete(row: Record<string, any>) {
  await deleteProvisionTargetApi(row.id ?? '');
  message.success('推送目标已删除');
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
    const text = formatPushResult(resp);
    lastPush.value = { message: `${row.name}：${text}`, ok };
    if (ok) {
      message.success(`全量推送完成：${text}`);
    } else {
      message.warning(`全量推送完成，部分失败：${text}`);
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
      label: '全量推送',
      icon: h(LucideSend),
      confirm: {
        title: '将把当前租户下全部用户与组织单元推送到该目标，确定吗？',
        okLoading: pushingId.value === row.id,
      },
      onClick: onPushAll,
    },
    {
      key: 'delete',
      label: '删除',
      icon: h(LucideTrash2),
      danger: true,
      confirm: { title: '删除推送目标后，将不再向该下游推送，确定吗？' },
      onClick: onDelete,
    },
  ];
}
</script>

<template>
  <Page title="出向推送目标">
    <Card>
      <p class="text-muted-foreground mb-3 text-sm">
        出向推送（Outbound Provisioning）：把本平台用户与组织单元按 SCIM 2.0
        对账推送到下游 SCIM 服务端。下游按 userName / displayName
        对账，存在则更新、不存在则创建（幂等）。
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

      <Grid>
        <template #toolbar-tools>
          <TableAddButton text="新建推送目标" @click="openCreate" />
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
    </Card>

    <Drawer
      :open="drawerOpen"
      title="新建出向推送目标"
      width="520"
      @close="drawerOpen = false"
    >
      <Form layout="vertical">
        <FormItem label="名称（租户内唯一）" required>
          <Input v-model:value="form.name" placeholder="如 下游 OA 系统" />
        </FormItem>
        <FormItem label="下游 SCIM 地址" required>
          <Input
            v-model:value="form.baseUrl"
            placeholder="https://downstream.example.com/scim/v2"
          />
        </FormItem>
        <FormItem label="下游 SCIM Bearer Token">
          <Input
            v-model:value="form.token"
            placeholder="下游 SCIM 服务端颁发的令牌"
          />
        </FormItem>
        <FormItem label="推送范围（组织单元，留空表示全租户）">
          <Select
            v-model:value="form.orgUnitId"
            :options="
              orgUnits.map((ou) => ({
                label: ou.name ?? String(ou.id),
                value: ou.id,
              }))
            "
            allow-clear
            placeholder="全部"
            show-search
            option-filter-prop="label"
          />
        </FormItem>
        <FormItem label="启用">
          <Switch v-model:checked="form.enabled" />
        </FormItem>
      </Form>
      <template #footer>
        <Button @click="drawerOpen = false">取消</Button>
        <Button
          :loading="creating"
          class="ml-2"
          type="primary"
          @click="onCreate"
        >
          创建
        </Button>
      </template>
    </Drawer>
  </Page>
</template>
