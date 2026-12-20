<script lang="ts" setup>
import type { VxeGridProps } from '#/adapter/vxe-table';
import type { ScimToken } from '#/generated/api/admin/service/v1';

import { computed, h, ref } from 'vue';

import { Page } from '@vben/common-ui';
import { LucideTrash2 } from '@vben/icons';
import { $t } from '@vben/locales';

import {
  Alert,
  Button,
  DatePicker,
  Drawer,
  Form,
  FormItem,
  Input,
  message,
  Tag,
} from 'ant-design-vue';

import { useVbenVxeGrid } from '#/adapter/vxe-table';
import {
  createScimTokenApi,
  deleteScimTokenApi,
  listScimTokensApi,
} from '#/api/composables';
import TableActions, { type TableAction } from '#/components/TableActions.vue';
import TableAddButton from '#/components/TableAddButton.vue';

defineOptions({ name: 'ScimTokenManagement' });

// ── 新建令牌抽屉 ──
const drawerOpen = ref(false);
const creating = ref(false);
const createForm = ref<{ expiresAt: string | undefined; name: string }>({
  expiresAt: undefined,
  name: '',
});

// ── 明文令牌一次性展示 ──
const plainToken = ref('');
const plainTokenVisible = ref(false);

/** 展示用时间：proto 时间戳经 protojson 是字符串，空值显示 - */
function fmtTime(v: unknown) {
  if (!v) return '-';
  const d = new Date(String(v));
  if (Number.isNaN(d.getTime())) return String(v);
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

/** 是否已过期 */
function isExpired(t: Record<string, any>) {
  if (!t.expiresAt) return false;
  const d = new Date(String(t.expiresAt));
  return !Number.isNaN(d.getTime()) && d.getTime() < Date.now();
}

/** 令牌状态：启用/禁用/已过期 */
function statusTag(t: Record<string, any>): { color: string; text: string } {
  if (!t.enabled) return { color: 'default', text: $t('page.scim.statusDisabled') };
  if (isExpired(t)) return { color: 'orange', text: $t('page.scim.statusExpired') };
  return { color: 'green', text: $t('page.scim.statusActive') };
}

const gridOptions: VxeGridProps<ScimToken> = {
  toolbarConfig: { custom: true, refresh: true, zoom: true },
  height: 'auto',
  pagerConfig: { enabled: false },
  rowConfig: { isHover: true, keyField: 'id' },
  stripe: true,
  // 全量小列表：整表取回后走 proxy 返回形状，刷新/删除后 reload 复用同一链路
  proxyConfig: {
    ajax: {
      query: async () => {
        const items = await listScimTokensApi();
        return { items: items ?? [], total: items?.length ?? 0 };
      },
    },
  },
  columns: [
    { title: $t('page.scim.name'), field: 'name', width: 180 },
    {
      title: $t('page.scim.tokenPrefix'),
      field: 'tokenPrefix',
      width: 160,
      slots: { default: 'tokenPrefix' },
    },
    {
      title: $t('page.scim.status'),
      field: 'enabled',
      width: 100,
      slots: { default: 'enabled' },
    },
    {
      title: $t('page.scim.lastUsed'),
      field: 'lastUsedAt',
      width: 170,
      slots: { default: 'lastUsedAt' },
    },
    {
      title: $t('page.scim.expiresAt'),
      field: 'expiresAt',
      width: 170,
      slots: { default: 'expiresAt' },
    },
    {
      title: $t('page.scim.createdAt'),
      field: 'createdAt',
      width: 170,
      slots: { default: 'createdAt' },
    },
    {
      title: $t('ui.table.action'),
      field: 'action',
      width: 110,
      slots: { default: 'action' },
    },
  ],
};

const [Grid, gridApi] = useVbenVxeGrid({ gridOptions });

async function onDelete(row: Record<string, any>) {
  await deleteScimTokenApi(row.id ?? '');
  message.success($t('page.scim.deleted'));
  await gridApi.reload();
}

function buildRowActions(): TableAction[] {
  return [
    {
      key: 'delete',
      label: $t('common.delete'),
      icon: h(LucideTrash2),
      danger: true,
      confirm: { title: $t('page.scim.deleteConfirm') },
      onClick: onDelete,
    },
  ];
}

function openCreate() {
  createForm.value = { expiresAt: undefined, name: '' };
  drawerOpen.value = true;
}

/** 创建令牌：明文令牌只返回一次，打开弹窗展示并支持复制。 */
async function onCreate() {
  const name = createForm.value.name.trim();
  if (!name) {
    message.warning($t('page.scim.nameRequired'));
    return;
  }
  creating.value = true;
  try {
    const resp = await createScimTokenApi({
      expiresAt: createForm.value.expiresAt,
      name,
    });
    plainToken.value = resp.plainToken ?? '';
    plainTokenVisible.value = true;
    drawerOpen.value = false;
    message.success($t('page.scim.created'));
    await gridApi.reload();
  } finally {
    creating.value = false;
  }
}

async function onCopyPlainToken() {
  try {
    await navigator.clipboard.writeText(plainToken.value);
    message.success($t('page.scim.copied'));
  } catch {
    message.warning($t('page.scim.copyFailed'));
  }
}

/** 从令牌列表里取回当前行（刷新后保留引用不失效） */
const plainTokenHint = computed(
  () => plainToken.value && plainTokenVisible.value,
);
</script>

<template>
  <Page :title="$t('page.scim.moduleName')" auto-content-height>
    <div class="flex h-full min-h-0 flex-col gap-3">
      <p class="text-muted-foreground text-sm">
        {{
          $t('page.scim.description', {
            groups: '/scim/v2/Groups',
            users: '/scim/v2/Users',
          })
        }}
      </p>

      <Alert v-if="plainTokenHint" class="mb-3" show-icon type="success">
        <template #message>
          <span class="font-medium">{{ $t('page.scim.tokenCreatedTitle') }}</span>
        </template>
        <template #description>
          <div class="flex flex-wrap items-center gap-2">
            <code
              class="break-all rounded bg-black/5 px-2 py-1 font-mono text-sm"
            >
              {{ plainToken }}
            </code>
            <Button size="small" type="primary" @click="onCopyPlainToken">
              {{ $t('page.scim.copy') }}
            </Button>
            <Button size="small" @click="plainTokenVisible = false">
              {{ $t('page.scim.saved') }}
            </Button>
          </div>
        </template>
      </Alert>

      <div class="min-h-0 flex-1">
      <Grid>
        <template #toolbar-tools>
          <TableAddButton :text="$t('page.scim.add')" @click="openCreate" />
        </template>
        <template #tokenPrefix="{ row }">
          <code class="font-mono text-sm">{{ row.tokenPrefix }}…</code>
        </template>
        <template #enabled="{ row }">
          <Tag :color="statusTag(row).color">{{ statusTag(row).text }}</Tag>
        </template>
        <template #lastUsedAt="{ row }">
          {{ fmtTime(row.lastUsedAt) }}
        </template>
        <template #expiresAt="{ row }">
          {{
            row.expiresAt ? fmtTime(row.expiresAt) : $t('page.scim.neverExpires')
          }}
        </template>
        <template #createdAt="{ row }">{{ fmtTime(row.createdAt) }}</template>
        <template #action="{ row }">
          <TableActions :row="row" :actions="buildRowActions()" />
        </template>
      </Grid>
      </div>
    </div>

    <Drawer
      :open="drawerOpen"
      :title="$t('page.scim.createTitle')"
      width="480"
      @close="drawerOpen = false"
    >
      <Form layout="vertical">
        <FormItem :label="$t('page.scim.nameLabel')" required>
          <Input
            v-model:value="createForm.name"
            :placeholder="$t('page.scim.namePlaceholder')"
          />
        </FormItem>
        <FormItem :label="$t('page.scim.expiresLabel')">
          <DatePicker
            v-model:value="createForm.expiresAt"
            class="w-full"
            :placeholder="$t('page.scim.expiresPlaceholder')"
            show-time
            value-format="YYYY-MM-DDTHH:mm:ssZ"
          />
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
