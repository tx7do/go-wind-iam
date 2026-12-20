<script lang="ts" setup>
import type { VxeGridProps } from '#/adapter/vxe-table';
import type { ScimToken } from '#/generated/api/admin/service/v1';

import { computed, h, ref } from 'vue';

import { Page } from '@vben/common-ui';
import { LucideTrash2 } from '@vben/icons';

import {
  Alert,
  Button,
  Card,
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
  if (!t.enabled) return { color: 'default', text: '已禁用' };
  if (isExpired(t)) return { color: 'orange', text: '已过期' };
  return { color: 'green', text: '启用中' };
}

const gridOptions: VxeGridProps<ScimToken> = {
  toolbarConfig: { custom: true, refresh: true, zoom: true },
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
    { title: '名称', field: 'name', width: 180 },
    {
      title: '令牌前缀',
      field: 'tokenPrefix',
      width: 160,
      slots: { default: 'tokenPrefix' },
    },
    {
      title: '状态',
      field: 'enabled',
      width: 100,
      slots: { default: 'enabled' },
    },
    {
      title: '最后使用',
      field: 'lastUsedAt',
      width: 170,
      slots: { default: 'lastUsedAt' },
    },
    {
      title: '过期时间',
      field: 'expiresAt',
      width: 170,
      slots: { default: 'expiresAt' },
    },
    {
      title: '创建时间',
      field: 'createdAt',
      width: 170,
      slots: { default: 'createdAt' },
    },
    {
      title: '操作',
      field: 'action',
      width: 110,
      slots: { default: 'action' },
    },
  ],
};

const [Grid, gridApi] = useVbenVxeGrid({ gridOptions });

async function onDelete(row: Record<string, any>) {
  await deleteScimTokenApi(row.id ?? '');
  message.success('令牌已删除，使用该令牌的 SCIM 客户端将无法继续同步');
  await gridApi.reload();
}

function buildRowActions(): TableAction[] {
  return [
    {
      key: 'delete',
      label: '删除',
      icon: h(LucideTrash2),
      danger: true,
      confirm: { title: '删除令牌后使用它的 SCIM 客户端将无法同步，确定吗？' },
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
    message.warning('请输入令牌名称');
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
    message.success('SCIM 令牌已创建');
    await gridApi.reload();
  } finally {
    creating.value = false;
  }
}

async function onCopyPlainToken() {
  try {
    await navigator.clipboard.writeText(plainToken.value);
    message.success('已复制到剪贴板');
  } catch {
    message.warning('复制失败，请手动选择文本复制');
  }
}

/** 从令牌列表里取回当前行（刷新后保留引用不失效） */
const plainTokenHint = computed(
  () => plainToken.value && plainTokenVisible.value,
);
</script>

<template>
  <Page title="SCIM 令牌">
    <Card>
      <p class="text-muted-foreground mb-3 text-sm">
        企业目录同步（Okta / Azure AD / Entra ID）客户端凭证。SCIM
        客户端带上令牌访问 <code>/scim/v2/Users</code>、
        <code>/scim/v2/Groups</code>；明文令牌只在创建时返回一次。
      </p>

      <Alert v-if="plainTokenHint" class="mb-3" show-icon type="success">
        <template #message>
          <span class="font-medium">
            令牌已创建，请立即复制保存（仅展示一次）
          </span>
        </template>
        <template #description>
          <div class="flex flex-wrap items-center gap-2">
            <code
              class="break-all rounded bg-black/5 px-2 py-1 font-mono text-sm"
            >
              {{ plainToken }}
            </code>
            <Button size="small" type="primary" @click="onCopyPlainToken">
              复制
            </Button>
            <Button size="small" @click="plainTokenVisible = false">
              我已保存
            </Button>
          </div>
        </template>
      </Alert>

      <Grid>
        <template #toolbar-tools>
          <TableAddButton text="新建令牌" @click="openCreate" />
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
          {{ row.expiresAt ? fmtTime(row.expiresAt) : '永不过期' }}
        </template>
        <template #createdAt="{ row }">{{ fmtTime(row.createdAt) }}</template>
        <template #action="{ row }">
          <TableActions :row="row" :actions="buildRowActions()" />
        </template>
      </Grid>
    </Card>

    <Drawer
      :open="drawerOpen"
      title="新建 SCIM 令牌"
      width="480"
      @close="drawerOpen = false"
    >
      <Form layout="vertical">
        <FormItem label="令牌名称（用于辨识客户端，如 Okta 生产）" required>
          <Input
            v-model:value="createForm.name"
            placeholder="如 Okta / Azure AD"
          />
        </FormItem>
        <FormItem label="过期时间（留空表示永不过期）">
          <DatePicker
            v-model:value="createForm.expiresAt"
            class="w-full"
            placeholder="选择过期时间"
            show-time
            value-format="YYYY-MM-DDTHH:mm:ssZ"
          />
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
