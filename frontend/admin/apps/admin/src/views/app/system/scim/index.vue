<script lang="ts" setup>
import type { ScimToken } from '#/generated/api/admin/service/v1';

import { computed, onMounted, ref } from 'vue';

import { Page } from '@vben/common-ui';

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
  Popconfirm,
  Space,
  Table,
  Tag,
} from 'ant-design-vue';

import {
  createScimTokenApi,
  deleteScimTokenApi,
  listScimTokensApi,
} from '#/api/composables';

defineOptions({ name: 'ScimTokenManagement' });

const loading = ref(false);
const tokens = ref<ScimToken[]>([]);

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

const columns = [
  { title: '名称', dataIndex: 'name', key: 'name', width: 180 },
  {
    title: '令牌前缀',
    dataIndex: 'tokenPrefix',
    key: 'tokenPrefix',
    width: 160,
  },
  { title: '状态', dataIndex: 'enabled', key: 'enabled', width: 100 },
  { title: '最后使用', dataIndex: 'lastUsedAt', key: 'lastUsedAt', width: 170 },
  { title: '过期时间', dataIndex: 'expiresAt', key: 'expiresAt', width: 170 },
  { title: '创建时间', dataIndex: 'createdAt', key: 'createdAt', width: 170 },
  { title: '操作', key: 'action', width: 110 },
];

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

async function loadTokens() {
  loading.value = true;
  try {
    tokens.value = await listScimTokensApi();
  } finally {
    loading.value = false;
  }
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
    await loadTokens();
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

async function onDelete(record: Record<string, any>) {
  await deleteScimTokenApi(record.id ?? '');
  message.success('令牌已删除，使用该令牌的 SCIM 客户端将无法继续同步');
  await loadTokens();
}

/** 从令牌列表里取回当前行（刷新后保留引用不失效） */
const plainTokenHint = computed(
  () => plainToken.value && plainTokenVisible.value,
);

onMounted(loadTokens);
</script>

<template>
  <Page title="SCIM 令牌">
    <Card>
      <div class="mb-4 flex items-center justify-between">
        <span class="text-muted-foreground text-sm">
          企业目录同步（Okta / Azure AD / Entra ID）客户端凭证。SCIM
          客户端带上令牌访问 <code>/scim/v2/Users</code>、
          <code>/scim/v2/Groups</code>；明文令牌只在创建时返回一次。
        </span>
        <Button type="primary" @click="openCreate">新建令牌</Button>
      </div>

      <Alert v-if="plainTokenHint" class="mb-4" show-icon type="success">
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

      <Table
        :columns="columns"
        :data-source="tokens"
        :loading="loading"
        :pagination="false"
        row-key="id"
      >
        <template #bodyCell="{ column, record }">
          <template v-if="column.key === 'tokenPrefix'">
            <code class="font-mono text-sm">{{ record.tokenPrefix }}…</code>
          </template>
          <template v-else-if="column.key === 'enabled'">
            <Tag :color="statusTag(record).color">
              {{ statusTag(record).text }}
            </Tag>
          </template>
          <template v-else-if="column.key === 'lastUsedAt'">
            {{ fmtTime(record.lastUsedAt) }}
          </template>
          <template v-else-if="column.key === 'expiresAt'">
            {{ record.expiresAt ? fmtTime(record.expiresAt) : '永不过期' }}
          </template>
          <template v-else-if="column.key === 'createdAt'">
            {{ fmtTime(record.createdAt) }}
          </template>
          <template v-else-if="column.key === 'action'">
            <Space>
              <Popconfirm
                title="删除令牌后使用它的 SCIM 客户端将无法同步，确定吗？"
                @confirm="onDelete(record)"
              >
                <Button danger size="small" type="link">删除</Button>
              </Popconfirm>
            </Space>
          </template>
        </template>
      </Table>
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
