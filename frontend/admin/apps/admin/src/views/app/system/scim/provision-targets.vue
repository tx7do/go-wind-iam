<script lang="ts" setup>
import type {
  identityservicev1_OrgUnit as OrgUnit,
  ProvisionTarget,
} from '#/generated/api/admin/service/v1';

import { onMounted, reactive, ref } from 'vue';

import { Page } from '@vben/common-ui';

import {
  Alert,
  Button,
  Card,
  Drawer,
  Form,
  FormItem,
  Input,
  message,
  Popconfirm,
  Select,
  Space,
  Switch,
  Table,
  Tag,
  Tooltip,
} from 'ant-design-vue';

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

defineOptions({ name: 'ScimProvisionTargetManagement' });

const loading = ref(false);
const targets = ref<ProvisionTarget[]>([]);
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
const pushingId = ref<string>('');

const columns = [
  { title: '名称', dataIndex: 'name', key: 'name', width: 150 },
  { title: '下游 SCIM 地址', dataIndex: 'baseUrl', key: 'baseUrl' },
  { title: '推送范围', dataIndex: 'orgUnitId', key: 'orgUnitId', width: 160 },
  { title: '启用', dataIndex: 'enabled', key: 'enabled', width: 90 },
  {
    title: '最后同步',
    dataIndex: 'lastSyncedAt',
    key: 'lastSyncedAt',
    width: 170,
  },
  { title: '最近错误', dataIndex: 'lastError', key: 'lastError', width: 200 },
  { title: '操作', key: 'action', width: 190 },
];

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

async function loadTargets() {
  loading.value = true;
  try {
    targets.value = await listProvisionTargetsApi();
  } finally {
    loading.value = false;
  }
}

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
    await loadTargets();
  } finally {
    creating.value = false;
  }
}

async function onToggleEnabled(record: Record<string, any>, checked: boolean) {
  await setProvisionTargetEnabledApi(record.id ?? '', checked);
  message.success(checked ? '已启用' : '已停用');
  await loadTargets();
}

async function onDelete(record: Record<string, any>) {
  await deleteProvisionTargetApi(record.id ?? '');
  message.success('推送目标已删除');
  await loadTargets();
}

/** 全量对账推送：把租户下全部用户与组织单元推给该目标 */
async function onPushAll(record: Record<string, any>) {
  const id = record.id ?? '';
  pushingId.value = id;
  lastPush.value = null;
  try {
    const resp = await pushAllToTargetApi(id);
    const ok = Number(resp.failed ?? 0) === 0;
    const text = formatPushResult(resp);
    lastPush.value = { message: `${record.name}：${text}`, ok };
    if (ok) {
      message.success(`全量推送完成：${text}`);
    } else {
      message.warning(`全量推送完成，部分失败：${text}`);
    }
    await loadTargets();
  } finally {
    pushingId.value = '';
  }
}

onMounted(async () => {
  await Promise.all([loadTargets(), loadOrgUnits()]);
});
</script>

<template>
  <Page title="出向推送目标">
    <Card>
      <div class="mb-4 flex items-center justify-between">
        <span class="text-muted-foreground text-sm">
          出向推送（Outbound Provisioning）：把本平台用户与组织单元按 SCIM 2.0
          对账推送到下游 SCIM 服务端。下游按 userName / displayName
          对账，存在则更新、不存在则创建（幂等）。
        </span>
        <Button type="primary" @click="openCreate">新建推送目标</Button>
      </div>

      <Alert
        v-if="lastPush"
        class="mb-4"
        :show-icon="true"
        :type="lastPush.ok ? 'success' : 'warning'"
        closable
        :message="lastPush.message"
        @close="lastPush = null"
      />

      <Table
        :columns="columns"
        :data-source="targets"
        :loading="loading"
        :pagination="false"
        row-key="id"
      >
        <template #bodyCell="{ column, record }">
          <template v-if="column.key === 'baseUrl'">
            <code class="font-mono text-xs">{{ record.baseUrl }}</code>
          </template>
          <template v-else-if="column.key === 'orgUnitId'">
            {{ orgUnitName(record.orgUnitId) }}
          </template>
          <template v-else-if="column.key === 'enabled'">
            <Switch
              :checked="record.enabled"
              @change="(v: any) => onToggleEnabled(record, Boolean(v))"
            />
          </template>
          <template v-else-if="column.key === 'lastSyncedAt'">
            {{ fmtTime(record.lastSyncedAt) }}
          </template>
          <template v-else-if="column.key === 'lastError'">
            <Tooltip v-if="record.lastError" :title="record.lastError">
              <Tag color="red" class="max-w-full truncate">
                {{ record.lastError }}
              </Tag>
            </Tooltip>
            <span v-else class="text-muted-foreground">-</span>
          </template>
          <template v-else-if="column.key === 'action'">
            <Space>
              <Popconfirm
                title="将把当前租户下全部用户与组织单元推送到该目标，确定吗？"
                @confirm="onPushAll(record)"
              >
                <Button
                  :loading="pushingId === record.id"
                  size="small"
                  type="link"
                >
                  全量推送
                </Button>
              </Popconfirm>
              <Popconfirm
                title="删除推送目标后，将不再向该下游推送，确定吗？"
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
