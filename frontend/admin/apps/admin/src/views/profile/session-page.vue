<script lang="ts" setup>
import type { VxeGridProps } from '#/adapter/vxe-table';
import type { Session, TrustedDevice } from '#/api';

import { computed, h, onMounted, ref } from 'vue';

import { Page } from '@vben/common-ui';
import { createIconifyIcon } from '@vben/icons';
import { $t } from '@vben/locales';

import { Button, Card, message, Modal, Popconfirm, Tag } from 'ant-design-vue';

import { useVbenVxeGrid } from '#/adapter/vxe-table';
import {
  listMySessionsApi,
  listMyTrustedDevicesApi,
  revokeAllMyTrustedDevicesApi,
  revokeMySessionApi,
  revokeMyTrustedDeviceApi,
  revokeOtherSessionsApi,
} from '#/api';
import TableActions, { type TableAction } from '#/components/TableActions.vue';

const LuPower = createIconifyIcon('lucide:power');

/**
 * 我的登录设备 + 信任设备。
 *
 * 会话事实源在服务端;这里只做展示与踢出。踢掉「当前设备」等价于主动登出，
 * 踢其它设备不影响本机。信任设备撤销后，该设备下次登录要重新走动态码挑战。
 */
const items = ref<Session[]>([]);
const trustedItems = ref<TrustedDevice[]>([]);

// 设备列给足宽度：它同时承载"当前设备"标签与客户端串，压缩会两样都看不清
const sessionGridOptions: VxeGridProps<Session> = {
  toolbarConfig: {
    custom: false,
    export: false,
    import: false,
    refresh: false,
    zoom: false,
  },
  pagerConfig: { enabled: false },
  rowConfig: { isHover: true, keyField: 'sessionId' },
  stripe: true,
  data: [],
  columns: [
    {
      title: '设备 / 客户端',
      field: 'userAgent',
      width: 260,
      slots: { default: 'userAgent' },
    },
    { title: 'IP', field: 'ip', width: 120 },
    { title: '位置', field: 'location', width: 150 },
    { title: '登录方式', field: 'authMethod', width: 130 },
    {
      title: '最近活跃',
      field: 'lastSeen',
      width: 155,
      slots: { default: 'lastSeen' },
    },
    {
      title: '操作',
      field: 'action',
      width: 90,
      slots: { default: 'sessionAction' },
    },
  ],
};

const [SessionGrid, sessionGridApi] = useVbenVxeGrid({
  gridOptions: sessionGridOptions,
});

const trustedGridOptions: VxeGridProps<TrustedDevice> = {
  toolbarConfig: {
    custom: false,
    export: false,
    import: false,
    refresh: false,
    zoom: false,
  },
  pagerConfig: { enabled: false },
  rowConfig: { isHover: true, keyField: 'token' },
  stripe: true,
  data: [],
  columns: [
    {
      title: '设备标识',
      field: 'deviceId',
      width: 180,
      slots: { default: 'deviceId' },
    },
    {
      title: '令牌',
      field: 'tokenPrefix',
      width: 120,
      slots: { default: 'tokenPrefix' },
    },
    { title: 'IP', field: 'ip', width: 130 },
    {
      title: '信任于',
      field: 'issuedAt',
      width: 155,
      slots: { default: 'issuedAt' },
    },
    {
      title: '最近使用',
      field: 'lastUsedAt',
      width: 155,
      slots: { default: 'lastUsedAt' },
    },
    {
      title: '到期',
      field: 'expiresAt',
      width: 155,
      slots: { default: 'expiresAt' },
    },
    {
      title: '操作',
      field: 'action',
      width: 90,
      slots: { default: 'trustedAction' },
    },
  ],
};

const [TrustedGrid, trustedGridApi] = useVbenVxeGrid({
  gridOptions: trustedGridOptions,
});

const hasOthers = computed(() =>
  items.value.some((it: Session) => !it.current),
);

const hasTrusted = computed(() => trustedItems.value.length > 0);

/** 后端返回的是 RFC3339 纳秒串，转成本地可读时间 */
function fmt(v?: string): string {
  if (!v) return '-';
  const d = new Date(v);
  return Number.isNaN(d.getTime()) ? '-' : d.toLocaleString();
}

/** 授权过的应用列成标签；过多时折叠 */
function clientTags(ids?: string[]) {
  return ids ?? [];
}

async function load() {
  sessionGridApi.setLoading(true);
  try {
    items.value = await listMySessionsApi();
    sessionGridApi.setGridOptions({ data: items.value ?? [] });
  } catch {
    message.error('加载登录设备失败');
  } finally {
    sessionGridApi.setLoading(false);
  }
}

async function loadTrusted() {
  trustedGridApi.setLoading(true);
  try {
    trustedItems.value = await listMyTrustedDevicesApi();
    trustedGridApi.setGridOptions({ data: trustedItems.value ?? [] });
  } catch {
    message.error('加载信任设备失败');
  } finally {
    trustedGridApi.setLoading(false);
  }
}

async function revokeOne(row: Session) {
  if (!row.sessionId) return;
  try {
    await revokeMySessionApi(row.sessionId);
    if (row.current) {
      Modal.info({
        title: '当前设备已下线',
        content: '当前会话已失效，请重新登录。',
        onOk: () => window.location.reload(),
      });
      return;
    }
    message.success('已踢出该设备');
    await load();
  } catch {
    message.error('踢出失败');
  }
}

async function revokeOthers() {
  try {
    const n = await revokeOtherSessionsApi();
    message.success(`已踢出 ${n} 台其它设备`);
    await load();
  } catch {
    message.error('操作失败');
  }
}

async function revokeTrustedOne(row: TrustedDevice) {
  if (!row.token) return;
  try {
    await revokeMyTrustedDeviceApi(row.token);
    message.success('已取消信任，该设备下次登录需重新验证动态码');
    await loadTrusted();
  } catch {
    message.error('操作失败');
  }
}

async function revokeAllTrusted() {
  try {
    const n = await revokeAllMyTrustedDevicesApi();
    message.success(`已取消信任 ${n} 台设备`);
    await loadTrusted();
  } catch {
    message.error('操作失败');
  }
}

function buildSessionActions(row: Session): TableAction[] {
  return [
    {
      key: 'kick',
      label: '踢出',
      icon: h(LuPower),
      danger: true,
      confirm: { title: '踢出后该设备需重新登录，确定？' },
      onClick: () => revokeOne(row),
    },
  ];
}

function buildTrustedActions(_row: TrustedDevice): TableAction[] {
  return [
    {
      key: 'revoke',
      label: '取消信任',
      icon: h(LuPower),
      danger: true,
      confirm: { title: '取消信任后该设备下次登录需重新验证动态码，确定？' },
      onClick: revokeTrustedOne,
    },
  ];
}

onMounted(() => {
  load();
  loadTrusted();
});
</script>

<template>
  <Page :title="$t('page.user.profile.tab.securitySettings')">
    <Card title="我的登录设备" :bordered="false">
      <template #extra>
        <Popconfirm
          title="将踢出除本机外的全部会话，确定？"
          :disabled="!hasOthers"
          @confirm="revokeOthers"
        >
          <Button type="primary" danger :disabled="!hasOthers">
            踢出其他设备
          </Button>
        </Popconfirm>
      </template>

      <SessionGrid>
        <template #userAgent="{ row }">
          <div class="flex items-center gap-2">
            <Tag v-if="row.current" color="green">当前设备</Tag>
            <span :title="row.userAgent">
              {{ row.userAgent || '未知客户端' }}
            </span>
          </div>
          <div v-if="clientTags(row.clientIds).length > 0" class="mt-1">
            <Tag v-for="c in clientTags(row.clientIds)" :key="c" color="blue">
              {{ c }}
            </Tag>
          </div>
        </template>
        <template #lastSeen="{ row }">{{ fmt(row.lastSeen) }}</template>
        <template #sessionAction="{ row }">
          <TableActions :row="row" :actions="buildSessionActions(row)" />
        </template>
      </SessionGrid>
    </Card>

    <Card title="我的信任设备" :bordered="false" class="mt-4">
      <template #extra>
        <Popconfirm
          title="将取消信任全部设备（下次登录都要重新验证动态码），确定？"
          :disabled="!hasTrusted"
          @confirm="revokeAllTrusted"
        >
          <Button danger :disabled="!hasTrusted">全部取消信任</Button>
        </Popconfirm>
      </template>
      <p class="text-muted-foreground mb-2 text-sm">
        登录时勾选「记住本设备」的设备列表；信任期内二次登录免动态码，撤销后恢复验证。
      </p>

      <TrustedGrid>
        <template #deviceId="{ row }">
          <span :title="row.deviceId">
            {{ row.deviceId || '未上报设备标识' }}
          </span>
        </template>
        <template #tokenPrefix="{ row }">
          <Tag color="default">{{ row.tokenPrefix }}…</Tag>
        </template>
        <template #issuedAt="{ row }">{{ fmt(row.issuedAt) }}</template>
        <template #lastUsedAt="{ row }">{{ fmt(row.lastUsedAt) }}</template>
        <template #expiresAt="{ row }">{{ fmt(row.expiresAt) }}</template>
        <template #trustedAction="{ row }">
          <TableActions :row="row" :actions="buildTrustedActions(row)" />
        </template>
      </TrustedGrid>
    </Card>
  </Page>
</template>
