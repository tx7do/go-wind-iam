<script lang="ts" setup>
import type { VxeGridProps } from '#/adapter/vxe-table';
import type { TrustedDevice } from '#/api';

import { h, ref } from 'vue';

import { useVbenDrawer } from '@vben/common-ui';
import { LucideTrash2 } from '@vben/icons';
import { $t } from '@vben/locales';

import { Button, Card, notification, Popconfirm, Tag } from 'ant-design-vue';

import { useVbenVxeGrid } from '#/adapter/vxe-table';
import {
  listUserTrustedDevicesApi,
  revokeMyTrustedDeviceApi,
  revokeUserTrustedDevicesApi,
} from '#/api';
import TableActions, { type TableAction } from '#/components/TableActions.vue';

/**
 * 管理员代管某用户的信任设备（P20 补强,后端 P19 已建 RPC）：
 * 查看该用户全部「记住本设备」的设备令牌,可单台/全部撤销——
 * 撤销后该用户下次登录需重新走 MFA 挑战（账号疑似泄露时的快速止血）。
 */
const userId = ref<number>(0);
const userName = ref('');
const items = ref<TrustedDevice[]>([]);
const revoking = ref(false);

const gridOptions: VxeGridProps<TrustedDevice> = {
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
      title: $t('page.user.trustedDevice'),
      field: 'deviceId',
      slots: { default: 'deviceId' },
    },
    {
      title: $t('page.user.trustedToken'),
      field: 'tokenPrefix',
      width: 110,
      slots: { default: 'tokenPrefix' },
    },
    { title: $t('page.user.trustedIp'), field: 'ip', width: 130 },
    {
      title: $t('page.user.trustedIssued'),
      field: 'issuedAt',
      width: 155,
      slots: { default: 'issuedAt' },
    },
    {
      title: $t('page.user.trustedExpires'),
      field: 'expiresAt',
      width: 155,
      slots: { default: 'expiresAt' },
    },
    {
      title: $t('ui.table.action'),
      field: 'action',
      width: 100,
      slots: { default: 'action' },
    },
  ],
};

const [Grid, gridApi] = useVbenVxeGrid({ gridOptions });

async function load() {
  if (userId.value <= 0) return;
  gridApi.setLoading(true);
  try {
    const resp = await listUserTrustedDevicesApi(String(userId.value));
    items.value = resp;
    gridApi.setGridOptions({ data: resp ?? [] });
  } catch {
    notification.error({ message: $t('page.user.trustedLoadFailed') });
  } finally {
    gridApi.setLoading(false);
  }
}

async function revokeOne(row: TrustedDevice) {
  if (!row.token) return;
  try {
    await revokeMyTrustedDeviceApi(row.token);
    notification.success({ message: $t('page.user.trustedRevokeOk') });
    await load();
  } catch {
    notification.error({ message: $t('page.user.trustedRevokeFailed') });
  }
}

async function revokeAll() {
  revoking.value = true;
  try {
    const n = await revokeUserTrustedDevicesApi(String(userId.value));
    notification.success({
      message: $t('page.user.trustedRevokeAllOk', { n }),
    });
    await load();
  } catch {
    notification.error({ message: $t('page.user.trustedRevokeFailed') });
  } finally {
    revoking.value = false;
  }
}

function buildRowActions(): TableAction[] {
  return [
    {
      key: 'revoke',
      label: $t('page.user.trustedRevoke'),
      icon: h(LucideTrash2),
      danger: true,
      confirm: { title: $t('page.user.trustedRevokeConfirm') },
      onClick: revokeOne,
    },
  ];
}

function fmt(v?: string): string {
  if (!v) return '-';
  const d = new Date(v);
  return Number.isNaN(d.getTime()) ? '-' : d.toLocaleString();
}

const [Drawer, drawerApi] = useVbenDrawer({
  footer: false,
  onOpenChange(isOpen) {
    if (!isOpen) {
      items.value = [];
      gridApi.setGridOptions({ data: [] });
      return;
    }
    const data = drawerApi.getData<{
      row?: { id?: number; username?: string };
    }>();
    userId.value = Number(data?.row?.id ?? 0);
    userName.value = data?.row?.username ?? '';
    if (userId.value > 0) {
      load();
    }
  },
});
</script>

<template>
  <Drawer
    class="w-[860px]"
    :title="$t('page.user.trustedTitle', { name: userName })"
  >
    <Card :bordered="false">
      <template #extra>
        <Popconfirm
          v-if="items.length > 0"
          :title="$t('page.user.trustedRevokeAllConfirm')"
          @confirm="revokeAll"
        >
          <Button danger :loading="revoking">
            {{ $t('page.user.trustedRevokeAll') }}
          </Button>
        </Popconfirm>
      </template>

      <Grid>
        <template #deviceId="{ row }">
          {{ row.deviceId || $t('page.user.trustedNoDevice') }}
        </template>
        <template #tokenPrefix="{ row }">
          <Tag color="default">{{ row.tokenPrefix }}…</Tag>
        </template>
        <template #issuedAt="{ row }">{{ fmt(row.issuedAt) }}</template>
        <template #expiresAt="{ row }">{{ fmt(row.expiresAt) }}</template>
        <template #action="{ row }">
          <TableActions :row="row" :actions="buildRowActions()" />
        </template>
      </Grid>
    </Card>
  </Drawer>
</template>
