<script lang="ts" setup>
import type { TrustedDevice } from '#/api';

import { ref } from 'vue';

import { useVbenDrawer } from '@vben/common-ui';
import { $t } from '@vben/locales';

import {
  Button,
  Card,
  notification,
  Popconfirm,
  Spin,
  Table,
  Tag,
} from 'ant-design-vue';

import {
  listUserTrustedDevicesApi,
  revokeMyTrustedDeviceApi,
  revokeUserTrustedDevicesApi,
} from '#/api';

/**
 * 管理员代管某用户的信任设备（P20 补强,后端 P19 已建 RPC）：
 * 查看该用户全部「记住本设备」的设备令牌,可单台/全部撤销——
 * 撤销后该用户下次登录需重新走 MFA 挑战（账号疑似泄露时的快速止血）。
 */
const userId = ref<number>(0);
const userName = ref('');
const items = ref<TrustedDevice[]>([]);
const loading = ref(false);
const revoking = ref(false);

async function load() {
  if (userId.value <= 0) return;
  loading.value = true;
  try {
    const resp = await listUserTrustedDevicesApi(String(userId.value));
    items.value = resp;
  } catch {
    notification.error({ message: $t('page.user.trustedLoadFailed') });
  } finally {
    loading.value = false;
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

const columns = [
  {
    title: $t('page.user.trustedDevice'),
    dataIndex: 'deviceId',
    key: 'deviceId',
    ellipsis: true,
  },
  { title: $t('page.user.trustedToken'), dataIndex: 'tokenPrefix', width: 110 },
  { title: $t('page.user.trustedIp'), dataIndex: 'ip', width: 130 },
  { title: $t('page.user.trustedIssued'), dataIndex: 'issuedAt', width: 155 },
  { title: $t('page.user.trustedExpires'), dataIndex: 'expiresAt', width: 155 },
  { title: $t('ui.table.action'), key: 'action', width: 100 },
];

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

      <Spin :spinning="loading">
        <Table
          v-if="items.length > 0"
          :columns="columns"
          :data-source="items"
          :pagination="false"
          :scroll="{ x: 800 }"
          row-key="token"
          size="middle"
        >
          <template #bodyCell="{ column, record }">
            <template v-if="column.key === 'deviceId'">
              {{
                (record as TrustedDevice).deviceId ||
                $t('page.user.trustedNoDevice')
              }}
            </template>
            <template v-else-if="column.key === 'tokenPrefix'">
              <Tag color="default">
                {{ (record as TrustedDevice).tokenPrefix }}…
              </Tag>
            </template>
            <template v-else-if="column.key === 'issuedAt'">
              {{ fmt((record as TrustedDevice).issuedAt) }}
            </template>
            <template v-else-if="column.key === 'expiresAt'">
              {{ fmt((record as TrustedDevice).expiresAt) }}
            </template>
            <template v-else-if="column.key === 'action'">
              <Popconfirm
                :title="$t('page.user.trustedRevokeConfirm')"
                @confirm="revokeOne(record as TrustedDevice)"
              >
                <Button danger size="small" type="link">
                  {{ $t('page.user.trustedRevoke') }}
                </Button>
              </Popconfirm>
            </template>
          </template>
        </Table>
        <a-empty
          v-else-if="!loading"
          :description="$t('page.user.trustedEmpty')"
        />
      </Spin>
    </Card>
  </Drawer>
</template>
