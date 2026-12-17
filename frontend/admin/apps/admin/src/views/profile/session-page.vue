<script lang="ts" setup>
import type { Session } from '#/api';

import { computed, onMounted, ref } from 'vue';

import { Page } from '@vben/common-ui';
import { $t } from '@vben/locales';

import {
  Button,
  Card,
  Empty,
  message,
  Modal,
  Popconfirm,
  Spin,
  Table,
  Tag,
} from 'ant-design-vue';

import {
  listMySessionsApi,
  revokeMySessionApi,
  revokeOtherSessionsApi,
} from '#/api';

/**
 * 我的登录设备。
 *
 * 会话事实源在服务端;这里只做展示与踢出。踢掉「当前设备」等价于主动登出，
 * 踢其它设备不影响本机。
 */
const loading = ref(false);
const items = ref<Session[]>([]);

const columns = [
  // 设备列给足宽度：它同时承载"当前设备"标签与客户端串，压缩会两样都看不清
  {
    title: '设备 / 客户端',
    dataIndex: 'userAgent',
    key: 'userAgent',
    width: 260,
    ellipsis: true,
  },
  { title: 'IP', dataIndex: 'ip', key: 'ip', width: 120 },
  {
    title: '位置',
    dataIndex: 'location',
    key: 'location',
    width: 150,
    ellipsis: true,
  },
  { title: '登录方式', dataIndex: 'authMethod', key: 'authMethod', width: 130 },
  { title: '最近活跃', dataIndex: 'lastSeen', key: 'lastSeen', width: 155 },
  { title: '操作', key: 'action', width: 90 },
];

const hasOthers = computed(() =>
  items.value.some((it: Session) => !it.current),
);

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
  loading.value = true;
  try {
    items.value = await listMySessionsApi();
  } catch {
    message.error('加载登录设备失败');
  } finally {
    loading.value = false;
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

onMounted(load);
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

      <Spin :spinning="loading">
        <Table
          v-if="items.length > 0"
          :columns="columns"
          :data-source="items"
          :pagination="false"
          :scroll="{ x: 900 }"
          row-key="sessionId"
          size="middle"
        >
          <template #bodyCell="{ column, record }">
            <template v-if="column.key === 'userAgent'">
              <div class="flex items-center gap-2">
                <Tag v-if="record.current" color="green">当前设备</Tag>
                <span :title="record.userAgent">{{
                  record.userAgent || '未知客户端'
                }}</span>
              </div>
              <div v-if="clientTags(record.clientIds).length > 0" class="mt-1">
                <Tag
                  v-for="c in clientTags(record.clientIds)"
                  :key="c"
                  color="blue"
                >
                  {{ c }}
                </Tag>
              </div>
            </template>
            <template v-else-if="column.key === 'lastSeen'">
              {{ fmt(record.lastSeen) }}
            </template>
            <template v-else-if="column.key === 'action'">
              <Popconfirm
                title="踢出后该设备需重新登录，确定？"
                @confirm="revokeOne(record as Session)"
              >
                <Button type="link" danger size="small">踢出</Button>
              </Popconfirm>
            </template>
          </template>
        </Table>

        <Empty v-else-if="!loading" description="暂无活跃设备" />
      </Spin>
    </Card>
  </Page>
</template>
