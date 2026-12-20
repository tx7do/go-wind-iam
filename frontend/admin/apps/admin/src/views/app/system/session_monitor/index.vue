<script lang="ts" setup>
import type { VxeGridProps } from '#/adapter/vxe-table';
import type { TableAction } from '#/components/TableActions.vue';
import type { Session } from '#/generated/api/admin/service/v1';

import { h, ref } from 'vue';

import { Page } from '@vben/common-ui';
import { createIconifyIcon, LucideRefreshCw } from '@vben/icons';

import { Tag } from 'ant-design-vue';
import dayjs from 'dayjs';

import { useVbenVxeGrid } from '#/adapter/vxe-table';
import { fetchAllSessions, revokeAnySessionApi } from '#/api';
import TableActions from '#/components/TableActions.vue';
import { $t } from '#/locales';

defineOptions({ name: 'SessionMonitor' });

const LuMonitorCheck = createIconifyIcon('lucide:monitor-check');
const LuGlobe = createIconifyIcon('lucide:globe');
const LuPower = createIconifyIcon('lucide:power');

/**
 * 在线会话监控（平台管理员"安全运维"视图）：
 * 全量在线会话按最后活跃倒序（core Redis 全局 SCAN，上限 500，前端客户端分页），
 * 支持强制下线任一会话（连带 refresh 失效 + back-channel 通知已授权应用）。
 */
const loading = ref(false);
const sessions = ref<Session[]>([]);

const gridOptions: VxeGridProps<Session> = {
  toolbarConfig: { refresh: false, zoom: true, custom: false, export: false },
  height: 'auto',
  pagerConfig: { pageSize: 20 },
  rowConfig: { isHover: true, keyField: 'sessionId' },
  stripe: true,
  proxyConfig: {
    ajax: {
      // 全量接口一次拉回（上限 500），前端按页切片并回填 total
      query: async ({ page }) => {
        sessions.value = await fetchAllSessions();
        const start = (page.currentPage - 1) * page.pageSize;
        return {
          total: sessions.value.length,
          items: sessions.value.slice(start, start + page.pageSize),
        };
      },
    },
  },
  columns: [
    {
      title: $t('page.sessionMonitor.username'),
      field: 'username',
      fixed: 'left',
      minWidth: 130,
    },
    { title: $t('page.sessionMonitor.ip'), field: 'ip', width: 130 },
    {
      title: $t('page.sessionMonitor.location'),
      field: 'location',
      width: 150,
      formatter: ({ cellValue }) => cellValue || '-',
    },
    {
      title: $t('page.sessionMonitor.authMethod'),
      field: 'authMethod',
      width: 110,
      slots: { default: 'authMethod' },
    },
    {
      title: $t('page.sessionMonitor.clientIds'),
      field: 'clientIds',
      minWidth: 180,
      slots: { default: 'clientIds' },
    },
    {
      title: $t('page.sessionMonitor.userAgent'),
      field: 'userAgent',
      minWidth: 200,
      showOverflow: 'tooltip',
      formatter: ({ cellValue }) => cellValue || '-',
    },
    {
      title: $t('page.sessionMonitor.createdAt'),
      field: 'createdAt',
      formatter: 'formatDateTime',
      width: 160,
    },
    {
      title: $t('page.sessionMonitor.lastSeen'),
      field: 'lastSeen',
      slots: { default: 'lastSeen' },
      width: 160,
    },
    {
      title: $t('ui.table.action'),
      field: 'action',
      fixed: 'right',
      slots: { default: 'action' },
      width: 110,
    },
  ],
};

const [Grid, gridApi] = useVbenVxeGrid({ gridOptions });

function load() {
  void gridApi.query();
}

function formatTime(value?: string): string {
  if (!value) return '-';
  const parsed = dayjs(value);
  return parsed.isValid() ? parsed.format('YYYY-MM-DD HH:mm:ss') : value;
}

function buildRowActions(row: Session): TableAction[] {
  return [
    {
      key: 'revoke',
      label: $t('page.sessionMonitor.revoke'),
      icon: h(LuPower),
      danger: true,
      confirm: {
        title: $t('page.sessionMonitor.revokeConfirm', {
          username: row.username ?? '',
        }),
      },
      onClick: () => handleRevoke(row),
    },
  ];
}

async function handleRevoke(row: Session) {
  try {
    await revokeAnySessionApi(row.sessionId ?? '', row.userId ?? '');
    await load();
  } catch (error: any) {
    console.error('[session-monitor] revoke failed', error);
  }
}
</script>

<template>
  <Page auto-content-height>
    <Grid :table-title="$t('page.sessionMonitor.moduleName')">
      <template #toolbar-tools>
        <a-button :loading="loading" @click="load">
          <template #icon>
            <LucideRefreshCw />
          </template>
          {{ $t('common.refresh') }}
        </a-button>
      </template>
      <template #authMethod="{ row }">
        <Tag v-if="row.authMethod" color="geekblue">{{ row.authMethod }}</Tag>
        <span v-else>-</span>
      </template>
      <template #clientIds="{ row }">
        <Tag
          v-for="c in row.clientIds ?? []"
          :key="c"
          class="mb-0"
          color="cyan"
        >
          {{ c }}
        </Tag>
        <span v-if="(row.clientIds ?? []).length === 0">-</span>
      </template>
      <template #lastSeen="{ row }">
        <span class="flex items-center gap-1">
          <LuMonitorCheck class="text-success size-3.5" v-if="row.lastSeen" />
          {{ formatTime(row.lastSeen) }}
        </span>
      </template>
      <template #action="{ row }">
        <TableActions :row="row" :actions="buildRowActions(row)" />
      </template>
    </Grid>
    <div class="text-muted-foreground mt-2 flex items-center gap-1 text-xs">
      <LuGlobe class="size-3.5" />
      {{ $t('page.sessionMonitor.hint') }}
    </div>
  </Page>
</template>
