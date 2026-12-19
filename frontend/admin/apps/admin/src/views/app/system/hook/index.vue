<script lang="ts" setup>
import type { VxeGridProps } from '#/adapter/vxe-table';

import { h, onMounted, ref } from 'vue';

import { Page, useVbenDrawer } from '@vben/common-ui';
import { LucideFilePenLine, LucideRefreshCw, LucideTrash2 } from '@vben/icons';

import { Button, Card, Input, notification, Switch, Tag } from 'ant-design-vue';

import { useVbenVxeGrid } from '#/adapter/vxe-table';
import {
  deleteHookConfig,
  fetchHookConfigs,
  fetchHookDeliveries,
  fetchHookHistory,
  fetchHookOverview,
  fetchHookStats,
  type HookActionStatRow,
  type HookConfigRow,
  type HookDeliveryRow,
  type HookHistoryRow,
  type HookOverview,
  toggleHooks,
} from '#/api';
import TableActions, { type TableAction } from '#/components/TableActions.vue';
import { $t } from '#/locales';

import HookConfigDrawer from './hook-config-drawer.vue';

const overview = ref<HookOverview | null>(null);
const history = ref<HookHistoryRow[]>([]);
// 持久化派发记录（sys_hook_deliveries,跨重启可回溯;按事件类型过滤分页）
const deliveries = ref<HookDeliveryRow[]>([]);
const deliveriesTotal = ref(0);
const deliveriesLoading = ref(false);
const deliveryEventType = ref('');
const deliveryPage = ref(1);
const deliveryPageSize = 10;
const configs = ref<HookConfigRow[]>([]);
const editable = ref(true);
const loading = ref(false);

async function loadAll() {
  loading.value = true;
  try {
    const [ov, hist, cfg] = await Promise.all([
      fetchHookOverview(),
      fetchHookHistory(50),
      fetchHookConfigs(),
    ]);
    overview.value = ov;
    history.value = hist.items ?? [];
    configs.value = cfg.items ?? [];
    editable.value = cfg.editable !== false;
  } catch {
    notification.error({ message: $t('page.hook.loadFailed') });
  } finally {
    loading.value = false;
  }
}

// ── 持久化派发记录 ──
async function loadDeliveries() {
  deliveriesLoading.value = true;
  try {
    const resp = await fetchHookDeliveries(
      deliveryEventType.value.trim(),
      deliveryPage.value,
      deliveryPageSize,
    );
    deliveries.value = resp.items ?? [];
    deliveriesTotal.value = Number(resp.total ?? 0);
  } catch {
    notification.error({ message: $t('page.hook.loadDeliveriesFailed') });
  } finally {
    deliveriesLoading.value = false;
  }
}

function searchDeliveries() {
  deliveryPage.value = 1;
  loadDeliveries();
}

onMounted(() => {
  loadAll();
  loadDeliveries();
});

// ── 按动作统计 ──
const statGridOptions: VxeGridProps<HookActionStatRow> = {
  height: 260,
  pagerConfig: { enabled: false },
  rowConfig: { isHover: true },
  stripe: true,
  data: [],
  columns: [
    { title: $t('page.hook.action'), field: 'action', width: 200 },
    { title: $t('page.hook.succeeded'), field: 'succeeded', width: 100 },
    { title: $t('page.hook.failed'), field: 'failed', width: 100 },
    {
      title: $t('page.hook.lastRunAt'),
      field: 'lastRunAt',
      width: 180,
      slots: { default: 'lastRunAt' },
    },
    {
      title: $t('page.hook.lastDurationMS'),
      field: 'lastDurationMs',
      width: 120,
    },
    {
      title: $t('page.hook.lastError'),
      field: 'lastError',
      showOverflow: true,
    },
  ],
};

const [StatGrid, statGridApi] = useVbenVxeGrid({
  gridOptions: statGridOptions,
});

// ── 派发历史 ──
const historyGridOptions: VxeGridProps<HookHistoryRow> = {
  height: 320,
  pagerConfig: { enabled: false },
  rowConfig: { isHover: true },
  stripe: true,
  data: [],
  columns: [
    { title: $t('page.hook.eventType'), field: 'eventType', width: 200 },
    {
      title: $t('page.hook.occurredAt'),
      field: 'occurredAt',
      width: 180,
      slots: { default: 'occurredAt' },
    },
    { title: $t('page.hook.tenantId'), field: 'tenantId', width: 100 },
    { title: $t('page.hook.subjectId'), field: 'subjectId', width: 100 },
    {
      title: $t('page.hook.results'),
      field: 'results',
      slots: { default: 'results' },
    },
  ],
};

const deliveryColumns = [
  {
    title: $t('page.hook.colTime'),
    dataIndex: 'createdAt',
    key: 'createdAt',
    width: 160,
  },
  { title: $t('page.hook.colEventType'), dataIndex: 'eventType', width: 150 },
  { title: $t('page.hook.colAction'), dataIndex: 'action', width: 150 },
  { title: $t('page.hook.colActor'), dataIndex: 'actorId', width: 100 },
  { title: $t('page.hook.colSubject'), dataIndex: 'subjectId', width: 100 },
  { title: $t('page.hook.colDuration'), dataIndex: 'durationMs', width: 100 },
  { title: $t('page.hook.colSuccess'), key: 'success', width: 90 },
  { title: $t('page.hook.colError'), key: 'error', ellipsis: true },
];

const [HistoryGrid, historyGridApi] = useVbenVxeGrid({
  gridOptions: historyGridOptions,
});

// ── 钩子配置 ──
const configGridOptions: VxeGridProps<HookConfigRow> = {
  height: 260,
  pagerConfig: { enabled: false },
  rowConfig: { isHover: true },
  stripe: true,
  data: [],
  columns: [
    { title: $t('page.hook.configName'), field: 'name', width: 200 },
    { title: $t('page.hook.eventType'), field: 'event', width: 200 },
    {
      title: $t('page.hook.configUrl'),
      field: 'url',
      showOverflow: true,
    },
    {
      title: $t('page.hook.configTimeout'),
      field: 'timeoutMs',
      width: 110,
    },
    {
      title: $t('ui.table.action'),
      field: 'action',
      fixed: 'right',
      slots: { default: 'configAction' },
      width: 160,
    },
  ],
};

const [ConfigGrid, configGridApi] = useVbenVxeGrid({
  gridOptions: configGridOptions,
});

const [ConfigDrawer, configDrawerApi] = useVbenDrawer({
  connectedComponent: HookConfigDrawer,
  onOpenChange(isOpen: boolean) {
    if (!isOpen) {
      void handleRefresh();
    }
  },
});

function openConfigDrawer(create: boolean, row?: HookConfigRow) {
  configDrawerApi.setData({ create, row });
  configDrawerApi.open();
}

function handleConfigCreate() {
  openConfigDrawer(true);
}

function handleConfigEdit(row: HookConfigRow) {
  openConfigDrawer(false, row);
}

async function handleConfigDelete(row: HookConfigRow) {
  try {
    await deleteHookConfig(String(row.name));
    notification.success({ message: $t('ui.notification.delete_success') });
    await handleRefresh();
  } catch {
    notification.error({ message: $t('ui.notification.delete_failed') });
  }
}

function buildConfigActions(): TableAction[] {
  return [
    {
      key: 'edit',
      label: $t('common.edit'),
      icon: h(LucideFilePenLine),
      onClick: handleConfigEdit,
    },
    {
      key: 'delete',
      label: $t('common.delete'),
      icon: h(LucideTrash2),
      danger: true,
      confirm: {
        title: $t('ui.text.do_you_want_delete', {
          moduleName: $t('page.hook.configModuleName'),
        }),
      },
      onClick: handleConfigDelete,
    },
  ];
}

// ── 全局开关 ──
const toggling = ref(false);

async function handleToggle(checked: any) {
  const enabled = Boolean(checked);
  toggling.value = true;
  try {
    await toggleHooks(enabled);
    notification.success({
      message: enabled
        ? $t('page.hook.toggleOnSuccess')
        : $t('page.hook.toggleOffSuccess'),
    });
    await handleRefresh();
  } catch {
    notification.error({ message: $t('page.hook.toggleFailed') });
  } finally {
    toggling.value = false;
  }
}

async function handleRefresh() {
  const [ov, stats] = await Promise.all([loadAll(), fetchHookStats()]);
  statGridApi.setGridOptions({ data: stats.items ?? [] });
  historyGridApi.setGridOptions({ data: history.value });
  configGridApi.setGridOptions({ data: configs.value });
  void ov;
}

function statsColor(stat: HookActionStatRow) {
  if (Number(stat.failed ?? 0) > 0) return 'red';
  if (Number(stat.succeeded ?? 0) > 0) return 'green';
  return 'default';
}
</script>

<template>
  <Page auto-content-height>
    <div class="flex h-full flex-col gap-3">
      <Card :loading="loading" :title="$t('page.hook.moduleName')">
        <template #extra>
          <a-button @click="handleRefresh">
            <LucideRefreshCw class="mr-1" />
            {{ $t('page.hook.refresh') }}
          </a-button>
        </template>
        <div class="mb-3 flex flex-wrap items-center gap-4">
          <span class="flex items-center gap-2">
            {{ $t('page.hook.enabled') }}:
            <Switch
              :checked="overview?.enabled ?? false"
              :loading="toggling"
              :disabled="!overview"
              @change="handleToggle"
            />
            <Tag :color="overview?.enabled ? 'green' : 'default'">
              {{ overview?.enabled ? $t('page.hook.on') : $t('page.hook.off') }}
            </Tag>
          </span>
          <span>
            {{ $t('page.hook.actionsCount') }}:
            <strong>{{ overview?.actions?.length ?? 0 }}</strong>
          </span>
          <span>
            {{ $t('page.hook.dispatched') }}:
            <strong>{{ overview?.dispatched ?? 0 }}</strong>
          </span>
          <span>
            {{ $t('page.hook.succeeded') }}:
            <strong class="text-green-600">{{
              overview?.succeeded ?? 0
            }}</strong>
          </span>
          <span>
            {{ $t('page.hook.failed') }}:
            <strong class="text-red-600">{{ overview?.failed ?? 0 }}</strong>
          </span>
        </div>
        <div class="mb-2 text-sm text-gray-500">
          {{ $t('page.hook.actions') }}:
          <Tag v-for="a in overview?.actions ?? []" :key="a" color="blue">
            {{ a }}
          </Tag>
          <span v-if="(overview?.actions ?? []).length === 0">
            {{ $t('page.hook.noActions') }}
          </span>
        </div>
      </Card>

      <Card :title="$t('page.hook.configs')">
        <template #extra>
          <a-button :disabled="!editable" @click="handleConfigCreate">
            {{ $t('ui.button.add') }}
          </a-button>
        </template>
        <ConfigGrid>
          <template #configAction="{ row }">
            <TableActions :row="row" :actions="buildConfigActions()" />
          </template>
        </ConfigGrid>
      </Card>

      <Card :title="$t('page.hook.actionStats')">
        <StatGrid>
          <template #lastRunAt="{ row }">
            <span>{{ row.lastRunAt ? row.lastRunAt : '-' }}</span>
            <Tag
              v-if="Number(row.failed ?? 0) > 0"
              class="ml-1"
              :color="statsColor(row as HookActionStatRow)"
            >
              {{ $t('page.hook.hasFailure') }}
            </Tag>
          </template>
        </StatGrid>
      </Card>

      <Card :title="$t('page.hook.history')">
        <HistoryGrid>
          <template #occurredAt="{ row }">
            {{ row.occurredAt }}
          </template>
          <template #results="{ row }">
            <span v-if="(row.results ?? []).length === 0">-</span>
            <Tag
              v-for="r in row.results"
              :key="r.action"
              :color="r.ok ? 'green' : 'red'"
              :title="r.error"
            >
              {{ r.action }} {{ r.ok ? '✓' : '✗' }}
            </Tag>
          </template>
        </HistoryGrid>
      </Card>

      <Card :title="$t('page.hook.deliveries')">
        <p class="text-muted-foreground mb-2 text-sm">
          {{ $t('page.hook.deliveriesTip') }}
        </p>
        <div class="mb-3 flex items-center gap-2">
          <Input
            v-model:value="deliveryEventType"
            :placeholder="$t('page.hook.eventTypePlaceholder')"
            style="width: 220px"
            @press-enter="searchDeliveries"
          />
          <Button size="small" type="primary" @click="searchDeliveries">
            {{ $t('page.hook.search') }}
          </Button>
          <Button size="small" @click="loadDeliveries">
            <LucideRefreshCw class="mr-1" />
            {{ $t('page.hook.refresh') }}
          </Button>
        </div>
        <a-table
          :columns="deliveryColumns"
          :data-source="deliveries"
          :loading="deliveriesLoading"
          :pagination="{
            current: deliveryPage,
            pageSize: deliveryPageSize,
            total: deliveriesTotal,
            showSizeChanger: false,
            onChange: (p: number) => {
              deliveryPage = p;
              loadDeliveries();
            },
          }"
          row-key="id"
          size="middle"
        >
          <template #bodyCell="{ column, record }">
            <template v-if="column.key === 'createdAt'">
              {{ (record as HookDeliveryRow).createdAt || '-' }}
            </template>
            <template v-else-if="column.key === 'success'">
              <Tag
                :color="(record as HookDeliveryRow).success ? 'green' : 'red'"
              >
                {{
                  (record as HookDeliveryRow).success
                    ? $t('page.hook.deliverOk')
                    : $t('page.hook.deliverFail')
                }}
              </Tag>
            </template>
            <template v-else-if="column.key === 'error'">
              <span :title="(record as HookDeliveryRow).error">
                {{ (record as HookDeliveryRow).error || '-' }}
              </span>
            </template>
          </template>
        </a-table>
      </Card>

      <ConfigDrawer />
    </div>
  </Page>
</template>
