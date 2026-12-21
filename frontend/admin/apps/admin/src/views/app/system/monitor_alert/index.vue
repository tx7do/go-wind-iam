<script lang="ts" setup>
import type { VxeGridProps } from '#/adapter/vxe-table';
import type { TableAction } from '#/components/TableActions.vue';
import type {
  AlertSeverity,
  Comparator,
  MetricType,
  MonitorAlertRule,
} from '#/api';

import { h, onMounted, ref } from 'vue';

import { Page } from '@vben/common-ui';
import { createIconifyIcon, LucideRefreshCw, LucideTrash2 } from '@vben/icons';

import { message, Tag } from 'ant-design-vue';

import { useVbenVxeGrid } from '#/adapter/vxe-table';
import {
  deleteMonitorAlertRule,
  evaluateMonitorMetrics,
  fetchMonitorAlertRules,
  monitorComparatorToSymbol,
  monitorMetricToName,
  monitorSeverityToName,
} from '#/api';
import TableActions from '#/components/TableActions.vue';
import { $t } from '#/locales';
import AlertRuleEditor from './rule-editor-modal.vue';

defineOptions({ name: 'MonitorAlertManagement' });

const LuBell = createIconifyIcon('lucide:bell-ring');
const LuShieldAlert = createIconifyIcon('lucide:shield-alert');
const LuUsers = createIconifyIcon('lucide:users');
const LuPencil = createIconifyIcon('lucide:pencil');

/**
 * 监控告警（平台管理员）：
 * 顶部三张指标实时值卡（登录失败 / 高危风控 / 活跃会话，Status 接口现算），
 * 下方规则表——越限且过冷却期由周期任务「monitor_alert_scan」发站内信。
 */
const rules = ref<MonitorAlertRule[]>([]);

// 指标实时值（metric → value）
const metricValues = ref<Record<string, string>>({});
// 逐规则判定（ruleId → 当前值/是否越限）
const ruleValues = ref<Record<string, string>>({});
const breachState = ref<Record<string, boolean>>({});

const severityColor: Record<string, string> = {
  SEVERITY_INFO: 'blue',
  SEVERITY_WARNING: 'orange',
  SEVERITY_CRITICAL: 'red',
};

const metricCards = ref<
  Array<{ metric: MetricType; icon: () => any; value: string }>
>([
  {
    icon: () => h(LuShieldAlert),
    metric: 'METRIC_FAILED_LOGINS',
    value: '-',
  },
  { icon: () => h(LuBell), metric: 'METRIC_HIGH_RISK_EVENTS', value: '-' },
  { icon: () => h(LuUsers), metric: 'METRIC_ACTIVE_SESSIONS', value: '-' },
]);

const gridOptions: VxeGridProps<MonitorAlertRule> = {
  toolbarConfig: { refresh: false, zoom: true, custom: false, export: false },
  height: 'auto',
  pagerConfig: { pageSize: 20 },
  rowConfig: { isHover: true, keyField: 'id' },
  stripe: true,
  proxyConfig: {
    ajax: {
      // 规则量级小：全量一次拉回，前端按页切片
      query: async ({ page }) => {
        const resp = await fetchMonitorAlertRules();
        rules.value = resp.items ?? [];
        const start = (page.currentPage - 1) * page.pageSize;
        return {
          total: rules.value.length,
          items: rules.value.slice(start, start + page.pageSize),
        };
      },
    },
  },
  columns: [
    {
      title: $t('page.monitorAlert.ruleName'),
      field: 'name',
      fixed: 'left',
      minWidth: 160,
    },
    {
      title: $t('page.monitorAlert.metric'),
      field: 'metric',
      width: 170,
      slots: { default: 'metric' },
    },
    {
      title: $t('page.monitorAlert.condition'),
      field: 'threshold',
      width: 140,
      slots: { default: 'condition' },
    },
    {
      title: $t('page.monitorAlert.windowMinutes'),
      field: 'windowMinutes',
      width: 110,
      formatter: ({ row }) =>
        row.metric === 'METRIC_ACTIVE_SESSIONS'
          ? '-'
          : `${row.windowMinutes ?? 60} ${$t('page.monitorAlert.minutes')}`,
    },
    {
      title: $t('page.monitorAlert.severity'),
      field: 'severity',
      width: 100,
      slots: { default: 'severity' },
    },
    {
      title: $t('page.monitorAlert.cooldownMinutes'),
      field: 'cooldownMinutes',
      width: 110,
      formatter: ({ cellValue }) =>
        `${cellValue ?? 60} ${$t('page.monitorAlert.minutes')}`,
    },
    {
      title: $t('page.monitorAlert.currentValue'),
      field: 'currentValue',
      width: 110,
      slots: { default: 'currentValue' },
    },
    {
      title: $t('page.monitorAlert.enabled'),
      field: 'isEnabled',
      width: 90,
      slots: { default: 'enabled' },
    },
    {
      title: $t('page.monitorAlert.lastFiredAt'),
      field: 'lastFiredAt',
      width: 160,
      slots: { default: 'lastFiredAt' },
    },
    {
      title: $t('ui.table.action'),
      field: 'action',
      fixed: 'right',
      slots: { default: 'action' },
      width: 140,
    },
  ],
};

const [Grid, gridApi] = useVbenVxeGrid({ gridOptions });

const editor = ref();

async function loadStatus() {
  try {
    const resp = await evaluateMonitorMetrics();
    const values: Record<string, string> = {};
    for (const m of resp.metrics ?? []) {
      if (m.metric) values[m.metric] = m.value ?? '0';
    }
    metricValues.value = values;
    for (const card of metricCards.value) {
      card.value = values[card.metric] ?? '-';
    }
    const currents: Record<string, string> = {};
    const breaches: Record<string, boolean> = {};
    for (const r of resp.rules ?? []) {
      if (r.ruleId) {
        currents[r.ruleId] = r.currentValue ?? '0';
        breaches[r.ruleId] = Boolean(r.breached);
      }
    }
    ruleValues.value = currents;
    breachState.value = breaches;
  } catch (error: any) {
    console.error('[monitor-alert] status failed', error);
  }
}

function load() {
  void gridApi.query();
  void loadStatus();
}

function openCreate() {
  editor.value?.open();
}

function openEdit(row: MonitorAlertRule) {
  editor.value?.open(row);
}

function buildRowActions(row: MonitorAlertRule): TableAction[] {
  return [
    {
      key: 'edit',
      label: $t('common.edit'),
      icon: h(LuPencil),
      onClick: () => openEdit(row),
    },
    {
      key: 'delete',
      label: $t('common.delete'),
      icon: h(LucideTrash2),
      danger: true,
      confirm: {
        title: $t('page.monitorAlert.deleteConfirm', {
          name: row.name ?? '',
        }),
      },
      onClick: () => handleDelete(row),
    },
  ];
}

async function handleDelete(row: MonitorAlertRule) {
  try {
    await deleteMonitorAlertRule(row.id ?? '');
    message.success($t('page.monitorAlert.deleteSuccess'));
    load();
  } catch (error: any) {
    console.error('[monitor-alert] delete failed', error);
  }
}

function severityLabel(value?: AlertSeverity) {
  return monitorSeverityToName(value, (key) => $t(key));
}

function metricLabel(value?: MetricType) {
  return monitorMetricToName(value, (key) => $t(key));
}

function comparatorSymbol(value?: Comparator) {
  return monitorComparatorToSymbol(value);
}

function formatTime(value?: string) {
  if (!value) return '-';
  const d = new Date(value);
  return Number.isNaN(d.getTime())
    ? value
    : d.toLocaleString('sv-SE').replace('T', ' ');
}

onMounted(load);
</script>

<template>
  <Page auto-content-height>
    <div class="mb-3 grid grid-cols-3 gap-3 max-md:grid-cols-1">
      <div
        v-for="card in metricCards"
        :key="card.metric"
        class="border-border bg-card flex items-center gap-3 rounded-lg border p-4"
      >
        <component :is="card.icon()" class="text-primary size-6" />
        <div>
          <div class="text-muted-foreground text-xs">
            {{ metricLabel(card.metric) }}
          </div>
          <div class="text-xl font-semibold">{{ card.value }}</div>
        </div>
      </div>
    </div>

    <Grid :table-title="$t('page.monitorAlert.moduleName')">
      <template #toolbar-tools>
        <div class="toolbar-tools flex items-center gap-2">
          <a-button @click="load">
            <template #icon>
              <LucideRefreshCw />
            </template>
            {{ $t('page.monitorAlert.evaluateNow') }}
          </a-button>
          <a-button type="primary" @click="openCreate">
            {{ $t('page.monitorAlert.create') }}
          </a-button>
        </div>
      </template>
      <template #metric="{ row }">
        {{ metricLabel(row.metric) }}
      </template>
      <template #condition="{ row }">
        <span
          :class="
            breachState[row.id ?? ''] ? 'text-destructive font-medium' : ''
          "
        >
          {{ comparatorSymbol(row.comparator) }} {{ row.threshold }}
        </span>
      </template>
      <template #severity="{ row }">
        <Tag :color="severityColor[row.severity] ?? 'default'">
          {{ severityLabel(row.severity) }}
        </Tag>
      </template>
      <template #currentValue="{ row }">
        <span
          v-if="row.isEnabled && ruleValues[row.id ?? ''] !== undefined"
          :class="
            breachState[row.id ?? '']
              ? 'text-destructive font-semibold'
              : ''
          "
        >
          {{ breachState[row.id ?? ''] ? '⚠ ' : ''
          }}{{ ruleValues[row.id ?? ''] }}
        </span>
        <span v-else class="text-muted-foreground">-</span>
      </template>
      <template #enabled="{ row }">
        <Tag v-if="row.isEnabled" color="success">
          {{ $t('enum.enable.true') }}
        </Tag>
        <Tag v-else>{{ $t('enum.enable.false') }}</Tag>
      </template>
      <template #lastFiredAt="{ row }">
        {{ formatTime(row.lastFiredAt) }}
      </template>
      <template #action="{ row }">
        <TableActions :row="row" :actions="buildRowActions(row)" />
      </template>
    </Grid>

    <div class="text-muted-foreground mt-2 flex items-center gap-1 text-xs">
      <LuBell class="size-3.5" />
      {{ $t('page.monitorAlert.hint') }}
    </div>

    <AlertRuleEditor ref="editor" @saved="load" />
  </Page>
</template>
