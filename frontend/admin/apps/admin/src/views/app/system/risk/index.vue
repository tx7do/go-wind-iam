<script lang="ts" setup>
import type { VxeGridProps } from '#/adapter/vxe-table';
import type {
  RiskEvent,
  RiskEventQuery,
  RiskPolicy,
  RiskTenantOverride,
} from '#/api';

import { computed, h, onMounted, reactive, ref } from 'vue';

import { Page } from '@vben/common-ui';
import { LucideRefreshCw, LucideTrash2 } from '@vben/icons';

import {
  Input as AInput,
  Alert,
  Button,
  Card,
  notification,
  Switch,
  Tag,
} from 'ant-design-vue';

import { useVbenVxeGrid } from '#/adapter/vxe-table';
import {
  fetchRiskEvents,
  fetchRiskPolicy,
  riskReasonToText,
  updateRiskPolicy,
} from '#/api';
import TableActions, { type TableAction } from '#/components/TableActions.vue';
import { $t } from '#/locales';

// 自适应风控策略（configs/authenticator.yaml 的 risk 段）。
// 默认值由后端 pkg/risk 提供（阈值 40/80、失败权重 10 等），这里只做展示与编辑。
const form = reactive<RiskPolicy>({
  enabled: false,
  thresholdMfa: 0,
  thresholdDeny: 0,
  failWeight: 0,
  failCap: 0,
  distinctIpWeight: 0,
  newDeviceWeight: 0,
  newIpWeight: 0,
  observeOnly: false,
  tenantOverrides: {},
});

const loading = ref(false);
const saving = ref(false);
const editable = ref(true);

const hasEnabled = computed(() => form.enabled);

const weightFields = [
  { field: 'failWeight', label: $t('page.risk.failWeight') },
  { field: 'failCap', label: $t('page.risk.failCap') },
  { field: 'distinctIpWeight', label: $t('page.risk.distinctIpWeight') },
  { field: 'newDeviceWeight', label: $t('page.risk.newDeviceWeight') },
  { field: 'newIpWeight', label: $t('page.risk.newIpWeight') },
] as const;

async function loadPolicy() {
  loading.value = true;
  try {
    const resp = await fetchRiskPolicy();
    Object.assign(form, resp.policy);
    editable.value = resp.editable !== false;
  } catch {
    notification.error({ message: $t('page.risk.loadFailed') });
  } finally {
    loading.value = false;
  }
}

async function handleSave() {
  saving.value = true;
  try {
    const resp = await updateRiskPolicy({ ...form });
    Object.assign(form, resp.policy);
    notification.success({ message: $t('page.risk.saveSuccess') });
  } catch {
    notification.error({ message: $t('page.risk.saveFailed') });
  } finally {
    saving.value = false;
  }
}

async function handleToggle(checked: any) {
  form.enabled = Boolean(checked);
  await handleSave();
}

async function handleObserveToggle(checked: any) {
  form.observeOnly = Boolean(checked);
  await handleSave();
}

// ── 租户例外 ──
const overrideRows = ref<
  Array<{ enabled?: boolean; observeOnly?: boolean; tenantId: string }>
>([]);

const overrideGridOptions: VxeGridProps<{
  enabled?: boolean;
  observeOnly?: boolean;
  tenantId: string;
}> = {
  height: 'auto',
  toolbarConfig: {
    custom: false,
    export: false,
    import: false,
    refresh: false,
    zoom: false,
  },
  pagerConfig: { enabled: false },
  rowConfig: { isHover: true },
  stripe: true,
  data: [],
  columns: [
    {
      title: $t('page.risk.colTenantId'),
      field: 'tenantId',
      width: 160,
      slots: { default: 'tenantId' },
    },
    {
      title: $t('page.risk.colEnabled'),
      field: 'enabled',
      width: 130,
      slots: { default: 'overrideEnabled' },
    },
    {
      title: $t('page.risk.colObserveOnly'),
      field: 'observeOnly',
      width: 130,
      slots: { default: 'observeOnly' },
    },
    {
      title: $t('page.risk.colAction'),
      field: 'action',
      width: 90,
      slots: { default: 'overrideAction' },
    },
  ],
};

const [OverrideGrid, overrideGridApi] = useVbenVxeGrid({
  gridOptions: overrideGridOptions,
});

function syncOverrideRows() {
  overrideRows.value = Object.entries(form.tenantOverrides ?? {}).map(
    ([tenantId, ov]: [string, RiskTenantOverride]) => ({
      tenantId,
      enabled: ov.enabled,
      observeOnly: ov.observeOnly,
    }),
  );
  overrideGridApi.setGridOptions({ data: overrideRows.value });
}

function writeOverridesBack() {
  const map: Record<string, RiskTenantOverride> = {};
  for (const row of overrideRows.value) {
    const tid = row.tenantId.trim();
    if (!tid) continue;
    map[tid] = {};
    if (row.enabled !== undefined) map[tid]!.enabled = row.enabled;
    if (row.observeOnly !== undefined) map[tid]!.observeOnly = row.observeOnly;
  }
  form.tenantOverrides = map;
}

function addOverrideRow() {
  overrideRows.value.push({ tenantId: '', enabled: true, observeOnly: false });
  overrideGridApi.setGridOptions({ data: overrideRows.value });
}

function removeOverrideRow(row: {
  enabled?: boolean;
  observeOnly?: boolean;
  tenantId: string;
}) {
  const index = overrideRows.value.indexOf(row);
  if (index === -1) return;
  overrideRows.value.splice(index, 1);
  writeOverridesBack();
  overrideGridApi.setGridOptions({ data: overrideRows.value });
}

function buildOverrideActions(row: {
  enabled?: boolean;
  observeOnly?: boolean;
  tenantId: string;
}): TableAction[] {
  return [
    {
      key: 'remove',
      label: $t('page.risk.remove'),
      icon: h(LucideTrash2),
      danger: true,
      confirm: { title: $t('page.risk.removeOverrideConfirm') },
      onClick: () => removeOverrideRow(row),
    },
  ];
}

// ── 风控事件 ──
const eventQuery = reactive<RiskEventQuery>({
  page: 1,
  pageSize: 10,
  username: '',
});

const eventsGridOptions: VxeGridProps<RiskEvent> = {
  toolbarConfig: {
    custom: false,
    export: false,
    import: false,
    refresh: false,
    zoom: false,
  },
  pagerConfig: { pageSize: 10 },
  rowConfig: { isHover: true, keyField: 'id' },
  stripe: true,
  proxyConfig: {
    ajax: {
      query: async ({ page }) => {
        try {
          const resp = await fetchRiskEvents({
            ...eventQuery,
            page: page.currentPage,
            pageSize: page.pageSize,
          });
          return { items: resp.items ?? [], total: Number(resp.total ?? 0) };
        } catch {
          notification.error({ message: $t('page.risk.loadEventsFailed') });
          return { items: [], total: 0 };
        }
      },
    },
  },
  columns: [
    {
      title: $t('page.risk.colTime'),
      field: 'createdAt',
      width: 160,
      slots: { default: 'eventCreatedAt' },
    },
    { title: $t('page.risk.colUsername'), field: 'username', width: 140 },
    {
      title: $t('page.risk.colLevel'),
      field: 'level',
      width: 110,
      slots: { default: 'eventLevel' },
    },
    { title: $t('page.risk.colScore'), field: 'score', width: 80 },
    {
      title: $t('page.risk.colReason'),
      field: 'reason',
      slots: { default: 'eventReason' },
    },
    { title: $t('page.risk.colIp'), field: 'ip', width: 130 },
    {
      title: $t('page.risk.colResult'),
      field: 'result',
      width: 140,
      slots: { default: 'eventResult' },
    },
  ],
};

const [EventsGrid, eventsGridApi] = useVbenVxeGrid({
  gridOptions: eventsGridOptions,
});

function fmtTime(v?: string): string {
  if (!v) return '-';
  const d = new Date(v);
  return Number.isNaN(d.getTime()) ? '-' : d.toLocaleString();
}

const LEVEL_COLORS: Record<string, string> = {
  high: 'red',
  medium: 'orange',
  low: 'blue',
};

const levelColor = (level?: string) => LEVEL_COLORS[level ?? ''] ?? 'default';

function searchEvents() {
  // 回第一页查
  void eventsGridApi.query();
}

function refreshEvents() {
  // 保持当前页刷新
  void eventsGridApi.reload();
}

onMounted(() => {
  loadPolicy().then(syncOverrideRows);
});
</script>

<template>
  <Page auto-content-height>
    <div class="flex h-full flex-col gap-3">
      <Card :loading="loading" :title="$t('page.risk.moduleName')">
        <template #extra>
          <Button :loading="saving" type="primary" @click="handleSave">
            {{ $t('ui.button.save') }}
          </Button>
          <Button class="ml-2" @click="loadPolicy">
            <LucideRefreshCw class="mr-1" />
            {{ $t('page.risk.refresh') }}
          </Button>
        </template>

        <Alert
          class="mb-4"
          :message="$t('page.risk.tip')"
          show-icon
          type="info"
        />

        <div class="mb-4 flex flex-wrap items-center gap-4">
          <span class="flex items-center gap-2">
            {{ $t('page.risk.enabled') }}:
            <Switch
              :checked="form.enabled"
              :disabled="!editable"
              :loading="saving"
              @change="handleToggle"
            />
            <Tag :color="hasEnabled ? 'green' : 'default'">
              {{ hasEnabled ? $t('page.risk.on') : $t('page.risk.off') }}
            </Tag>
          </span>
          <span class="flex items-center gap-2">
            {{ $t('page.risk.observeOnly') }}:
            <Switch
              :checked="form.observeOnly"
              :disabled="!editable"
              @change="handleObserveToggle"
            />
            <Tag :color="form.observeOnly ? 'orange' : 'default'">
              {{
                form.observeOnly
                  ? $t('page.risk.observeOn')
                  : $t('page.risk.observeOff')
              }}
            </Tag>
          </span>
          <span v-if="!hasEnabled" class="text-sm text-gray-500">
            {{ $t('page.risk.disabledTip') }}
          </span>
        </div>

        <div class="grid grid-cols-1 gap-4 md:grid-cols-2">
          <div>
            <div class="mb-1 text-sm text-gray-600">
              {{ $t('page.risk.thresholdMfa') }}
            </div>
            <a-input-number
              v-model:value="form.thresholdMfa"
              :disabled="!editable"
              :min="0"
              :precision="0"
              class="w-full"
            />
          </div>
          <div>
            <div class="mb-1 text-sm text-gray-600">
              {{ $t('page.risk.thresholdDeny') }}
            </div>
            <a-input-number
              v-model:value="form.thresholdDeny"
              :disabled="!editable"
              :min="0"
              :precision="0"
              class="w-full"
            />
          </div>
          <div v-for="f in weightFields" :key="f.field">
            <div class="mb-1 text-sm text-gray-600">{{ f.label }}</div>
            <a-input-number
              v-model:value="form[f.field]"
              :disabled="!editable"
              :min="0"
              :precision="0"
              class="w-full"
            />
          </div>
        </div>
      </Card>

      <Card :title="$t('page.risk.overridesTitle')" :bordered="false">
        <Alert
          class="mb-3"
          :message="$t('page.risk.overridesTip')"
          show-icon
          type="info"
        />
        <div class="mb-2">
          <Button :disabled="!editable" size="small" @click="addOverrideRow">
            {{ $t('page.risk.addOverride') }}
          </Button>
        </div>
        <template v-if="overrideRows.length > 0">
          <OverrideGrid>
            <template #tenantId="{ row }">
              <AInput
                v-model:value="row.tenantId"
                :disabled="!editable"
                :placeholder="$t('page.risk.tenantIdPlaceholder')"
                style="width: 120px"
                @blur="writeOverridesBack"
              />
            </template>
            <template #overrideEnabled="{ row }">
              <Switch
                :checked="row.enabled"
                :disabled="!editable"
                size="small"
                @change="
                  (v: any) => {
                    row.enabled = Boolean(v);
                    writeOverridesBack();
                  }
                "
              />
            </template>
            <template #observeOnly="{ row }">
              <Switch
                :checked="row.observeOnly"
                :disabled="!editable"
                size="small"
                @change="
                  (v: any) => {
                    row.observeOnly = Boolean(v);
                    writeOverridesBack();
                  }
                "
              />
            </template>
            <template #overrideAction="{ row }">
              <TableActions :row="row" :actions="buildOverrideActions(row)" />
            </template>
          </OverrideGrid>
        </template>
        <p v-else class="text-sm text-gray-500">
          {{ $t('page.risk.noOverrides') }}
        </p>
      </Card>

      <Card :title="$t('page.risk.eventsTitle')" :bordered="false">
        <div class="mb-3 flex flex-wrap items-center gap-2">
          <AInput
            v-model:value="eventQuery.username"
            :placeholder="$t('page.risk.usernamePlaceholder')"
            style="width: 200px"
            @press-enter="searchEvents"
          />
          <Button size="small" type="primary" @click="searchEvents">
            {{ $t('page.risk.search') }}
          </Button>
          <Button size="small" @click="refreshEvents">
            <LucideRefreshCw class="mr-1" />
            {{ $t('page.risk.refresh') }}
          </Button>
        </div>
        <EventsGrid>
          <template #eventCreatedAt="{ row }">
            {{ fmtTime(row.createdAt) }}
          </template>
          <template #eventLevel="{ row }">
            <Tag :color="levelColor(row.level)">{{ row.level }}</Tag>
          </template>
          <template #eventReason="{ row }">
            <!-- 原始信号串留 title 悬浮（审计对照原文） -->
            <span :title="row.reason">
              {{ riskReasonToText(row.reason) || '-' }}
            </span>
          </template>
          <template #eventResult="{ row }">
            <Tag v-if="row.observeOnly" color="orange">
              {{ $t('page.risk.observed') }}
            </Tag>
            <Tag v-else-if="row.deny" color="red">
              {{ $t('page.risk.denied') }}
            </Tag>
            <Tag v-else-if="row.requireMfa" color="blue">
              {{ $t('page.risk.mfaRequired') }}
            </Tag>
            <Tag v-else color="green">{{ $t('page.risk.allowed') }}</Tag>
          </template>
        </EventsGrid>
      </Card>
    </div>
  </Page>
</template>
