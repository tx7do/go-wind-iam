<script lang="ts" setup>
import type {
  RiskEvent,
  RiskEventQuery,
  RiskPolicy,
  RiskTenantOverride,
} from '#/api';

import { computed, onMounted, reactive, ref } from 'vue';

import { Page } from '@vben/common-ui';
import { LucideRefreshCw } from '@vben/icons';

import {
  Input as AInput,
  Alert,
  Button,
  Card,
  notification,
  Popconfirm,
  Spin,
  Switch,
  Table,
  Tag,
} from 'ant-design-vue';

import { fetchRiskEvents, fetchRiskPolicy, updateRiskPolicy } from '#/api';
import { $t } from '#/locales';

// 自适应风控策略（configs/authenticator.yaml 的 risk 段）。
// 默认值由后端 pkg/risk 提供（阈值 40/80、失败权重 10 等），这里只做展示与编辑。
const form = reactive<RiskPolicy>({
  enabled: false,
  threshold_mfa: 0,
  threshold_deny: 0,
  fail_weight: 0,
  fail_cap: 0,
  distinct_ip_weight: 0,
  new_device_weight: 0,
  new_ip_weight: 0,
  observe_only: false,
  tenant_overrides: {},
});

const loading = ref(false);
const saving = ref(false);
const editable = ref(true);

const hasEnabled = computed(() => form.enabled);

const weightFields = [
  { field: 'fail_weight', label: $t('page.risk.failWeight') },
  { field: 'fail_cap', label: $t('page.risk.failCap') },
  { field: 'distinct_ip_weight', label: $t('page.risk.distinctIpWeight') },
  { field: 'new_device_weight', label: $t('page.risk.newDeviceWeight') },
  { field: 'new_ip_weight', label: $t('page.risk.newIpWeight') },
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
  form.observe_only = Boolean(checked);
  await handleSave();
}

// ── 租户例外 ──
const overrideRows = ref<
  Array<{ enabled?: boolean; observeOnly?: boolean; tenantId: string }>
>([]);

function syncOverrideRows() {
  overrideRows.value = Object.entries(form.tenant_overrides ?? {}).map(
    ([tenantId, ov]: [string, RiskTenantOverride]) => ({
      tenantId,
      enabled: ov.enabled,
      observeOnly: ov.observe_only,
    }),
  );
}

function writeOverridesBack() {
  const map: Record<string, RiskTenantOverride> = {};
  for (const row of overrideRows.value) {
    const tid = row.tenantId.trim();
    if (!tid) continue;
    map[tid] = {};
    if (row.enabled !== undefined) map[tid]!.enabled = row.enabled;
    if (row.observeOnly !== undefined) map[tid]!.observe_only = row.observeOnly;
  }
  form.tenant_overrides = map;
}

function addOverrideRow() {
  overrideRows.value.push({ tenantId: '', enabled: true, observeOnly: false });
}

function removeOverrideRow(index: number) {
  overrideRows.value.splice(index, 1);
  writeOverridesBack();
}

const overrideColumns = [
  { title: $t('page.risk.colTenantId'), key: 'tenantId', width: 160 },
  { title: $t('page.risk.colEnabled'), key: 'enabled', width: 130 },
  { title: $t('page.risk.colObserveOnly'), key: 'observeOnly', width: 130 },
  { title: $t('page.risk.colAction'), key: 'action', width: 90 },
];

// ── 风控事件 ──
const eventsLoading = ref(false);
const events = ref<RiskEvent[]>([]);
const eventsTotal = ref(0);
const eventQuery = reactive<RiskEventQuery>({
  page: 1,
  pageSize: 10,
  username: '',
  level: '',
});

const eventColumns = [
  {
    title: $t('page.risk.colTime'),
    dataIndex: 'createdAt',
    key: 'createdAt',
    width: 160,
  },
  {
    title: $t('page.risk.colUsername'),
    dataIndex: 'username',
    key: 'username',
    width: 140,
  },
  { title: $t('page.risk.colLevel'), key: 'level', width: 110 },
  {
    title: $t('page.risk.colScore'),
    dataIndex: 'score',
    key: 'score',
    width: 80,
  },
  {
    title: $t('page.risk.colReason'),
    dataIndex: 'reason',
    key: 'reason',
    ellipsis: true,
  },
  { title: $t('page.risk.colIp'), dataIndex: 'ip', key: 'ip', width: 130 },
  { title: $t('page.risk.colResult'), key: 'result', width: 140 },
];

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

async function loadEvents() {
  eventsLoading.value = true;
  try {
    const resp = await fetchRiskEvents({ ...eventQuery });
    events.value = resp.items ?? [];
    eventsTotal.value = resp.total ?? 0;
  } catch {
    notification.error({ message: $t('page.risk.loadEventsFailed') });
  } finally {
    eventsLoading.value = false;
  }
}

function searchEvents() {
  eventQuery.page = 1;
  loadEvents();
}

onMounted(() => {
  loadPolicy().then(syncOverrideRows);
  loadEvents();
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
              :checked="form.observe_only"
              :disabled="!editable"
              @change="handleObserveToggle"
            />
            <Tag :color="form.observe_only ? 'orange' : 'default'">
              {{
                form.observe_only
                  ? $t('page.risk.observeOn')
                  : $t('page.risk.observeOff')
              }}
            </Tag>
          </span>
          <span v-if="!hasEnabled" class="text-sm text-gray-500">
            {{ $t('page.risk.disabledTip') }}
          </span>
        </div>

        <Spin :spinning="loading">
          <div class="grid grid-cols-1 gap-4 md:grid-cols-2">
            <div>
              <div class="mb-1 text-sm text-gray-600">
                {{ $t('page.risk.thresholdMfa') }}
              </div>
              <a-input-number
                v-model:value="form.threshold_mfa"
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
                v-model:value="form.threshold_deny"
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
        </Spin>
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
        <Table
          v-if="overrideRows.length > 0"
          :columns="overrideColumns"
          :data-source="overrideRows"
          :pagination="false"
          row-key="__idx"
          size="middle"
        >
          <template #bodyCell="{ column, record, index }">
            <template v-if="column.key === 'tenantId'">
              <AInput
                v-model:value="(record as any).tenantId"
                :disabled="!editable"
                :placeholder="$t('page.risk.tenantIdPlaceholder')"
                style="width: 120px"
                @blur="writeOverridesBack"
              />
            </template>
            <template v-else-if="column.key === 'enabled'">
              <Switch
                :checked="(record as any).enabled"
                :disabled="!editable"
                size="small"
                @change="
                  (v: any) => {
                    (record as any).enabled = Boolean(v);
                    writeOverridesBack();
                  }
                "
              />
            </template>
            <template v-else-if="column.key === 'observeOnly'">
              <Switch
                :checked="(record as any).observeOnly"
                :disabled="!editable"
                size="small"
                @change="
                  (v: any) => {
                    (record as any).observeOnly = Boolean(v);
                    writeOverridesBack();
                  }
                "
              />
            </template>
            <template v-else-if="column.key === 'action'">
              <Popconfirm
                :title="$t('page.risk.removeOverrideConfirm')"
                @confirm="removeOverrideRow(index)"
              >
                <Button danger size="small" type="link">
                  {{ $t('page.risk.remove') }}
                </Button>
              </Popconfirm>
            </template>
          </template>
        </Table>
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
          <AInput
            v-model:value="eventQuery.level"
            :placeholder="$t('page.risk.levelPlaceholder')"
            style="width: 140px"
            @press-enter="searchEvents"
          />
          <Button size="small" type="primary" @click="searchEvents">
            {{ $t('page.risk.search') }}
          </Button>
          <Button size="small" @click="loadEvents">
            <LucideRefreshCw class="mr-1" />
            {{ $t('page.risk.refresh') }}
          </Button>
        </div>
        <Table
          :columns="eventColumns"
          :data-source="events"
          :loading="eventsLoading"
          :pagination="{
            current: eventQuery.page,
            pageSize: eventQuery.pageSize,
            total: eventsTotal,
            showSizeChanger: false,
            onChange: (p: number) => {
              eventQuery.page = p;
              loadEvents();
            },
          }"
          row-key="id"
          size="middle"
        >
          <template #bodyCell="{ column, record }">
            <template v-if="column.key === 'createdAt'">
              {{ fmtTime((record as RiskEvent).createdAt) }}
            </template>
            <template v-else-if="column.key === 'level'">
              <Tag :color="levelColor((record as RiskEvent).level)">
                {{ (record as RiskEvent).level }}
              </Tag>
            </template>
            <template v-else-if="column.key === 'result'">
              <Tag v-if="(record as RiskEvent).observeOnly" color="orange">
                {{ $t('page.risk.observed') }}
              </Tag>
              <Tag v-else-if="(record as RiskEvent).deny" color="red">
                {{ $t('page.risk.denied') }}
              </Tag>
              <Tag v-else-if="(record as RiskEvent).requireMfa" color="blue">
                {{ $t('page.risk.mfaRequired') }}
              </Tag>
              <Tag v-else color="green">{{ $t('page.risk.allowed') }}</Tag>
            </template>
          </template>
        </Table>
      </Card>
    </div>
  </Page>
</template>
