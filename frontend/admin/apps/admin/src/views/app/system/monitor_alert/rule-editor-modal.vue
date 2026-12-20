<script lang="ts" setup>
import type { MonitorAlertRule } from '#/api';

import { ref } from 'vue';

import { useVbenModal } from '@vben/common-ui';
import { $t } from '@vben/locales';

import { message } from 'ant-design-vue';

import {
  createMonitorAlertRule,
  MONITOR_COMPARATORS,
  MONITOR_METRICS,
  MONITOR_SEVERITIES,
  updateMonitorAlertRule,
} from '#/api';

/**
 * 告警规则新建/编辑弹窗：open(rule) 传行数据为编辑，无参为新建。
 */
const editing = ref<MonitorAlertRule | null>(null);
const saving = ref(false);

const form = ref({
  cooldownMinutes: 60,
  comparator: 'COMPARATOR_GTE' as NonNullable<MonitorAlertRule['comparator']>,
  isEnabled: true,
  metric: 'METRIC_FAILED_LOGINS' as NonNullable<MonitorAlertRule['metric']>,
  name: '',
  recipientUserId: '',
  remark: '',
  severity: 'SEVERITY_WARNING' as NonNullable<MonitorAlertRule['severity']>,
  threshold: 10,
  windowMinutes: 60,
});

const emit = defineEmits<{ saved: [] }>();

const [Modal, modalApi] = useVbenModal({
  fullscreenButton: false,
  async onConfirm() {
    if (!form.value.name.trim()) {
      message.error($t('page.monitorAlert.nameRequired'));
      return;
    }
    saving.value = true;
    try {
      const data: MonitorAlertRule = {
        comparator: form.value.comparator,
        cooldownMinutes: form.value.cooldownMinutes,
        id: editing.value?.id ?? '',
        isEnabled: form.value.isEnabled,
        metric: form.value.metric,
        name: form.value.name.trim(),
        recipientUserId: form.value.recipientUserId || undefined,
        remark: form.value.remark || undefined,
        severity: form.value.severity,
        threshold: form.value.threshold,
        windowMinutes: form.value.windowMinutes,
      };
      if (editing.value?.id) {
        await updateMonitorAlertRule(editing.value.id, data);
      } else {
        await createMonitorAlertRule(data);
      }
      message.success($t('page.monitorAlert.saveSuccess'));
      modalApi.close();
      emit('saved');
    } catch (error: any) {
      console.error('[monitor-alert] save failed', error);
    } finally {
      saving.value = false;
    }
  },
  onOpenChange(isOpen: boolean) {
    if (isOpen) {
      const data = modalApi.getData<MonitorAlertRule>() as
        | MonitorAlertRule
        | undefined;
      editing.value = data ?? null;
      form.value = {
        cooldownMinutes: Number(data?.cooldownMinutes ?? 60),
        comparator: data?.comparator ?? 'COMPARATOR_GTE',
        isEnabled: data?.isEnabled ?? true,
        metric: data?.metric ?? 'METRIC_FAILED_LOGINS',
        name: data?.name ?? '',
        recipientUserId: data?.recipientUserId ?? '',
        remark: data?.remark ?? '',
        severity: data?.severity ?? 'SEVERITY_WARNING',
        threshold: Number(data?.threshold ?? 10),
        windowMinutes: Number(data?.windowMinutes ?? 60),
      };
    }
  },
});

defineExpose({
  open(rule?: MonitorAlertRule) {
    editing.value = rule ?? null;
    modalApi.setData(rule);
    modalApi.open();
  },
});
</script>

<template>
  <Modal
    :confirm-loading="saving"
    :title="
      editing?.id
        ? $t('page.monitorAlert.editTitle')
        : $t('page.monitorAlert.createTitle')
    "
    class="w-[560px]"
  >
    <a-form layout="vertical">
      <a-form-item :label="$t('page.monitorAlert.ruleName')" required>
        <a-input
          v-model:value="form.name"
          :disabled="Boolean(editing?.id)"
          :maxlength="64"
          :placeholder="$t('ui.placeholder.input')"
        />
      </a-form-item>

      <div class="grid grid-cols-2 gap-x-4">
        <a-form-item :label="$t('page.monitorAlert.metric')" required>
          <a-select v-model:value="form.metric">
            <a-select-option
              v-for="m in MONITOR_METRICS"
              :key="m.value"
              :value="m.value"
            >
              {{ $t(m.labelKey) }}
            </a-select-option>
          </a-select>
        </a-form-item>
        <a-form-item :label="$t('page.monitorAlert.severity')">
          <a-select v-model:value="form.severity">
            <a-select-option
              v-for="s in MONITOR_SEVERITIES"
              :key="s.value"
              :value="s.value"
            >
              {{ $t(s.labelKey) }}
            </a-select-option>
          </a-select>
        </a-form-item>
        <a-form-item :label="$t('page.monitorAlert.comparator')" required>
          <a-select v-model:value="form.comparator">
            <a-select-option
              v-for="c in MONITOR_COMPARATORS"
              :key="c.value"
              :value="c.value"
            >
              {{ c.label }}
            </a-select-option>
          </a-select>
        </a-form-item>
        <a-form-item :label="$t('page.monitorAlert.threshold')" required>
          <a-input-number
            v-model:value="form.threshold"
            class="w-full"
            :min="0"
            :precision="0"
          />
        </a-form-item>
        <a-form-item>
          <template #label>
            {{ $t('page.monitorAlert.windowMinutes') }}
            <span class="text-muted-foreground text-xs">
              ({{ $t('page.monitorAlert.windowHint') }})
            </span>
          </template>
          <a-input-number
            v-model:value="form.windowMinutes"
            class="w-full"
            :max="1440"
            :min="1"
            :precision="0"
          />
        </a-form-item>
        <a-form-item :label="$t('page.monitorAlert.cooldownMinutes')">
          <a-input-number
            v-model:value="form.cooldownMinutes"
            class="w-full"
            :max="10080"
            :min="0"
            :precision="0"
          />
        </a-form-item>
        <a-form-item :label="$t('page.monitorAlert.recipientUserId')">
          <a-input
            v-model:value="form.recipientUserId"
            :placeholder="$t('page.monitorAlert.recipientPlaceholder')"
          />
        </a-form-item>
        <a-form-item :label="$t('page.monitorAlert.enabled')">
          <a-switch v-model:checked="form.isEnabled" />
        </a-form-item>
      </div>

      <a-form-item :label="$t('page.monitorAlert.remark')">
        <a-textarea
          v-model:value="form.remark"
          :maxlength="255"
          :rows="2"
          :placeholder="$t('ui.placeholder.input')"
        />
      </a-form-item>
    </a-form>
  </Modal>
</template>
