<script lang="ts" setup>
import { computed, onMounted, reactive, ref } from 'vue';

import { Page } from '@vben/common-ui';
import { LucideRefreshCw } from '@vben/icons';

import {
  Alert,
  Button,
  Card,
  notification,
  Spin,
  Switch,
  Tag,
} from 'ant-design-vue';

import { fetchRiskPolicy, type RiskPolicy, updateRiskPolicy } from '#/api';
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

onMounted(loadPolicy);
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
    </div>
  </Page>
</template>
