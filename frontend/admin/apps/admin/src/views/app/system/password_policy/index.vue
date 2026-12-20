<script lang="ts" setup>
import { onMounted, reactive, ref } from 'vue';

import { Page } from '@vben/common-ui';

import { message, notification, Switch } from 'ant-design-vue';

import { fetchPasswordPolicy, updatePasswordPolicy } from '#/api';
import { $t } from '#/locales';

defineOptions({ name: 'PasswordPolicyManagement' });

/**
 * 密码策略（authenticator.yaml 的 password_policy 段）：
 * 覆盖创建 / 修改 / 重置全部密码写入路径；保存后立即生效（core 现读现校验）。
 */
const loading = ref(false);
const saving = ref(false);
const editable = ref(true);

const form = reactive({
  minLength: 8,
  requireUppercase: false,
  requireLowercase: false,
  requireDigit: false,
  requireSpecial: false,
});

async function load() {
  loading.value = true;
  try {
    const resp = await fetchPasswordPolicy();
    editable.value = resp.editable;
    Object.assign(form, {
      minLength: resp.policy.minLength ?? 8,
      requireUppercase: Boolean(resp.policy.requireUppercase),
      requireLowercase: Boolean(resp.policy.requireLowercase),
      requireDigit: Boolean(resp.policy.requireDigit),
      requireSpecial: Boolean(resp.policy.requireSpecial),
    });
  } catch (error: any) {
    console.error('[password-policy] load failed', error);
  } finally {
    loading.value = false;
  }
}

async function handleSave() {
  if (form.minLength < 6 || form.minLength > 128) {
    message.error($t('page.passwordPolicy.lengthRange'));
    return;
  }
  saving.value = true;
  try {
    await updatePasswordPolicy({ ...form });
    notification.success({ message: $t('page.passwordPolicy.saveSuccess') });
    await load();
  } catch (error: any) {
    console.error('[password-policy] save failed', error);
    notification.error({ message: $t('page.passwordPolicy.saveFailed') });
  } finally {
    saving.value = false;
  }
}

function switchProps(
  key:
    | 'requireDigit'
    | 'requireLowercase'
    | 'requireSpecial'
    | 'requireUppercase',
) {
  return {
    checked: form[key],
    disabled: !editable.value,
    onChange: (v: any) => (form[key] = Boolean(v)),
  };
}

onMounted(load);
</script>

<template>
  <Page :title="$t('page.passwordPolicy.moduleName')">
    <div class="max-w-[720px]">
      <a-card :loading="loading">
        <template #title>
          {{ $t('page.passwordPolicy.moduleName') }}
        </template>
        <a-form layout="vertical">
          <a-form-item
            :help="$t('page.passwordPolicy.minLengthHint')"
            :label="$t('page.passwordPolicy.minLength')"
          >
            <a-input-number
              v-model:value="form.minLength"
              class="w-40"
              :disabled="!editable"
              :max="128"
              :min="6"
              :precision="0"
            />
          </a-form-item>

          <a-form-item :label="$t('page.passwordPolicy.complexity')">
            <div class="flex flex-col gap-2">
              <div class="flex items-center justify-between">
                <span>{{ $t('page.passwordPolicy.requireUppercase') }}</span>
                <Switch v-bind="switchProps('requireUppercase')" />
              </div>
              <div class="flex items-center justify-between">
                <span>{{ $t('page.passwordPolicy.requireLowercase') }}</span>
                <Switch v-bind="switchProps('requireLowercase')" />
              </div>
              <div class="flex items-center justify-between">
                <span>{{ $t('page.passwordPolicy.requireDigit') }}</span>
                <Switch v-bind="switchProps('requireDigit')" />
              </div>
              <div class="flex items-center justify-between">
                <span>{{ $t('page.passwordPolicy.requireSpecial') }}</span>
                <Switch v-bind="switchProps('requireSpecial')" />
              </div>
            </div>
          </a-form-item>

          <a-alert
            class="mb-3"
            show-icon
            type="info"
            :message="$t('page.passwordPolicy.effectiveHint')"
          />

          <a-button
            :disabled="!editable"
            :loading="saving"
            type="primary"
            @click="handleSave"
          >
            {{ $t('page.passwordPolicy.save') }}
          </a-button>
        </a-form>
      </a-card>
    </div>
  </Page>
</template>
