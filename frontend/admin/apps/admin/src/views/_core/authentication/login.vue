<script lang="ts" setup>
import type { VbenFormSchema } from '@vben/common-ui';
import type { Recordable } from '@vben/types';

import { computed, onMounted, ref } from 'vue';

import { AuthenticationLogin, VbenButton, z } from '@vben/common-ui';
import { $t } from '@vben/locales';

import { Input } from 'ant-design-vue';

import {
  fetchCapabilities,
  ssoAuthorize,
  startMfaChallenge,
  verifyMfaWebauthn,
} from '#/api/composables';
import { useAuthStore } from '#/stores';
import { getAssertion, isWebAuthnSupported } from '#/utils/webauthn';

defineOptions({ name: 'Login' });

const authStore = useAuthStore();

/** 企业单点登录是否可用(仅企业构建且 license 授权 sso 能力时为真)。 */
const ssoEnabled = ref(false);
const ssoJumping = ref(false);

/** MFA 二段式:密码通过后服务端返回 mfa_operation_id,本页切到动态码步骤。 */
const mfaOperationId = ref('');
/** Passkey 可用性与请求中状态（仅支持的环境展示按钮） */
const passkeySupported = isWebAuthnSupported();
const passkeyLoading = ref(false);
const mfaCode = ref('');
const mfaError = ref('');

onMounted(async () => {
  try {
    const capabilities = await fetchCapabilities();
    ssoEnabled.value = capabilities.includes('sso');
  } catch {
    ssoEnabled.value = false;
  }
});

/**
 * 登录提交:一段式直接进后台;服务端要求二次验证时切到动态码步骤。
 * 失败（含 MFA 兑换失败）由本页提示,不触发全局登出弹窗。
 */
async function onLogin(params: Recordable<any>) {
  if (mfaOperationId.value) return;
  const resp = await authStore.authLogin(params);
  const opId = (resp as any)?.mfaOperationId;
  if (opId) {
    mfaOperationId.value = opId;
    mfaCode.value = '';
    mfaError.value = '';
  }
}

/** 提交动态码兑换真令牌。 */
async function onVerifyMfa() {
  // 6 位动态码，或 8 位（可带一个连字符）的备份码
  const len = mfaCode.value.replace('-', '').length;
  if (len !== 6 && len !== 8) {
    mfaError.value = $t('authentication.mfaCodeTip');
    return;
  }
  mfaError.value = '';
  try {
    await authStore.mfaLogin(mfaOperationId.value, mfaCode.value);
  } catch (error: any) {
    mfaError.value = error?.message || $t('authentication.mfaVerifyFailed');
  }
}

/** 用 Passkey 完成第二因子：走系统弹窗，成功后直接换 token。 */
async function onPasskeyLogin() {
  if (passkeyLoading.value) return;
  passkeyLoading.value = true;
  mfaError.value = '';
  try {
    const challenge = await startMfaChallenge(mfaOperationId.value);
    if (!challenge?.webauthn?.optionsJson) {
      throw new Error('Passkey 不可用');
    }
    const assertion = await getAssertion(challenge.webauthn.optionsJson);
    // 两个 operation 各司其职：密码阶段的定位登录挑战，挑战返回的定位断言 ceremony
    const resp = await verifyMfaWebauthn({
      assertion,
      operationId: mfaOperationId.value,
      webauthnOperationId: challenge.operationId,
    });
    await authStore.mfaLoginWithAssertion(
      resp.sessionToken ?? '',
      resp.sessionId,
    );
  } catch (error: any) {
    mfaError.value = error?.message || $t('authentication.mfaVerifyFailed');
  } finally {
    passkeyLoading.value = false;
  }
}

/** 返回密码步骤（挑战过期/换账号）。 */
function backToPassword() {
  mfaOperationId.value = '';
  mfaCode.value = '';
  mfaError.value = '';
}

async function onSsoLogin() {
  if (ssoJumping.value) return;
  ssoJumping.value = true;
  try {
    const resp = await ssoAuthorize();
    if (resp?.authorize_url) {
      window.location.href = resp.authorize_url;
    }
  } finally {
    ssoJumping.value = false;
  }
}

const formSchema = computed((): VbenFormSchema[] => {
  return [
    {
      component: 'VbenInput',
      componentProps: {
        placeholder: $t('authentication.usernameTip'),
      },
      dependencies: {
        trigger(values, _form) {
          if (values.selectAccount) {
            // 选择账号后由 handleAccountSelect 回填，无需在此处理
          }
        },
        triggerFields: ['selectAccount'],
      },
      fieldName: 'username',
      label: $t('authentication.username'),
      rules: z.string().min(1, { message: $t('authentication.usernameTip') }),
    },
    {
      component: 'VbenInputPassword',
      componentProps: {
        placeholder: $t('authentication.password'),
      },
      fieldName: 'password',
      label: $t('authentication.password'),
      rules: z.string().min(1, { message: $t('authentication.passwordTip') }),
    },
  ];
});
</script>

<template>
  <div class="w-full">
    <!-- MFA 第二段:动态码 -->
    <div v-if="mfaOperationId">
      <h3 class="mb-2 text-lg font-medium">
        {{ $t('authentication.mfaTitle') }}
      </h3>
      <p class="text-muted-foreground mb-4 text-sm">
        {{ $t('authentication.mfaDesc') }}
      </p>
      <!-- 放宽到 9 位并允许字母：除 6 位动态码外还要能填 "XXXX-XXXX" 备份码 -->
      <Input
        v-model:value="mfaCode"
        :maxlength="9"
        autofocus
        class="w-full tracking-[2px]"
        placeholder="000000 或备份码"
        @press-enter="onVerifyMfa"
      />
      <p v-if="mfaError" class="text-destructive mt-2 text-sm">
        {{ mfaError }}
      </p>
      <VbenButton
        :loading="authStore.loginLoading"
        class="mt-3 w-full"
        type="primary"
        @click="onVerifyMfa"
      >
        {{ $t('authentication.mfaSubmit') }}
      </VbenButton>
      <VbenButton
        v-if="passkeySupported"
        :loading="passkeyLoading"
        class="mt-2 w-full"
        variant="outline"
        @click="onPasskeyLogin"
      >
        {{ $t('authentication.mfaUsePasskey') }}
      </VbenButton>
      <VbenButton class="mt-2 w-full" variant="outline" @click="backToPassword">
        {{ $t('authentication.mfaBack') }}
      </VbenButton>
    </div>

    <template v-else>
      <AuthenticationLogin
        :form-schema="formSchema"
        :loading="authStore.loginLoading"
        :show-code-login="false"
        :show-forget-password="false"
        :show-qrcode-login="false"
        :show-register="true"
        :show-third-party-login="false"
        @submit="onLogin"
      />
      <VbenButton
        v-if="ssoEnabled"
        :loading="ssoJumping"
        class="mt-3 w-full"
        variant="outline"
        @click="onSsoLogin"
      >
        {{ $t('authentication.ssoLogin') }}
      </VbenButton>
    </template>
  </div>
</template>
