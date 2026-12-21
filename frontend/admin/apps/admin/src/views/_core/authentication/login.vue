<script lang="ts" setup>
import type { VbenFormSchema } from '@vben/common-ui';
import type { Recordable } from '@vben/types';

import { computed, nextTick, onMounted, onUnmounted, ref } from 'vue';
import { useRoute } from 'vue-router';

import { AuthenticationLogin, VbenButton, z } from '@vben/common-ui';
import { $t } from '@vben/locales';

import { Checkbox, Input, message } from 'ant-design-vue';

import {
  federationAuthorizeApi,
  fetchBranding,
  fetchCapabilities,
  listIdentitySourcesApi,
  sendLoginOtpCodeApi,
  ssoAuthorize,
  startMfaChallenge,
  startPasskeyLoginApi,
  verifyMfaWebauthn,
} from '#/api/composables';
import { useAuthStore } from '#/stores';
import {
  getAssertion,
  getDiscoverableAssertionRaw,
  isWebAuthnSupported,
} from '#/utils/webauthn';

defineOptions({ name: 'Login' });

const authStore = useAuthStore();
const route = useRoute();

/** 企业单点登录是否可用(仅企业构建且 license 授权 sso 能力时为真)。 */
const ssoEnabled = ref(false);
const ssoJumping = ref(false);

/** 身份联邦：登录页展示的外部身份源(社交/OIDC/SAML)。 */
const federationProviders = ref<
  {
    displayName?: string;
    emailDomains?: string[];
    iconUrl?: string;
    name?: string;
    type?: string;
  }[]
>([]);
/** 正在跳转的身份源 name(防重复点击)。 */
const federationJumping = ref('');

/** MFA 二段式:密码通过后服务端返回 mfa_operation_id,本页切到动态码步骤。 */
const mfaOperationId = ref('');
/** MFA 方法切换:动态码（TOTP/备份码）或短信验证码（SMS MFA 因子）。 */
const mfaMethod = ref<'SMS' | 'TOTP'>('TOTP');
const smsMaskedPhone = ref('');
const smsSending = ref(false);
const smsCooldown = ref(0);
let smsCooldownTimer: null | ReturnType<typeof setInterval> = null;
function startSmsCooldown(seconds: number) {
  smsCooldown.value = seconds;
  if (smsCooldownTimer) clearInterval(smsCooldownTimer);
  smsCooldownTimer = setInterval(() => {
    smsCooldown.value -= 1;
    if (smsCooldown.value <= 0) {
      smsCooldown.value = 0;
      if (smsCooldownTimer) {
        clearInterval(smsCooldownTimer);
        smsCooldownTimer = null;
      }
    }
  }, 1000);
}
/** Passkey 可用性与请求中状态（仅支持的环境展示按钮） */
const passkeySupported = isWebAuthnSupported();
const passkeyLoading = ref(false);
const mfaCode = ref('');
const mfaError = ref('');
/** 记住本设备（信任设备）：勾选后登录成功拿到的 device_token 存本地，30 天内免验证码。 */
const rememberDevice = ref(false);

/** 登录页人机校验（CAPTCHA）：branding 下发的配置 + widget 产出的 token。 */
const captchaConfig = ref<{ provider: string; siteKey: string } | null>(null);
const captchaToken = ref('');
const captchaWidgetId = ref('');
const captchaError = ref('');
let captchaWidgetMounted = false;

/** 动态注入 turnstile/hcaptcha 校验脚本（幂等），渲染完成后回调填 token。 */
function loadCaptchaScript() {
  if (captchaWidgetMounted) return;
  captchaWidgetMounted = true;
  (window as any).onGoWindCaptchaToken = (token: string) => {
    captchaToken.value = token || '';
  };
  const src =
    captchaConfig.value?.provider === 'hcaptcha'
      ? 'https://js.hcaptcha.com/1/api.js'
      : 'https://challenges.cloudflare.com/turnstile/v0/api.js';
  const s = document.createElement('script');
  s.src = src;
  s.async = true;
  s.defer = true;
  document.head.append(s);
  // widget 容器在 onMounted 后已渲染，这里直接显式渲染
  s.addEventListener('load', () => {
    nextTick(() => renderCaptchaWidget());
  });
}

/** 显式渲染 widget（避免依赖 DOM 扫描时序）。 */
function renderCaptchaWidget() {
  const el = document.querySelector('#gowind-captcha-box');
  if (!el || captchaWidgetId.value) return;
  const cfg = captchaConfig.value;
  if (!cfg) return;
  const w = (window as any).turnstile || (window as any).hcaptcha;
  if (!w?.render) return;
  captchaWidgetId.value = String(
    w.render(el, {
      sitekey: cfg.siteKey,
      callback: (token: string) => {
        captchaToken.value = token || '';
      },
      'expired-callback': () => {
        captchaToken.value = '';
      },
    }),
  );
}

/** 发送 SMS MFA 验证码:向绑定号发码,展示脱敏号。 */
async function onSendSmsMfa() {
  if (smsSending.value || smsCooldown.value > 0) return;
  smsSending.value = true;
  mfaError.value = '';
  try {
    const resp = await startMfaChallenge(mfaOperationId.value, 'SMS');
    smsMaskedPhone.value = resp?.sms?.maskedPhone ?? '';
    startSmsCooldown(60);
  } catch (error: any) {
    mfaError.value = error?.message || $t('authentication.smsMfaSendFailed');
  } finally {
    smsSending.value = false;
  }
}

/** 登录页白标品牌（展示名 / Logo / 主色；空则回退默认主题）。 */
const brand = ref<{
  displayName?: string;
  logoUrl?: string;
  primaryColor?: string;
} | null>(null);

onMounted(async () => {
  // 白标：按租户编码（?tenant=）拉取品牌主题，失败静默回退默认主题；
  // B2B 组织覆盖：?org= 组织级品牌（org > tenant）
  const tenantCode = (route.query.tenant as string | undefined) ?? '';
  const orgCode = (route.query.org as string | undefined) ?? '';
  try {
    const resp = await fetchBranding(tenantCode, orgCode || undefined);
    if (resp) {
      brand.value = {
        displayName: resp.displayName || '',
        logoUrl: resp.logoUrl || '',
        primaryColor: resp.primaryColor || '',
      };
      if (brand.value.primaryColor) {
        document.documentElement.style.setProperty(
          '--brand-primary-color',
          brand.value.primaryColor,
        );
      }
      // 登录页人机校验配置（enabled=false/无配置时不渲染 widget）
      if (resp.captcha?.enabled && resp.captcha.siteKey) {
        captchaConfig.value = {
          provider: resp.captcha.provider || 'turnstile',
          siteKey: resp.captcha.siteKey,
        };
        loadCaptchaScript();
      }
    }
  } catch {
    brand.value = null;
  }

  // 联邦登录要求二次验证时，回调页会带 mfa_operation_id 回到本页
  const mfaOp = route.query.mfa_operation_id as string | undefined;
  if (mfaOp) {
    mfaOperationId.value = mfaOp;
  }
  try {
    const capabilities = await fetchCapabilities();
    ssoEnabled.value = capabilities.includes('sso');
  } catch {
    ssoEnabled.value = false;
  }
  try {
    // B2B 组织感知身份源（core 协议端点优先，失败回退 admin 全量）
    federationProviders.value = await listIdentitySourcesApi(
      tenantCode || undefined,
      orgCode || undefined,
    );
  } catch {
    federationProviders.value = [];
  }
});

// ============ OTP 验证码登录状态（密码/验证码页签与 Passkey 共用 otpError） ============
const loginTab = ref('password');
const otpAccount = ref('');
const otpCode = ref('');
const otpSending = ref(false);
const otpCountdown = ref(0);
const otpError = ref('');
let otpTimer: ReturnType<typeof setInterval> | undefined;

onUnmounted(() => {
  if (otpTimer) clearInterval(otpTimer);
});

// ============ Passkey 优先登录（无用户名主入口） ============
const passkeyFirstLoading = ref(false);

async function onPasskeyFirstLogin() {
  if (passkeyFirstLoading.value) return;
  passkeyFirstLoading.value = true;
  otpError.value = '';
  try {
    const challenge = await startPasskeyLoginApi();
    const assertion = await getDiscoverableAssertionRaw(challenge.optionsJson);
    const resp = await authStore.authPasskeyFirstLogin({
      operationId: challenge.operationId,
      responseJson: assertion,
    });
    const opId = (resp as any)?.mfaOperationId;
    if (opId) {
      mfaOperationId.value = opId;
      mfaCode.value = '';
    }
  } catch (error: any) {
    otpError.value = error?.message || $t('authentication.passkeyFirstFailed');
  } finally {
    passkeyFirstLoading.value = false;
  }
}

/**
 * 登录提交:一段式直接进后台;服务端要求二次验证时切到动态码步骤。
 * 失败（含 MFA 兑换失败）由本页提示,不触发全局登出弹窗。
 */
async function onLogin(params: Recordable<any>) {
  if (mfaOperationId.value) return;

  // Home Realm Discovery：登录名是邮箱且后缀命中某身份源的 emailDomains
  // 时，跳过密码校验直接路由到该身份源（未命中则照常走密码）。
  const username = String(params.username ?? '');
  if (username.includes('@') && !federationJumping.value) {
    const domain = username.split('@')[1]?.toLowerCase();
    const hit = federationProviders.value.find((p) =>
      (p.emailDomains ?? []).some((d) => d.toLowerCase() === domain),
    );
    if (hit) {
      await onFederationLogin(hit.name ?? '');
      return;
    }
  }

  // 人机校验开启时必须先完成 widget 挑战
  if (captchaConfig.value && !captchaToken.value) {
    captchaError.value = $t('authentication.captchaRequired');
    return;
  }

  const resp = await authStore.authLogin({
    ...params,
    rememberDevice: rememberDevice.value,
    captchaToken: captchaToken.value,
  });
  const opId = (resp as any)?.mfaOperationId;
  if (opId) {
    mfaOperationId.value = opId;
    resetMfaMethodState();
    mfaCode.value = '';
    mfaError.value = '';
  }
}

/** 提交动态码兑换真令牌。 */
async function onVerifyMfa() {
  // SMS 模式:6 位短信验证码;TOTP 模式:6 位动态码，或 8 位（可带一个连字符）的备份码
  const len = mfaCode.value.replace('-', '').length;
  const expected = mfaMethod.value === 'SMS' ? [6] : [6, 8];
  if (!expected.includes(len)) {
    mfaError.value = $t('authentication.mfaCodeTip');
    return;
  }
  mfaError.value = '';
  try {
    await (mfaMethod.value === 'SMS'
      ? authStore.mfaLogin(
          mfaOperationId.value,
          mfaCode.value,
          undefined,
          'sms',
        )
      : authStore.mfaLogin(mfaOperationId.value, mfaCode.value));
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
  resetMfaMethodState();
  mfaCode.value = '';
  mfaError.value = '';
}

/** 切换 MFA 方法：清码与错误提示（发码状态保留倒计时）。 */
function switchMfaMethod(method: 'SMS' | 'TOTP') {
  if (mfaMethod.value === method) return;
  mfaMethod.value = method;
  mfaCode.value = '';
  mfaError.value = '';
}

/** 重置 MFA 方法状态（回密码步骤/换登录会话）。 */
function resetMfaMethodState() {
  mfaMethod.value = 'TOTP';
  smsMaskedPhone.value = '';
  if (smsCooldownTimer) {
    clearInterval(smsCooldownTimer);
    smsCooldownTimer = null;
  }
  smsCooldown.value = 0;
}

/**
 * 身份联邦登录：取 IdP 授权地址后整页跳转。
 * 回跳地址指向前端回调页(由后端在 state 里记住，处理完 302 回来)。
 */
// ============ OTP 验证码登录（邮箱/手机号收码；公开端点） ============

async function onSendOtpCode() {
  const account = otpAccount.value.trim();
  if (!account) {
    otpError.value = $t('authentication.otpAccountTip');
    return;
  }
  otpSending.value = true;
  otpError.value = '';
  try {
    await sendLoginOtpCodeApi(account);
    message.success($t('authentication.otpSent'));
    otpCountdown.value = 60;
    if (otpTimer) clearInterval(otpTimer);
    otpTimer = setInterval(() => {
      otpCountdown.value -= 1;
      if (otpCountdown.value <= 0 && otpTimer) {
        clearInterval(otpTimer);
        otpCountdown.value = 0;
      }
    }, 1000);
  } catch (error: any) {
    otpError.value = error?.message || $t('authentication.otpSendFailed');
  } finally {
    otpSending.value = false;
  }
}

async function onOtpLogin() {
  if (!otpAccount.value.trim() || !otpCode.value.trim()) {
    otpError.value = $t('authentication.otpRequiredTip');
    return;
  }
  otpError.value = '';
  const resp = await authStore.authLoginByOtp({
    account: otpAccount.value.trim(),
    code: otpCode.value.trim(),
  });
  const opId = (resp as any)?.mfaOperationId;
  if (opId) {
    mfaOperationId.value = opId;
    mfaCode.value = '';
  }
}

onUnmounted(() => {
  if (otpTimer) clearInterval(otpTimer);
});

async function onFederationLogin(provider: string) {
  if (federationJumping.value) return;
  federationJumping.value = provider;
  try {
    const redirectUri = `${window.location.origin}/#/auth/federation-callback`;
    const resp = await federationAuthorizeApi(provider, redirectUri);
    if (resp?.authorizeUrl) {
      window.location.href = resp.authorizeUrl;
    }
  } finally {
    federationJumping.value = '';
  }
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
    <!-- MFA 第二段:动态码 / 短信验证码 -->
    <div v-if="mfaOperationId">
      <h3 class="mb-2 text-lg font-medium">
        {{ $t('authentication.mfaTitle') }}
      </h3>
      <p class="text-muted-foreground mb-4 text-sm">
        {{ $t('authentication.mfaDesc') }}
      </p>
      <!-- 方法切换:动态码（TOTP/备份码）或短信验证码 -->
      <div class="mb-3 flex items-center gap-3 text-sm">
        <button
          :class="
            mfaMethod === 'TOTP'
              ? 'text-primary font-medium'
              : 'text-muted-foreground'
          "
          type="button"
          @click="mfaMethod = 'TOTP'"
        >
          {{ $t('authentication.mfaMethodTotp') }}
        </button>
        <button
          :class="
            mfaMethod === 'SMS'
              ? 'text-primary font-medium'
              : 'text-muted-foreground'
          "
          type="button"
          @click="switchMfaMethod('SMS')"
        >
          {{ $t('authentication.mfaMethodSms') }}
        </button>
      </div>
      <p
        v-if="mfaMethod === 'SMS' && smsMaskedPhone"
        class="text-muted-foreground mb-2 text-sm"
      >
        {{ $t('authentication.smsMfaSentTo', { phone: smsMaskedPhone }) }}
      </p>
      <!-- 放宽到 9 位并允许字母：除 6 位动态码外还要能填 "XXXX-XXXX" 备份码 -->
      <Input
        v-model:value="mfaCode"
        :maxlength="9"
        autofocus
        class="w-full tracking-[2px]"
        :placeholder="mfaMethod === 'SMS' ? '000000' : '000000 或备份码'"
        @press-enter="onVerifyMfa"
      />
      <p v-if="mfaError" class="text-destructive mt-2 text-sm">
        {{ mfaError }}
      </p>
      <VbenButton
        v-if="mfaMethod === 'SMS'"
        :disabled="smsCooldown > 0"
        :loading="smsSending"
        class="mt-3 w-full"
        variant="outline"
        @click="onSendSmsMfa"
      >
        {{
          smsCooldown > 0
            ? $t('authentication.smsMfaResendIn', { seconds: smsCooldown })
            : $t('authentication.smsMfaSend')
        }}
      </VbenButton>
      <VbenButton
        :loading="authStore.loginLoading"
        class="mt-3 w-full"
        type="primary"
        @click="onVerifyMfa"
      >
        {{ $t('authentication.mfaSubmit') }}
      </VbenButton>
      <VbenButton
        v-if="mfaMethod === 'TOTP' && passkeySupported"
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
      <div
        v-if="brand && (brand.displayName || brand.logoUrl)"
        class="mb-4 flex flex-col items-center gap-2"
      >
        <img
          v-if="brand.logoUrl"
          :src="brand.logoUrl"
          alt=""
          class="h-10 w-auto"
        />
        <div
          v-if="brand.displayName"
          class="text-lg font-medium"
          :style="
            brand.primaryColor ? { color: brand.primaryColor } : undefined
          "
        >
          {{ brand.displayName }}
        </div>
      </div>
      <a-tabs v-model:active-key="loginTab" class="mb-1">
        <a-tab-pane key="password" :tab="$t('authentication.passwordTab')" />
        <a-tab-pane key="otp" :tab="$t('authentication.otpTab')" />
      </a-tabs>
      <template v-if="loginTab === 'password'">
        <AuthenticationLogin
          :form-schema="formSchema"
          :loading="authStore.loginLoading"
          :show-code-login="false"
          :show-forget-password="true"
          :show-qrcode-login="false"
          :show-register="true"
          :show-third-party-login="false"
          @submit="onLogin"
        />
      </template>
      <template v-else>
        <div class="flex flex-col gap-2">
          <Input
            v-model:value="otpAccount"
            :placeholder="$t('authentication.otpAccountPlaceholder')"
            @press-enter="onOtpLogin"
          />
          <div class="flex gap-2">
            <Input
              v-model:value="otpCode"
              :placeholder="$t('authentication.otpCodePlaceholder')"
              @press-enter="onOtpLogin"
            />
            <VbenButton
              :disabled="otpCountdown > 0"
              :loading="otpSending"
              class="shrink-0"
              variant="outline"
              @click="onSendOtpCode"
            >
              {{
                otpCountdown > 0
                  ? `${otpCountdown}s`
                  : $t('authentication.otpSend')
              }}
            </VbenButton>
          </div>
          <div v-if="otpError" class="text-destructive text-xs">
            {{ otpError }}
          </div>
          <VbenButton
            :loading="authStore.loginLoading"
            type="primary"
            @click="onOtpLogin"
          >
            {{ $t('authentication.otpLogin') }}
          </VbenButton>
          <VbenButton
            v-if="isWebAuthnSupported()"
            :loading="passkeyFirstLoading"
            variant="outline"
            @click="onPasskeyFirstLogin"
          >
            {{ $t('authentication.passkeyFirstLogin') }}
          </VbenButton>
          <div class="text-muted-foreground text-xs">
            {{ $t('authentication.otpHint') }}
          </div>
        </div>
      </template>
      <!-- 登录页人机校验（branding 下发配置；enabled 时渲染 turnstile/hcaptcha widget） -->
      <div
        v-if="captchaConfig && loginTab === 'password'"
        class="mt-3 flex flex-col items-center"
      >
        <div id="gowind-captcha-box"></div>
        <p v-if="captchaError" class="text-destructive mt-1 text-sm">
          {{ captchaError }}
        </p>
      </div>
      <div class="mb-1 mt-2">
        <Checkbox v-model:checked="rememberDevice">
          {{ $t('authentication.rememberDevice') }}
        </Checkbox>
      </div>
      <VbenButton
        v-if="ssoEnabled"
        :loading="ssoJumping"
        class="mt-3 w-full"
        variant="outline"
        @click="onSsoLogin"
      >
        {{ $t('authentication.ssoLogin') }}
      </VbenButton>
      <div
        v-if="federationProviders.length > 0"
        class="mt-3 flex flex-col gap-2"
      >
        <VbenButton
          v-for="p in federationProviders"
          :key="p.name"
          :loading="federationJumping === p.name"
          class="w-full"
          variant="outline"
          @click="onFederationLogin(p.name ?? '')"
        >
          <img v-if="p.iconUrl" :src="p.iconUrl" alt="" class="mr-2 h-4 w-4" />
          {{ p.displayName || p.name }}
        </VbenButton>
      </div>
    </template>
  </div>
</template>
