<script lang="ts" setup>
/**
 * 两步验证（TOTP）绑定页：状态展示 → 扫码绑定 → 动态码确认 → 解绑。
 * 契约：i_mfa.proto；secret 展示/二维码由 core 签发（qrCodeDataUri）。
 * SMS 卡：手机号绑定 → 验证码确认 → 解绑（口令 step-up，SMS-only）。
 */
import type { MfaMethod, MfaStartEnrollResult } from '#/api/composables/mfa';
import type {
  authenticationservicev1_EnrolledMethod,
  authenticationservicev1_GetMFAStatusResponse,
} from '#/generated/api/admin/service/v1';

import { computed, onMounted, reactive, ref } from 'vue';
import { useRouter } from 'vue-router';

import { useUserStore } from '@vben/stores';

import { Card, Input, message, Tag } from 'ant-design-vue';

import { useEditUserPassword } from '#/api';
import {
  confirmMfaEnroll,
  disableMfa,
  getMfaStatus,
  startMfaEnroll,
} from '#/api/composables/mfa';
import {
  clearMfaEnrollmentPending,
  clearMustChangePasswordPending,
  isMustChangePasswordPending,
} from '#/router/guard';

const status = ref<authenticationservicev1_GetMFAStatusResponse>();
const loading = ref(false);

// enroll 流程状态
const enrollOp = ref<MfaStartEnrollResult>();
const enrollCode = ref('');
const enrollOpen = ref(false);

// SMS 绑定流程状态
const smsPhone = ref('');
const smsEnrollOp = ref<{
  operationId?: string;
  sms?: { maskedPhone?: string };
}>();
const smsEnrollCode = ref('');
const smsSending = ref(false);

// disable 流程状态
const disableCode = ref('');
const disablePassword = ref('');
const disableTarget = ref<authenticationservicev1_EnrolledMethod>();

// ── 强制改密卡（登录响应 must_change_password=true 时路由守卫引导至此）──
const mustChange = isMustChangePasswordPending();
const pwdForm = reactive({ confirm: '', newPassword: '' });
const pwdSubmitting = ref(false);
const router = useRouter();
const userStore = useUserStore();

const { mutateAsync: editUserPassword } = useEditUserPassword();

/** 本人改密：成功后清标志（后端同时全端下线,重新登录即为干净会话）。 */
async function submitChangePassword() {
  if (!pwdForm.newPassword || pwdForm.newPassword.length < 8) {
    message.warning('新密码至少 8 位');
    return;
  }
  if (pwdForm.newPassword !== pwdForm.confirm) {
    message.warning('两次输入的密码不一致');
    return;
  }
  const uid = userStore.userInfo?.userId ?? userStore.userInfo?.id;
  if (!uid) {
    message.error('无法识别当前用户');
    return;
  }
  pwdSubmitting.value = true;
  try {
    await editUserPassword({
      newPassword: pwdForm.newPassword,
      userId: uid as any,
    });
    clearMustChangePasswordPending();
    message.success('密码已修改，请使用新密码重新登录');
    await router.replace('/auth/logout');
  } catch (error: any) {
    message.error(error?.message || '修改失败');
  } finally {
    pwdSubmitting.value = false;
  }
}

/** 是否已绑定 SMS 因子（从已启用因子列表判定）。 */
const smsEnabled = computed(() =>
  (status.value?.enrolled ?? []).some((m) => m.method === 'SMS' && m.enabled),
);
/** 是否绑定 TOTP（决定解绑 step-up 的形态：TOTP 码或口令）。 */
const totpEnabled = computed(() =>
  (status.value?.enrolled ?? []).some((m) => m.method === 'TOTP' && m.enabled),
);

async function refresh() {
  loading.value = true;
  try {
    status.value = await getMfaStatus();
  } finally {
    loading.value = false;
  }
}

async function startEnroll() {
  loading.value = true;
  try {
    enrollOp.value = (await startMfaEnroll('TOTP' as MfaMethod)) as any;
    enrollOpen.value = true;
  } catch (error: any) {
    message.error(error?.message || '发起绑定失败');
  } finally {
    loading.value = false;
  }
}

async function confirmEnroll() {
  if (!enrollOp.value || enrollCode.value.length !== 6) {
    message.warning('请输入验证器 App 中的 6 位动态码');
    return;
  }
  loading.value = true;
  try {
    const resp = (await confirmMfaEnroll(
      enrollOp.value.operationId,
      'TOTP',
      enrollCode.value,
    )) as any;
    if (resp?.success) {
      message.success('两步验证已启用');
      clearMfaEnrollmentPending();
      enrollOpen.value = false;
      enrollOp.value = undefined;
      enrollCode.value = '';
      await refresh();
    } else {
      message.error('动态码不正确');
    }
  } catch (error: any) {
    message.error(error?.message || '确认失败');
  } finally {
    loading.value = false;
  }
}

async function disable(method: MfaMethod) {
  // step-up 形态：绑定了 TOTP 的用户必须 TOTP 码；SMS-only 用户用登录口令
  if (totpEnabled.value) {
    if (disableCode.value.length !== 6) {
      message.warning('请输入当前动态码以确认解绑');
      return;
    }
  } else if (disablePassword.value.length === 0) {
    message.warning('请输入登录密码以确认解绑');
    return;
  }
  loading.value = true;
  try {
    await disableMfa({
      method,
      password: totpEnabled.value ? undefined : disablePassword.value,
      totpCode: totpEnabled.value ? disableCode.value : undefined,
    });
    message.success('已解绑');
    disableCode.value = '';
    disablePassword.value = '';
    disableTarget.value = undefined;
    await refresh();
  } catch (error: any) {
    message.error(error?.message || '解绑失败');
  } finally {
    loading.value = false;
  }
}

/** SMS 绑定第一步：向待绑手机号发验证码。 */
async function startSmsEnroll() {
  const phone = smsPhone.value.replaceAll(/[\s-]/g, '');
  if (!/^\+?\d{5,20}$/.test(phone)) {
    message.warning('请输入正确的手机号');
    return;
  }
  smsSending.value = true;
  try {
    smsEnrollOp.value = (await startMfaEnroll(
      'SMS' as MfaMethod,
      phone,
    )) as any;
    message.success(
      `验证码已发送至 ${smsEnrollOp.value?.sms?.maskedPhone ?? phone}`,
    );
  } catch (error: any) {
    message.error(error?.message || '发送验证码失败');
  } finally {
    smsSending.value = false;
  }
}

/** SMS 绑定第二步：校验验证码通过落库。 */
async function confirmSmsEnroll() {
  if (!smsEnrollOp.value?.operationId || smsEnrollCode.value.length !== 6) {
    message.warning('请输入收到的 6 位验证码');
    return;
  }
  loading.value = true;
  try {
    const resp = (await confirmMfaEnroll(
      smsEnrollOp.value.operationId,
      'SMS',
      '',
      {
        code: smsEnrollCode.value,
        verificationId: smsEnrollOp.value.operationId,
      },
    )) as any;
    if (resp?.success) {
      message.success('短信验证已启用');
      clearMfaEnrollmentPending();
      smsEnrollOp.value = undefined;
      smsEnrollCode.value = '';
      smsPhone.value = '';
      await refresh();
    } else {
      message.error('验证码不正确');
    }
  } catch (error: any) {
    message.error(error?.message || '确认失败');
  } finally {
    loading.value = false;
  }
}

onMounted(refresh);
</script>

<template>
  <div class="flex flex-col gap-4">
    <Card v-if="mustChange" title="修改密码（首次登录 / 密码已由管理员重置）">
      <p class="text-muted-foreground mb-3 text-sm">
        安全策略要求：完成密码修改后才能使用控制台其他功能。
      </p>
      <div class="mb-3 max-w-sm">
        <Input.Password
          v-model:value="pwdForm.newPassword"
          :maxlength="72"
          placeholder="新密码（至少 8 位）"
        />
        <Input.Password
          v-model:value="pwdForm.confirm"
          class="mt-2"
          :maxlength="72"
          placeholder="确认新密码"
          @press-enter="submitChangePassword"
        />
        <a-button
          :loading="pwdSubmitting"
          class="mt-3"
          type="primary"
          @click="submitChangePassword"
        >
          修改并重新登录
        </a-button>
      </div>
    </Card>

    <Card :loading="loading" title="两步验证（TOTP）">
      <template #extra>
        <Tag v-if="status?.enabled" color="green">已启用</Tag>
        <Tag v-else color="orange">未启用</Tag>
      </template>

      <div v-if="!status?.enabled" class="py-2">
        <p class="text-muted-foreground mb-3 text-sm">
          启用后，登录需要在密码之外输入验证器 App 中的 6
          位动态码，大幅提升账号安全性。
        </p>
        <a-button
          :loading="loading"
          class="mb-4"
          type="primary"
          @click="startEnroll"
        >
          启用两步验证
        </a-button>

        <div v-if="enrollOpen && enrollOp" class="border-t pt-4">
          <p class="mb-2 text-sm">
            第 1 步：使用验证器 App（Google Authenticator 等）扫描二维码：
          </p>
          <img
            :src="enrollOp.totp.qrCodeDataUri"
            alt="TOTP QR"
            class="mb-2 w-40"
          />
          <p class="text-muted-foreground mb-2 text-xs">
            无法扫码时手动输入密钥：
            <code class="select-all">{{ enrollOp.totp.secret }}</code>
          </p>
          <p class="mb-2 text-sm">
            第 2 步：输入 App 中的 6 位动态码完成绑定：
          </p>
          <Input
            v-model:value="enrollCode"
            :maxlength="6"
            class="w-40 tracking-[6px]"
            inputmode="numeric"
            placeholder="000000"
          />
          <a-button
            :loading="loading"
            class="mt-3"
            type="primary"
            @click="confirmEnroll"
          >
            确认绑定
          </a-button>
        </div>
      </div>

      <div v-else>
        <div
          v-for="m in (status?.enrolled ?? []).filter(
            (m) => m.method === 'TOTP',
          )"
          :key="m.id"
          class="mb-3 flex items-center justify-between rounded border px-3 py-2"
        >
          <div>
            <Tag color="blue">{{ m.method }}</Tag>
            <span v-if="m.display" class="text-sm">{{ m.display }}</span>
          </div>
          <a-button
            danger
            size="small"
            @click="
              disableTarget = m;
              disableCode = '';
            "
          >
            解绑
          </a-button>
        </div>

        <div v-if="disableTarget?.method === 'TOTP'" class="border-t pt-4">
          <p class="mb-2 text-sm">解绑需要输入当前动态码（step-up 验证）：</p>
          <Input
            v-model:value="disableCode"
            :maxlength="6"
            class="w-40 tracking-[6px]"
            inputmode="numeric"
            placeholder="000000"
          />
          <div class="mt-3 flex gap-2">
            <a-button
              :loading="loading"
              danger
              type="primary"
              @click="disable(disableTarget.method as MfaMethod)"
            >
              确认解绑
            </a-button>
            <a-button @click="disableTarget = undefined">取消</a-button>
          </div>
        </div>
      </div>
    </Card>

    <Card :loading="loading" title="短信验证（SMS）">
      <template #extra>
        <Tag v-if="smsEnabled" color="green">已启用</Tag>
        <Tag v-else color="orange">未启用</Tag>
      </template>

      <div v-if="!smsEnabled" class="py-2">
        <p class="text-muted-foreground mb-3 text-sm">
          绑定后，登录两步验证时可选择短信验证码，验证码发送至绑定的收码手机号。
        </p>
        <div class="mb-3 flex items-center gap-2">
          <Input
            v-model:value="smsPhone"
            :maxlength="20"
            class="w-56"
            placeholder="绑定手机号"
          />
          <a-button
            :loading="smsSending"
            type="primary"
            @click="startSmsEnroll"
          >
            发送验证码
          </a-button>
        </div>
        <div v-if="smsEnrollOp" class="border-t pt-4">
          <p class="mb-2 text-sm">
            验证码已发送至 {{ smsEnrollOp.sms?.maskedPhone }}，输入 6
            位验证码完成绑定：
          </p>
          <Input
            v-model:value="smsEnrollCode"
            :maxlength="6"
            class="w-40 tracking-[6px]"
            inputmode="numeric"
            placeholder="000000"
          />
          <a-button
            :loading="loading"
            class="mt-3"
            type="primary"
            @click="confirmSmsEnroll"
          >
            确认绑定
          </a-button>
        </div>
      </div>

      <div v-else>
        <div
          v-for="m in (status?.enrolled ?? []).filter(
            (m) => m.method === 'SMS',
          )"
          :key="m.id"
          class="mb-3 flex items-center justify-between rounded border px-3 py-2"
        >
          <div>
            <Tag color="blue">{{ m.method }}</Tag>
            <span v-if="m.display" class="text-sm">{{ m.display }}</span>
          </div>
          <a-button
            danger
            size="small"
            @click="
              disableTarget = m;
              disableCode = '';
              disablePassword = '';
            "
          >
            解绑
          </a-button>
        </div>

        <div v-if="disableTarget?.method === 'SMS'" class="border-t pt-4">
          <p v-if="totpEnabled" class="mb-2 text-sm">
            解绑需要输入当前动态码（step-up 验证）：
          </p>
          <p v-else class="mb-2 text-sm">
            解绑需要输入登录密码确认（step-up 验证）：
          </p>
          <Input
            v-if="totpEnabled"
            v-model:value="disableCode"
            :maxlength="6"
            class="w-40 tracking-[6px]"
            inputmode="numeric"
            placeholder="000000"
          />
          <Input
            v-else
            v-model:value="disablePassword"
            class="w-56"
            type="password"
            placeholder="登录密码"
          />
          <div class="mt-3 flex gap-2">
            <a-button
              :loading="loading"
              danger
              type="primary"
              @click="disable(disableTarget.method as MfaMethod)"
            >
              确认解绑
            </a-button>
            <a-button @click="disableTarget = undefined">取消</a-button>
          </div>
        </div>
      </div>
    </Card>
  </div>
</template>
