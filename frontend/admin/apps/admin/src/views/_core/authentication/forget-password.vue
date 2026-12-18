<script lang="ts" setup>
import { computed, onUnmounted, ref } from 'vue';
import { useRouter } from 'vue-router';

import { $t } from '@vben/locales';

import { Button, Form, FormItem, Input, InputPassword } from 'ant-design-vue';

import { resetPasswordByCode, sendPasswordResetCode } from '#/api/composables';

defineOptions({ name: 'ForgetPassword' });

const router = useRouter();

const email = ref('');
const code = ref('');
const password = ref('');
const confirmPassword = ref('');
const loading = ref(false);
const sending = ref(false);
const errorMsg = ref('');
const done = ref(false);
const countdown = ref(0);
let timer: ReturnType<typeof setInterval> | undefined;

const emailValid = computed(() =>
  /^[^\s@]+@[^\s@.]+\.[^\s@]+$/.test(email.value.trim()),
);

/** 发送找回密码验证码（60s 倒计时）。 */
async function onSendCode() {
  if (sending.value || countdown.value > 0) return;
  if (!emailValid.value) {
    errorMsg.value = '请输入有效的邮箱地址';
    return;
  }
  errorMsg.value = '';
  sending.value = true;
  try {
    await sendPasswordResetCode(email.value.trim());
    countdown.value = 60;
    timer = setInterval(() => {
      countdown.value -= 1;
      if (countdown.value <= 0) {
        clearInterval(timer);
        timer = undefined;
      }
    }, 1000);
  } catch (error: any) {
    errorMsg.value = error?.message || '发送验证码失败';
  } finally {
    sending.value = false;
  }
}

/** 提交重置：成功后提示并跳回登录页（旧令牌已被服务端吊销）。 */
async function onSubmit() {
  errorMsg.value = '';
  if (!emailValid.value) {
    errorMsg.value = '请输入有效的邮箱地址';
    return;
  }
  if (!code.value.trim()) {
    errorMsg.value = '请输入验证码';
    return;
  }
  if (!password.value) {
    errorMsg.value = '请输入新密码';
    return;
  }
  if (password.value !== confirmPassword.value) {
    errorMsg.value = '两次输入的密码不一致';
    return;
  }
  loading.value = true;
  try {
    await resetPasswordByCode({
      code: code.value.trim(),
      email: email.value.trim(),
      newPassword: password.value,
    });
    done.value = true;
    setTimeout(() => router.push('/auth/login'), 1500);
  } catch (error: any) {
    errorMsg.value = error?.message || '重置密码失败';
  } finally {
    loading.value = false;
  }
}

onUnmounted(() => {
  if (timer) clearInterval(timer);
});
</script>

<template>
  <div class="w-full">
    <h3 class="mb-2 text-lg font-medium">找回密码</h3>
    <p class="text-muted-foreground mb-4 text-sm">
      通过邮箱验证码重置密码，重置后全部设备下线
    </p>

    <template v-if="!done">
      <Form layout="vertical">
        <FormItem label="邮箱">
          <Input
            v-model:value="email"
            :disabled="loading"
            placeholder="example@example.com"
            size="large"
          />
        </FormItem>
        <FormItem label="验证码">
          <div class="flex gap-2">
            <Input
              v-model:value="code"
              :disabled="loading"
              :maxlength="6"
              placeholder="6 位验证码"
              size="large"
            />
            <Button
              :disabled="!emailValid || countdown > 0"
              :loading="sending"
              size="large"
              @click="onSendCode"
            >
              {{ countdown > 0 ? `${countdown}s` : '获取验证码' }}
            </Button>
          </div>
        </FormItem>
        <FormItem label="新密码">
          <InputPassword
            v-model:value="password"
            :disabled="loading"
            placeholder="至少 8 位，含大小写与数字"
            size="large"
          />
        </FormItem>
        <FormItem label="确认新密码">
          <InputPassword
            v-model:value="confirmPassword"
            :disabled="loading"
            placeholder="再次输入新密码"
            size="large"
            @press-enter="onSubmit"
          />
        </FormItem>
      </Form>

      <p v-if="errorMsg" class="text-destructive mb-2 text-sm">
        {{ errorMsg }}
      </p>

      <Button
        :loading="loading"
        block
        size="large"
        type="primary"
        @click="onSubmit"
      >
        重置密码
      </Button>
    </template>

    <div v-else class="py-6 text-center">
      <p class="mb-2 text-base font-medium">密码已重置</p>
      <p class="text-muted-foreground text-sm">
        全部设备的登录状态已失效，即将返回登录页…
      </p>
    </div>

    <div class="mt-4 text-center text-sm">
      <span
        class="vben-link text-sm font-normal"
        @click="router.push('/auth/login')"
      >
        {{ $t('authentication.goToLogin') }}
      </span>
    </div>
  </div>
</template>
