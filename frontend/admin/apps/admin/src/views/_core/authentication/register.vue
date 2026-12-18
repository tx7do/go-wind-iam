<script lang="ts" setup>
import { computed, onUnmounted, ref } from 'vue';
import { useRouter } from 'vue-router';

import { $t } from '@vben/locales';

import { Button, Form, FormItem, Input, InputPassword } from 'ant-design-vue';

import { registerByCode, sendRegisterCode } from '#/api/composables';

defineOptions({ name: 'Register' });

const router = useRouter();

const email = ref('');
const code = ref('');
const username = ref('');
const password = ref('');
const confirmPassword = ref('');
const loading = ref(false);
const sending = ref(false);
const errorMsg = ref('');
const countdown = ref(0);
let timer: ReturnType<typeof setInterval> | undefined;

/** 邮箱格式校验（与后端 normalizeEmail 一致：小写去空格后非空且含 @）。 */
const emailValid = computed(() =>
  /^[^\s@]+@[^\s@.]+\.[^\s@]+$/.test(email.value.trim()),
);

/** 发送验证码（60s 倒计时防连点）。 */
async function onSendCode() {
  if (sending.value || countdown.value > 0) return;
  if (!emailValid.value) {
    errorMsg.value = '请输入有效的邮箱地址';
    return;
  }
  errorMsg.value = '';
  sending.value = true;
  try {
    await sendRegisterCode(email.value.trim());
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

/** 提交注册：成功后跳转登录页。 */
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
    errorMsg.value = '请输入密码';
    return;
  }
  if (password.value !== confirmPassword.value) {
    errorMsg.value = '两次输入的密码不一致';
    return;
  }
  loading.value = true;
  try {
    await registerByCode({
      code: code.value.trim(),
      email: email.value.trim(),
      password: password.value,
      username: username.value.trim(),
    });
    router.push('/auth/login');
  } catch (error: any) {
    errorMsg.value = error?.message || '注册失败';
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
    <h3 class="mb-2 text-lg font-medium">创建账号</h3>
    <p class="text-muted-foreground mb-4 text-sm">
      填写邮箱并通过验证码完成自助注册
    </p>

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
      <FormItem label="用户名（可选，缺省用邮箱前缀）">
        <Input
          v-model:value="username"
          :disabled="loading"
          placeholder="用户名"
          size="large"
        />
      </FormItem>
      <FormItem label="密码">
        <InputPassword
          v-model:value="password"
          :disabled="loading"
          placeholder="至少 8 位，含大小写与数字"
          size="large"
        />
      </FormItem>
      <FormItem label="确认密码">
        <InputPassword
          v-model:value="confirmPassword"
          :disabled="loading"
          placeholder="再次输入密码"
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
      {{ $t('authentication.signUp') }}
    </Button>

    <div class="mt-4 text-center text-sm">
      {{ $t('authentication.alreadyHaveAccount') }}
      <span
        class="vben-link text-sm font-normal"
        @click="router.push('/auth/login')"
      >
        {{ $t('authentication.goToLogin') }}
      </span>
    </div>
  </div>
</template>
