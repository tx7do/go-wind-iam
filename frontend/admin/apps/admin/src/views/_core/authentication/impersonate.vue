<script lang="ts" setup>
// 模拟登录落地页：管理员窗口以 URL fragment 传递的凭据（#token=<base64(JSON)>）
// 完成目标用户会话落地并进入后台。fragment 不进服务端日志/网络传输。
import { onMounted, ref } from 'vue';
import { useRouter } from 'vue-router';

import { DEFAULT_HOME_PATH } from '@vben/constants';

import { Spin } from 'ant-design-vue';

import { useAuthStore } from '#/stores';

const router = useRouter();
const authStore = useAuthStore();
const error = ref('');

onMounted(async () => {
  const fragment = window.location.hash.slice(1); // 去掉 # 后的 fragment（注意路由 hash 混用）
  // URL 形如 /#/auth/impersonate#<b64>：取最后一个 # 之后
  const idx = window.location.href.lastIndexOf('#');
  const b64 = idx === -1 ? '' : window.location.href.slice(idx + 1);
  void fragment;
  if (!b64) {
    error.value = '缺少模拟凭据';
    return;
  }
  try {
    const json = decodeURIComponent(escape(window.atob(b64)));
    const resp = JSON.parse(json);
    await authStore.authImpersonationLogin(resp);
    router.replace(DEFAULT_HOME_PATH);
  } catch (error_: any) {
    error.value = error_?.message || '模拟登录失败';
  }
});
</script>

<template>
  <div class="flex min-h-screen items-center justify-center">
    <div v-if="!error" class="flex items-center gap-2">
      <Spin />
      <span>正在以目标用户身份进入控制台…</span>
    </div>
    <div v-else class="text-destructive">{{ error }}</div>
  </div>
</template>
