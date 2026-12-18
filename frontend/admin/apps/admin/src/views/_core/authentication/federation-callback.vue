<script lang="ts" setup>
import { onMounted } from 'vue';
import { useRoute, useRouter } from 'vue-router';

import { $t } from '@vben/locales';

import { Spin } from 'ant-design-vue';

import { useAuthStore } from '#/stores';

defineOptions({ name: 'FederationCallback' });

const route = useRoute();
const router = useRouter();
const authStore = useAuthStore();

/**
 * 联邦登录回调页。
 *
 * 浏览器链路：登录页 → IdP → admin 后端 /admin/v1/federation/callback/{provider}
 * → 后端 302 回本页并在 URL query 带令牌（前端是 hash 路由，fragment 被路由占用）。
 * 本页读取 query 落会话后进后台；缺令牌时提示并退回登录页。
 */
onMounted(async () => {
  // 令牌放在 URL query（前端是 hash 路由，fragment 已被路由占用）
  const q = route.query;
  const accessToken = (q.access_token as string) ?? '';

  if (!accessToken) {
    await router.replace({ path: '/auth/login' });
    return;
  }

  const mfaOperationId =
    q.mfa_required === 'true' ? ((q.mfa_operation_id as string) ?? '') : '';

  const result = await authStore.federationLogin({
    accessToken,
    expiresIn: (q.expires_in as string) ?? undefined,
    mfaOperationId: mfaOperationId || undefined,
    refreshExpiresIn: (q.refresh_expires_in as string) ?? undefined,
    refreshToken: (q.refresh_token as string) ?? undefined,
    sessionId: (q.session_id as string) ?? undefined,
    tokenType: (q.token_type as string) ?? undefined,
  });

  // 服务端要求二次验证：回到登录页的动态码步骤
  if (result?.mfaOperationId) {
    await router.replace({
      path: '/auth/login',
      query: { mfa_operation_id: result.mfaOperationId },
    });
  }
});
</script>

<template>
  <div class="flex h-full w-full items-center justify-center">
    <Spin
      :spinning="true"
      :tip="$t('authentication.ssoLoggingIn')"
      size="large"
    />
  </div>
</template>
