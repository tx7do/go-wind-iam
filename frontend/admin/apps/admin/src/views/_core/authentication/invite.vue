<script lang="ts" setup>
import type { identityservicev1_Invitation } from '#/generated/api/admin/service/v1';

import { onMounted, ref } from 'vue';
import { useRoute, useRouter } from 'vue-router';

import { $t } from '@vben/locales';

import {
  Alert,
  Button,
  Form,
  FormItem,
  Input,
  InputPassword,
} from 'ant-design-vue';

import { acceptInvitationApi, getInvitationApi } from '#/api/composables';

defineOptions({ name: 'InvitationAccept' });

const route = useRoute();
const router = useRouter();

const token = ref('');
const loading = ref(false);
const accepting = ref(false);
const errorMsg = ref('');
const invitation = ref<identityservicev1_Invitation | null>(null);
const notFound = ref(false);

const nickname = ref('');
const realname = ref('');
const password = ref('');
const confirmPassword = ref('');

/** 加载邀请详情：令牌无效/过期时给出明确提示。 */
async function loadInvitation() {
  if (!token.value) {
    notFound.value = true;
    return;
  }
  loading.value = true;
  try {
    invitation.value = await getInvitationApi(token.value);
    if (!invitation.value) {
      notFound.value = true;
    }
  } catch {
    notFound.value = true;
  } finally {
    loading.value = false;
  }
}

/** 接受邀请：建号成功后跳转登录页。 */
async function onAccept() {
  errorMsg.value = '';
  if (!password.value) {
    errorMsg.value = '请输入密码';
    return;
  }
  if (password.value !== confirmPassword.value) {
    errorMsg.value = '两次输入的密码不一致';
    return;
  }
  accepting.value = true;
  try {
    await acceptInvitationApi({
      nickname: nickname.value.trim() || undefined,
      password: password.value,
      realname: realname.value.trim() || undefined,
      token: token.value,
    });
    router.push('/auth/login');
  } catch (error: any) {
    errorMsg.value = error?.message || '接受邀请失败';
  } finally {
    accepting.value = false;
  }
}

onMounted(() => {
  token.value = String(route.params.token ?? '');
  loadInvitation();
});
</script>

<template>
  <div class="w-full">
    <h3 class="mb-2 text-lg font-medium">接受邀请</h3>

    <template v-if="notFound">
      <Alert
        class="mb-4"
        message="邀请链接无效或已过期"
        show-icon
        type="warning"
      />
      <p class="text-muted-foreground mb-4 text-sm">
        请联系邀请人重新发送邀请链接，或直接前往登录页。
      </p>
      <Button block size="large" @click="router.push('/auth/login')">
        前往登录
      </Button>
    </template>

    <template v-else>
      <p v-if="loading" class="text-muted-foreground mb-4 text-sm">
        正在加载邀请信息…
      </p>

      <template v-if="invitation">
        <Alert
          v-if="invitation.inviterName"
          class="mb-4"
          :message="`${invitation.inviterName} 邀请你加入${invitation.tenantName ? `「${invitation.tenantName}」` : ' GoWind Admin'}`"
          show-icon
          type="info"
        />
        <p class="text-muted-foreground mb-4 text-sm">
          受邀邮箱：{{ invitation.email }}
        </p>

        <Form layout="vertical">
          <FormItem label="昵称（可选）">
            <Input
              v-model:value="nickname"
              :disabled="accepting"
              placeholder="不填则默认取邮箱前缀"
              size="large"
            />
          </FormItem>
          <FormItem label="真实姓名（可选）">
            <Input
              v-model:value="realname"
              :disabled="accepting"
              placeholder="真实姓名"
              size="large"
            />
          </FormItem>
          <FormItem label="设置密码">
            <InputPassword
              v-model:value="password"
              :disabled="accepting"
              placeholder="至少 8 位，含大小写与数字"
              size="large"
            />
          </FormItem>
          <FormItem label="确认密码">
            <InputPassword
              v-model:value="confirmPassword"
              :disabled="accepting"
              placeholder="再次输入密码"
              size="large"
              @press-enter="onAccept"
            />
          </FormItem>
        </Form>

        <p v-if="errorMsg" class="text-destructive mb-2 text-sm">
          {{ errorMsg }}
        </p>

        <Button
          :loading="accepting"
          block
          size="large"
          type="primary"
          @click="onAccept"
        >
          接受邀请并创建账号
        </Button>
      </template>

      <div class="mt-4 text-center text-sm">
        {{ $t('authentication.alreadyHaveAccount') }}
        <span
          class="vben-link text-sm font-normal"
          @click="router.push('/auth/login')"
        >
          {{ $t('authentication.goToLogin') }}
        </span>
      </div>
    </template>
  </div>
</template>
