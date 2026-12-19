<script lang="ts" setup>
import type { UserIdentity } from '#/generated/api/admin/service/v1';

import { onMounted, onUnmounted, ref } from 'vue';

import { Page } from '@vben/common-ui';
import { IconifyIcon } from '@vben/icons';

import {
  Button,
  Card,
  Input,
  List,
  message,
  Popconfirm,
  Spin,
  Tag,
} from 'ant-design-vue';

import {
  confirmEmailBind,
  getMe,
  listMyIdentitiesApi,
  sendEmailBindCode,
  unlinkMyIdentityApi,
} from '#/api/composables';

defineOptions({ name: 'AccountBindPage' });
const ListItem = List.Item;
const ListItemMeta = List.Item.Meta;

const loading = ref(false);
const identities = ref<UserIdentity[]>([]);

/** 加载我的外部身份绑定（联邦登录建立的账号链接）。 */
async function loadIdentities() {
  loading.value = true;
  try {
    identities.value = await listMyIdentitiesApi();
  } finally {
    loading.value = false;
  }
}

/** 解除一条外部身份绑定；解绑后该身份源登录会按邮箱重新匹配或新建账号。 */
async function onUnlink(id: string) {
  await unlinkMyIdentityApi(id);
  message.success('已解除绑定');
  await loadIdentities();
}

// ── 邮箱换绑（双向确认：先发验证码到新邮箱，再确认） ──
const bindEmail = ref('');
const bindCode = ref('');
const bindSending = ref(false);
const bindSubmitting = ref(false);
const bindCountdown = ref(0);
let bindTimer: ReturnType<typeof setInterval> | undefined;

/** 向新邮箱发送换绑验证码（60s 倒计时）。 */
async function onSendBindCode() {
  if (bindSending.value || bindCountdown.value > 0) return;
  const email = bindEmail.value.trim();
  if (!/^[^\s@]+@[^\s@.]+\.[^\s@]+$/.test(email)) {
    message.warning('请输入有效的邮箱地址');
    return;
  }
  bindSending.value = true;
  try {
    await sendEmailBindCode(email);
    message.success('验证码已发送，请查收新邮箱');
    bindCountdown.value = 60;
    bindTimer = setInterval(() => {
      bindCountdown.value -= 1;
      if (bindCountdown.value <= 0) {
        clearInterval(bindTimer);
        bindTimer = undefined;
      }
    }, 1000);
  } finally {
    bindSending.value = false;
  }
}

/** 确认换绑：服务端校验验证码后更新当前用户邮箱。 */
async function onConfirmBind() {
  const email = bindEmail.value.trim();
  const code = bindCode.value.trim();
  if (!email || !code) {
    message.warning('请输入新邮箱与验证码');
    return;
  }
  bindSubmitting.value = true;
  try {
    await confirmEmailBind(email, code);
    message.success('邮箱换绑成功');
    bindEmail.value = '';
    bindCode.value = '';
    await loadCurrentEmail();
  } finally {
    bindSubmitting.value = false;
  }
}

// ── 当前已绑定邮箱 ──
const currentEmail = ref('');
const currentEmailLoading = ref(false);

/** 拉取当前账号邮箱，展示在换绑卡片上方 */
async function loadCurrentEmail() {
  currentEmailLoading.value = true;
  try {
    const me = await getMe();
    currentEmail.value = me?.email ?? '';
  } catch {
    currentEmail.value = '';
  } finally {
    currentEmailLoading.value = false;
  }
}

onUnmounted(() => {
  if (bindTimer) clearInterval(bindTimer);
});

onMounted(() => {
  loadIdentities();
  loadCurrentEmail();
});
</script>

<template>
  <Page title="外部身份绑定">
    <Spin :spinning="loading">
      <List :data-source="identities">
        <template #renderItem="{ item }">
          <ListItem>
            <ListItemMeta>
              <template #avatar>
                <IconifyIcon class="avatar" icon="ri:link-m" color="#1677ff" />
              </template>
              <template #title>
                {{ item.displayName || item.username || item.externalId }}
                <Tag v-if="item.email" class="ml-2">{{ item.email }}</Tag>
              </template>
              <template #description>
                <div>
                  外部标识：{{ item.externalId }} · 身份源 ID：{{
                    item.providerId
                  }}
                </div>
                <div v-if="item.linkedAt">绑定时间：{{ item.linkedAt }}</div>
              </template>
            </ListItemMeta>
            <Popconfirm
              title="确定解除该外部身份绑定吗？"
              @confirm="onUnlink(item.id ?? '')"
            >
              <Button danger size="small" type="link">解绑</Button>
            </Popconfirm>
          </ListItem>
        </template>
      </List>
      <div
        v-if="!loading && identities.length === 0"
        class="text-muted-foreground py-6 text-center"
      >
        暂无外部身份绑定，可通过登录页的身份源按钮登录自动绑定
      </div>
    </Spin>

    <Card class="mt-4" size="small" title="邮箱换绑">
      <div class="mb-3 flex items-center gap-2 text-sm">
        <span class="text-muted-foreground">当前邮箱：</span>
        <span v-if="currentEmailLoading" class="text-muted-foreground">
          加载中…
        </span>
        <span v-else-if="currentEmail">{{ currentEmail }}</span>
        <span v-else class="text-muted-foreground">未绑定</span>
      </div>
      <div class="flex flex-wrap items-center gap-2">
        <Input
          v-model:value="bindEmail"
          class="min-w-60"
          placeholder="新邮箱地址"
          @press-enter="onSendBindCode"
        />
        <Button
          :disabled="bindCountdown > 0"
          :loading="bindSending"
          @click="onSendBindCode"
        >
          {{ bindCountdown > 0 ? `${bindCountdown}s` : '发送验证码' }}
        </Button>
        <Input
          v-model:value="bindCode"
          class="w-40"
          :maxlength="6"
          placeholder="6 位验证码"
          @press-enter="onConfirmBind"
        />
        <Button :loading="bindSubmitting" type="primary" @click="onConfirmBind">
          确认换绑
        </Button>
      </div>
      <p class="text-muted-foreground mt-2 text-xs">
        验证码将发送至新邮箱，10
        分钟内有效；确认后当前账号的登录邮箱将更新为新邮箱。
      </p>
    </Card>
  </Page>
</template>

<style lang="less" scoped>
.avatar {
  font-size: 36px !important;
}
</style>
