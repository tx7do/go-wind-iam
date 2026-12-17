<script lang="ts" setup>
/**
 * 两步验证（TOTP）绑定页：状态展示 → 扫码绑定 → 动态码确认 → 解绑。
 * 契约：i_mfa.proto；secret 展示/二维码由 core 签发（qrCodeDataUri）。
 */
import type { MfaStartEnrollResult } from '#/api/composables/mfa';

import type {
  authenticationservicev1_EnrolledMethod,
  authenticationservicev1_GetMFAStatusResponse,
} from '#/generated/api/admin/service/v1';

import { onMounted, ref } from 'vue';

import { Card, Input, message, Tag } from 'ant-design-vue';

import {
  confirmMfaEnroll,
  disableMfa,
  getMfaStatus,
  startMfaEnroll,
  type MfaMethod,
} from '#/api/composables/mfa';

const status = ref<authenticationservicev1_GetMFAStatusResponse>();
const loading = ref(false);

// enroll 流程状态
const enrollOp = ref<MfaStartEnrollResult>();
const enrollCode = ref('');
const enrollOpen = ref(false);

// disable 流程状态
const disableCode = ref('');
const disableTarget = ref<authenticationservicev1_EnrolledMethod>();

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
  } catch (e: any) {
    message.error(e?.message || '发起绑定失败');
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
      enrollOpen.value = false;
      enrollOp.value = undefined;
      enrollCode.value = '';
      await refresh();
    } else {
      message.error('动态码不正确');
    }
  } catch (e: any) {
    message.error(e?.message || '确认失败');
  } finally {
    loading.value = false;
  }
}

async function disable(method: MfaMethod) {
  if (disableCode.value.length !== 6) {
    message.warning('请输入当前动态码以确认解绑');
    return;
  }
  loading.value = true;
  try {
    await disableMfa({ method, totpCode: disableCode.value });
    message.success('已解绑');
    disableCode.value = '';
    disableTarget.value = undefined;
    await refresh();
  } catch (e: any) {
    message.error(e?.message || '解绑失败');
  } finally {
    loading.value = false;
  }
}

onMounted(refresh);
</script>

<template>
  <Card :loading="loading" title="两步验证（TOTP）">
    <template #extra>
      <Tag v-if="status?.enabled" color="green">已启用</Tag>
      <Tag v-else color="orange">未启用</Tag>
    </template>

    <div v-if="!status?.enabled" class="py-2">
      <p class="text-muted-foreground mb-3 text-sm">
        启用后，登录需要在密码之外输入验证器 App 中的 6 位动态码，大幅提升账号安全性。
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
        <p class="mb-2 text-sm">第 2 步：输入 App 中的 6 位动态码完成绑定：</p>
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
        v-for="m in status.enrolled"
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
          @click="disableTarget = m; disableCode = ''"
        >
          解绑
        </a-button>
      </div>

      <div v-if="disableTarget" class="border-t pt-4">
        <p class="mb-2 text-sm">
          解绑需要输入当前动态码（step-up 验证）：
        </p>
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
</template>
