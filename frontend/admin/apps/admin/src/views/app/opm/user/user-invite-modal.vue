<script lang="ts" setup>
import type { identityservicev1_CreateInvitationResponse } from '#/generated/api/admin/service/v1';

import { computed, ref, watch } from 'vue';

import {
  Alert,
  Button,
  Form,
  FormItem,
  Input,
  message,
  Modal,
  Select,
  Space,
  TypographyText,
} from 'ant-design-vue';

import {
  createInvitationApi,
  defaultInviteBaseUrl,
  fetchListOrgUnits,
  fetchListRoles,
  PaginationQuery,
  revokeInvitationApi,
} from '#/api';
import { useUserViewStore } from '#/views/app/opm/user/user-view.state';

const props = defineProps<{
  open: boolean;
}>();

const emit = defineEmits<{
  (e: 'update:open', value: boolean): void;
}>();

const userViewStore = useUserViewStore();

const loading = ref(false);
const email = ref('');
const roleIds = ref<number[]>([]);
const orgUnitIds = ref<number[]>([]);
const sendEmail = ref(true);
const errorMsg = ref('');

const roles = ref<{ label: string; value: number }[]>([]);
const orgUnits = ref<{ label: string; value: number }[]>([]);

/** 创建成功后的结果（令牌 / 链接 / 过期时间），供管理员复制转发。 */
const result = ref<identityservicev1_CreateInvitationResponse | null>(null);

const emailValid = computed(() =>
  /^[^\s@]+@[^\s@.]+\.[^\s@]+$/.test(email.value.trim()),
);

const inviteUrl = computed(() => {
  if (!result.value?.inviteUrl) return '';
  if (result.value.inviteUrl.startsWith('http')) return result.value.inviteUrl;
  return `${defaultInviteBaseUrl()}${result.value.inviteUrl}`;
});

async function loadOptions() {
  try {
    const [roleResp, orgResp] = await Promise.all([
      fetchListRoles(
        new PaginationQuery({
          formValues: {
            status: 'ON',
            tenant_id: userViewStore.currentTenantId ?? 0,
            type__not: 'TEMPLATE',
          },
          paging: { page: 1, pageSize: 500 },
        }),
      ),
      fetchListOrgUnits(
        new PaginationQuery({
          formValues: { status: 'ON' },
          paging: { page: 1, pageSize: 500 },
        }),
      ),
    ]);
    roles.value = (roleResp?.items ?? []).map((r: any) => ({
      label: r.name ?? String(r.id),
      value: Number(r.id),
    }));
    orgUnits.value = (orgResp?.items ?? []).map((o: any) => ({
      label: o.name ?? String(o.id),
      value: Number(o.id),
    }));
  } catch {
    // 选项加载失败不阻断：仍可创建不带角色/组织的邀请
  }
}

function resetForm() {
  email.value = '';
  roleIds.value = [];
  orgUnitIds.value = [];
  sendEmail.value = true;
  errorMsg.value = '';
  result.value = null;
}

async function handleSubmit() {
  errorMsg.value = '';
  if (!emailValid.value) {
    errorMsg.value = '请输入有效的邮箱地址';
    return;
  }
  loading.value = true;
  try {
    result.value = await createInvitationApi({
      email: email.value.trim(),
      inviteBaseUrl: defaultInviteBaseUrl(),
      orgUnitIds: orgUnitIds.value.map(String),
      roleIds: roleIds.value.map(String),
      sendEmail: sendEmail.value,
      tenantId: String(userViewStore.currentTenantId ?? 0),
    });
    message.success('邀请已创建');
  } catch (error: any) {
    errorMsg.value = error?.message || '创建邀请失败';
  } finally {
    loading.value = false;
  }
}

async function handleCopy() {
  if (!inviteUrl.value) return;
  try {
    await navigator.clipboard.writeText(inviteUrl.value);
    message.success('邀请链接已复制');
  } catch {
    message.warning('复制失败，请手动复制链接');
  }
}

async function handleRevoke() {
  const token = result.value?.token;
  if (!token) return;
  try {
    await revokeInvitationApi(token);
    result.value = null;
    message.success('邀请已撤销');
  } catch (error: any) {
    message.error(error?.message || '撤销邀请失败');
  }
}

function handleClose() {
  emit('update:open', false);
}

watch(
  () => props.open,
  (open) => {
    if (open) {
      resetForm();
      loadOptions();
    }
  },
);
</script>

<template>
  <Modal
    :confirm-loading="loading"
    :footer="null"
    :open="open"
    title="邀请成员"
    :width="560"
    @cancel="handleClose"
  >
    <template v-if="result">
      <Alert
        class="mb-4"
        :message="
          sendEmail
            ? '邀请已创建，并已向受邀人邮箱发送邀请邮件'
            : '邀请已创建，请把下方链接发给受邀人'
        "
        show-icon
        type="success"
      />
      <div class="mb-4">
        <div class="text-muted-foreground mb-1 text-sm">
          邀请链接（7 天内有效）
        </div>
        <Space class="w-full" direction="vertical">
          <TypographyText class="break-all" copyable>
            {{ inviteUrl }}
          </TypographyText>
          <Space>
            <Button size="small" @click="handleCopy">复制链接</Button>
            <Button danger size="small" @click="handleRevoke">
              撤销邀请
            </Button>
          </Space>
        </Space>
      </div>
      <div class="flex justify-end">
        <Button type="primary" @click="handleClose">完成</Button>
      </div>
    </template>

    <template v-else>
      <Form layout="vertical">
        <FormItem label="受邀人邮箱" required>
          <Input
            v-model:value="email"
            :disabled="loading"
            placeholder="example@example.com"
          />
        </FormItem>
        <FormItem label="分配角色（可选）">
          <Select
            v-model:value="roleIds"
            :disabled="loading"
            mode="multiple"
            :options="roles"
            placeholder="受邀人加入后分配的角色"
            style="width: 100%"
          />
        </FormItem>
        <FormItem label="归属组织（可选）">
          <Select
            v-model:value="orgUnitIds"
            :disabled="loading"
            mode="multiple"
            :options="orgUnits"
            placeholder="受邀人加入后归属的组织"
            style="width: 100%"
          />
        </FormItem>
      </Form>

      <p v-if="errorMsg" class="text-destructive mb-2 text-sm">
        {{ errorMsg }}
      </p>

      <div class="flex justify-end gap-2">
        <Button :disabled="loading" @click="handleClose">取消</Button>
        <Button :loading="loading" type="primary" @click="handleSubmit">
          创建邀请
        </Button>
      </div>
    </template>
  </Modal>
</template>
