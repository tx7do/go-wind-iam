<script lang="ts" setup>
import type { Consent } from '#/api';

import { onMounted, ref } from 'vue';

import { Page } from '@vben/common-ui';

import { Button, Card, List, message, Modal, Spin } from 'ant-design-vue';

import {
  confirmEnrollWebauthn,
  generateBackupCodes,
  listBackupCodes,
  listMfaMethods,
  revokeMfaDevice,
  startEnrollWebauthn,
} from '#/api/composables/mfa';
import {
  listMyConsentsApi,
  revokeMyConsentApi,
} from '#/api/composables/session';
import { closeMyAccount } from '#/api/composables/user-profile';
import { useAuthStore } from '#/stores';
import { createCredential, isWebAuthnSupported } from '#/utils/webauthn';

const ListItem = List.Item;
const ListItemMeta = List.Item.Meta;

const secureSettingList = [
  {
    key: '1',
    title: '账户密码',
    description: '当前密码强度：：强',
    extra: '修改',
  },
  {
    key: '2',
    title: '密保手机',
    description: '已绑定手机：：138****8293',
    extra: '修改',
  },
  {
    key: '3',
    title: '密保问题',
    description: '未设置密保问题，密保问题可有效保护账户安全',
    extra: '修改',
  },
  {
    key: '4',
    title: '备用邮箱',
    description: '已绑定邮箱：：ant***sign.com',
    extra: '修改',
  },
  {
    key: '5',
    title: 'MFA 设备',
    description: '未绑定 MFA 设备，绑定后，可以进行二次确认',
    extra: '修改',
  },
];

const loading = ref(false);
const remaining = ref(0);
const generatedAt = ref<null | string>(null);
const newCodes = ref<string[]>([]);
const showCodes = ref(false);
const generating = ref(false);
/** Passkey 凭据汇总（后端只下发条数，凭据本身不可导出） */
const passkeyCount = ref(0);
const passkeyBusy = ref(false);
const passkeySupported = isWebAuthnSupported();
/** 已授权应用（OIDC consent），可逐条撤销 */
const consents = ref<Consent[]>([]);
const consentsLoading = ref(false);

/** 账号注销 */
const authStore = useAuthStore();
const closeOpen = ref(false);
const closeBusy = ref(false);
const closeReason = ref('');

/** 打开注销确认弹窗 */
function onCloseAccount() {
  closeReason.value = '';
  closeOpen.value = true;
}

/** 确认注销：状态置为 CLOSED 并吊销令牌/会话，前端引导重新登录 */
async function onConfirmClose() {
  closeBusy.value = true;
  try {
    await closeMyAccount({ remark: closeReason.value.trim() || undefined });
    message.success('账号已注销');
    closeOpen.value = false;
    await authStore.reauthenticate();
  } finally {
    closeBusy.value = false;
  }
}

/** 备份码是明文的最后机会：弹窗让用户抄走，关掉后无法再查 */
function openCodes(codes: string[]) {
  newCodes.value = codes;
  showCodes.value = true;
}

async function loadStatus() {
  loading.value = true;
  try {
    const res = await listBackupCodes();
    remaining.value = res.remaining;
    generatedAt.value = res.generatedAt ?? null;
  } catch {
    // 未绑定 TOTP 时后端会拒绝，静默即可
    remaining.value = 0;
  } finally {
    loading.value = false;
  }
}

function onGenerate() {
  const doGenerate = async () => {
    generating.value = true;
    try {
      const res = await generateBackupCodes(10);
      openCodes(res.codes ?? []);
      await loadStatus();
      message.success('已生成新的备份码，旧备份码已全部作废');
    } catch (error: any) {
      message.error(error?.message ?? '生成失败，请先绑定 TOTP');
    } finally {
      generating.value = false;
    }
  };

  // 已有可用码时重新生成会整体作废旧批，必须确认
  if (remaining.value > 0) {
    Modal.confirm({
      content: `当前还有 ${remaining.value} 个未使用的备份码，重新生成会让它们全部失效，确定继续吗？`,
      okText: '继续生成',
      onOk: doGenerate,
      title: '重新生成备份码',
    });
    return;
  }
  doGenerate();
}

async function copyAll() {
  try {
    await navigator.clipboard.writeText(newCodes.value.join('\n'));
    message.success('已复制到剪贴板');
  } catch {
    message.warning('复制失败，请手动抄写');
  }
}

async function loadPasskeys() {
  try {
    const res: any = await listMfaMethods();
    const row = (res?.items ?? []).find(
      (it: any) => it.method === 'WEBAUTHN' && it.enabled,
    );
    // Display 形如 "Passkey × 2"，取条数
    passkeyCount.value = row
      ? Number.parseInt(String(row.display).replaceAll(/\D/g, ''), 10) || 0
      : 0;
  } catch {
    passkeyCount.value = 0;
  }
}

/** 注册新 Passkey：系统弹窗 → 提交 attestation */
async function onAddPasskey() {
  if (passkeyBusy.value) return;
  passkeyBusy.value = true;
  try {
    const start = await startEnrollWebauthn('当前设备');
    if (!start?.webauthn?.optionsJson) {
      throw new Error('Passkey 不可用');
    }
    const assertion = await createCredential(start.webauthn.optionsJson);
    await confirmEnrollWebauthn({
      assertion,
      display: '当前设备',
      operationId: start.operationId,
    });
    await loadPasskeys();
    message.success('已添加 Passkey');
  } catch (error: any) {
    message.error(error?.message ?? '添加失败');
  } finally {
    passkeyBusy.value = false;
  }
}

function onRemovePasskeys() {
  Modal.confirm({
    content: `将解绑全部 ${passkeyCount.value} 个 Passkey，之后需重新添加才能用 Passkey 登录。`,
    okText: '全部解绑',
    onOk: async () => {
      await revokeMfaDevice({ credentialId: 'passkey.all' });
      await loadPasskeys();
      message.success('已解绑全部 Passkey');
    },
    title: '解绑 Passkey',
  });
}

async function loadConsents() {
  consentsLoading.value = true;
  try {
    consents.value = await listMyConsentsApi();
  } catch {
    consents.value = [];
  } finally {
    consentsLoading.value = false;
  }
}

/** 撤销后该应用下次授权必须重新征求同意 */
function onRevokeConsent(clientId: string, clientName: string) {
  Modal.confirm({
    content: `撤销后，${clientName} 下次访问将重新征求你的授权。`,
    okText: '撤销授权',
    onOk: async () => {
      await revokeMyConsentApi(clientId);
      await loadConsents();
      message.success('已撤销授权');
    },
    title: '撤销授权',
  });
}

/** scope 串转成可读文案（与后端同意页保持同口径） */
function scopeText(scope?: string): string {
  if (!scope) return '-';
  return scope.split(/\s+/).filter(Boolean).join(' · ');
}

onMounted(() => {
  loadStatus();
  loadPasskeys();
  loadConsents();
});
</script>

<template>
  <Page :title="$t('page.user.profile.tab.securitySettings')">
    <List>
      <template v-for="item in secureSettingList" :key="item.key">
        <ListItem>
          <ListItemMeta>
            <template #title>
              {{ item.title }}
              <div v-if="item.extra" class="extra">
                {{ item.extra }}
              </div>
            </template>
            <template #description>
              <div>{{ item.description }}</div>
            </template>
          </ListItemMeta>
        </ListItem>
      </template>
    </List>

    <!-- 备份码：TOTP 认证器丢失后唯一的自助登录方式 -->
    <Card class="mt-4" size="small" title="MFA 备份码">
      <Spin :spinning="loading">
        <p class="text-muted-foreground text-sm">
          认证器丢失时，可用备份码代替 6 位动态码登录。每个备份码只能用一次。
        </p>
        <p class="mt-2 text-sm">
          <template v-if="remaining > 0">
            剩余可用 <b>{{ remaining }}</b> 个
            <span v-if="generatedAt" class="text-muted-foreground">
              （生成于 {{ new Date(generatedAt).toLocaleString() }}）
            </span>
          </template>
          <template v-else> 暂无可用备份码，生成后请离线妥善保存。 </template>
        </p>
        <Button
          :loading="generating"
          class="mt-3"
          type="primary"
          @click="onGenerate"
        >
          {{ remaining > 0 ? '重新生成' : '生成备份码' }}
        </Button>
      </Spin>
    </Card>

    <!-- Passkey：比动态码更抗钓鱼，且无需输入 -->
    <Card class="mt-4" size="small" title="Passkey（WebAuthn）">
      <p class="text-muted-foreground text-sm">
        用系统指纹/面容/PIN 或安全密钥完成二次验证，不受钓鱼页影响。
      </p>
      <p class="mt-2 text-sm">
        <template v-if="passkeyCount > 0">
          已绑定 <b>{{ passkeyCount }}</b> 个 Passkey
        </template>
        <template v-else-if="passkeySupported"> 尚未绑定 Passkey。 </template>
        <template v-else> 当前浏览器不支持 Passkey。 </template>
      </p>
      <div v-if="passkeySupported" class="mt-3 flex gap-2">
        <Button :loading="passkeyBusy" type="primary" @click="onAddPasskey">
          添加 Passkey
        </Button>
        <Button v-if="passkeyCount > 0" @click="onRemovePasskeys">
          全部解绑
        </Button>
      </div>
    </Card>

    <!-- 已授权应用：用户可自助撤销，撤销后下次授权重新询问 -->
    <Card class="mt-4" size="small" title="已授权应用">
      <Spin :spinning="consentsLoading">
        <p class="text-muted-foreground text-sm">
          以下应用已获你授权访问账号信息。撤销后，该应用下次登录会重新征求同意。
        </p>
        <div
          v-if="consents.length === 0"
          class="text-muted-foreground mt-3 text-sm"
        >
          暂无已授权应用。
        </div>
        <div
          v-for="c in consents"
          :key="c.clientId"
          class="border-border mt-3 flex items-center justify-between gap-3 border-t pt-3"
        >
          <div class="min-w-0">
            <div class="truncate text-sm font-medium">{{ c.clientName }}</div>
            <div class="text-muted-foreground truncate text-xs">
              授权范围：{{ scopeText(c.scope) }}
            </div>
            <div v-if="c.grantedAt" class="text-muted-foreground text-xs">
              授权于 {{ new Date(c.grantedAt).toLocaleString() }}
            </div>
          </div>
          <Button
            danger
            size="small"
            @click="
              onRevokeConsent(
                c.clientId ?? '',
                c.clientName ?? c.clientId ?? '',
              )
            "
          >
            撤销授权
          </Button>
        </div>
      </Spin>
    </Card>

    <!-- 账号注销：状态置为 CLOSED，保留数据，可由管理员恢复 -->
    <Card class="mt-4" size="small" title="注销账号">
      <p class="text-muted-foreground text-sm">
        注销后账号将无法登录，当前会话立即失效；数据会被保留，管理员可按需恢复。
        默认超级管理员不可注销。
      </p>
      <Button class="mt-3" danger @click="onCloseAccount">注销账号</Button>
    </Card>

    <Modal
      :confirm-loading="closeBusy"
      :open="closeOpen"
      ok-text="确认注销"
      ok-type="danger"
      title="注销账号"
      @cancel="closeOpen = false"
      @ok="onConfirmClose"
    >
      <p class="text-sm">
        注销后账号将无法登录，当前会话立即失效。请输入注销原因（可选）：
      </p>
      <textarea
        v-model="closeReason"
        class="border-input mt-2 w-full rounded border p-2 text-sm"
        placeholder="例如：不再使用"
        rows="3"
      ></textarea>
    </Modal>

    <Modal
      :footer="null"
      :open="showCodes"
      title="备份码（只显示这一次）"
      width="480px"
      @cancel="showCodes = false"
    >
      <p class="text-destructive mb-2 text-sm">
        关闭后无法再次查看，请立刻抄写或下载保存。
      </p>
      <div class="code-grid">
        <span v-for="code in newCodes" :key="code">{{ code }}</span>
      </div>
      <div class="mt-4 flex gap-2">
        <Button type="primary" @click="copyAll">复制全部</Button>
        <Button @click="showCodes = false">我已保存</Button>
      </div>
    </Modal>
  </Page>
</template>

<style lang="less" scoped>
.extra {
  float: right;
  margin-top: 10px;
  margin-right: 30px;
  font-weight: normal;
  color: #1890ff;
  cursor: pointer;
}

.code-grid {
  display: grid;
  grid-template-columns: repeat(2, 1fr);
  gap: 8px;
  padding: 12px;
  font-family: monospace;
  font-size: 16px;
  letter-spacing: 1px;
  background: rgb(0 0 0 / 4%);
  border-radius: 6px;
}
</style>
