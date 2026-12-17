<script lang="ts" setup>
import { onMounted, ref } from 'vue';

import { Page } from '@vben/common-ui';

import { Button, Card, List, message, Modal, Spin } from 'ant-design-vue';

import { generateBackupCodes, listBackupCodes } from '#/api/composables/mfa';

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

onMounted(loadStatus);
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
