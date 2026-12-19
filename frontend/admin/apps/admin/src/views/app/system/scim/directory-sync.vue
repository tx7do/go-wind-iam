<script lang="ts" setup>
import type { SyncDirectoryResponse } from '#/generated/api/admin/service/v1';

import { onMounted, ref } from 'vue';

import { Page } from '@vben/common-ui';

import {
  Alert,
  Button,
  Card,
  Descriptions,
  DescriptionsItem,
  message,
  Select,
  Switch,
  Tag,
} from 'ant-design-vue';

import {
  listDirectoryConnectorsApi,
  listProvidersApi,
  syncDirectoryApi,
} from '#/api';

defineOptions({ name: 'DirectorySyncManagement' });

const loadingConnectors = ref(false);
const connectors = ref<string[]>([]);
/** 已配置的外部身份源（目录同步按 provider_id 触发，config 里放 LDAP 配置） */
const providers = ref<
  { displayName?: string; id?: string; name?: string; type?: string }[]
>([]);
const providerId = ref<string | undefined>(undefined);
const full = ref(true);

const syncing = ref(false);
const result = ref<null | SyncDirectoryResponse>(null);
const errorText = ref('');

async function loadConnectors() {
  loadingConnectors.value = true;
  try {
    connectors.value = await listDirectoryConnectorsApi();
  } catch (error: any) {
    errorText.value = error?.message ?? '加载目录连接器失败';
  }
  try {
    providers.value = await listProvidersApi();
    if (!providerId.value && providers.value.length > 0) {
      providerId.value = providers.value[0]?.id;
    }
  } catch (error: any) {
    errorText.value = error?.message ?? '加载身份源失败';
  } finally {
    loadingConnectors.value = false;
  }
}

async function onSync() {
  if (!providerId.value) {
    message.warning('请选择目录身份源');
    return;
  }
  syncing.value = true;
  result.value = null;
  errorText.value = '';
  try {
    const resp = await syncDirectoryApi({
      full: full.value,
      providerId: providerId.value,
    });
    result.value = resp;
    const errCount = resp.errors?.length ?? 0;
    if (errCount > 0) {
      message.warning(`同步完成，但有 ${errCount} 条错误`);
    } else {
      message.success('目录同步完成');
    }
  } catch (error: any) {
    errorText.value = error?.message ?? '目录同步失败';
  } finally {
    syncing.value = false;
  }
}

onMounted(loadConnectors);
</script>

<template>
  <Page title="入向目录同步">
    <Card>
      <div class="text-muted-foreground mb-4 text-sm">
        入向同步（Inbound Provisioning）：从 LDAP / AD
        等企业目录惰性导入组织单元与用户。 选择连接器后触发一次同步；<code>
          全量
        </code>
        会对账并停用目录中已移除的用户， 关闭则为增量同步。
      </div>

      <Alert
        v-if="errorText"
        class="mb-4"
        show-icon
        type="error"
        :message="errorText"
        closable
        @close="errorText = ''"
      />

      <div class="flex flex-wrap items-end gap-4">
        <div class="min-w-[260px]">
          <div class="mb-1 text-sm">目录身份源（provider）</div>
          <Select
            v-model:value="providerId"
            :loading="loadingConnectors"
            :options="
              providers.map((p) => ({
                label: p.displayName || p.name || p.id || '',
                value: p.id,
              }))
            "
            class="w-full"
            placeholder="选择已配置的身份源"
          />
        </div>
        <div class="flex items-center gap-2 pb-1">
          <Switch v-model:checked="full" />
          <span class="text-sm">全量对账（full）</span>
        </div>
        <Button
          :disabled="!providerId"
          :loading="syncing"
          type="primary"
          @click="onSync"
        >
          立即同步
        </Button>
        <Button :loading="loadingConnectors" @click="loadConnectors">
          刷新连接器
        </Button>
      </div>

      <div class="mt-4 flex flex-wrap items-center gap-2">
        <span class="text-muted-foreground text-sm">已注册连接器：</span>
        <Tag v-for="name in connectors" :key="name" color="blue">
          {{ name }}
        </Tag>
        <Tag
          v-if="connectors.length === 0 && !loadingConnectors"
          color="orange"
        >
          尚未注册任何目录连接器
        </Tag>
      </div>

      <template v-if="result">
        <div class="mb-2 mt-6 text-base font-medium">本次同步结果</div>
        <Descriptions bordered :column="3" size="small">
          <DescriptionsItem label="组织单元新增">
            {{ result.orgUnitsCreated ?? 0 }}
          </DescriptionsItem>
          <DescriptionsItem label="组织单元更新">
            {{ result.orgUnitsUpdated ?? 0 }}
          </DescriptionsItem>
          <DescriptionsItem label="关联关系创建">
            {{ result.linksCreated ?? 0 }}
          </DescriptionsItem>
          <DescriptionsItem label="用户新增">
            {{ result.usersCreated ?? 0 }}
          </DescriptionsItem>
          <DescriptionsItem label="用户更新">
            {{ result.usersUpdated ?? 0 }}
          </DescriptionsItem>
          <DescriptionsItem label="用户停用">
            {{ result.usersDisabled ?? 0 }}
          </DescriptionsItem>
        </Descriptions>

        <Alert
          v-if="(result.errors?.length ?? 0) > 0"
          class="mt-4"
          show-icon
          type="warning"
        >
          <template #message>同步错误（{{ result.errors?.length }}）</template>
          <template #description>
            <ul class="list-inside list-disc">
              <li v-for="(err, idx) in result.errors" :key="idx">{{ err }}</li>
            </ul>
          </template>
        </Alert>
      </template>
    </Card>
  </Page>
</template>
