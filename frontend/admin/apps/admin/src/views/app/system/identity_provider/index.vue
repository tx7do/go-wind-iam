<script lang="ts" setup>
import type { IdentityProvider } from '#/generated/api/admin/service/v1';

import { onMounted, ref } from 'vue';

import { Page } from '@vben/common-ui';

import {
  Button,
  Card,
  message,
  Popconfirm,
  Space,
  Switch,
  Table,
  Tag,
} from 'ant-design-vue';

import {
  createProviderApi,
  deleteProviderApi,
  listProvidersApi,
  updateProviderApi,
} from '#/api/composables';
import { $t } from '#/locales';

import ProviderDrawer from './provider-drawer.vue';

defineOptions({ name: 'IdentityProviderManagement' });

const loading = ref(false);
const providers = ref<IdentityProvider[]>([]);
const drawerOpen = ref(false);
const editing = ref<IdentityProvider | null>(null);

const columns = [
  {
    title: $t('page.identityProvider.name'),
    dataIndex: 'name',
    key: 'name',
    width: 160,
  },
  {
    title: $t('page.identityProvider.displayName'),
    dataIndex: 'displayName',
    key: 'displayName',
    width: 160,
  },
  {
    title: $t('page.identityProvider.type'),
    dataIndex: 'type',
    key: 'type',
    width: 110,
  },
  {
    title: $t('page.identityProvider.enabled'),
    dataIndex: 'enabled',
    key: 'enabled',
    width: 90,
  },
  {
    title: $t('page.identityProvider.sortOrder'),
    dataIndex: 'sortOrder',
    key: 'sortOrder',
    width: 80,
  },
  { title: $t('ui.table.action'), key: 'action', width: 180 },
];

const typeColor: Record<string, string> = {
  ldap: 'orange',
  oauth2: 'blue',
  oidc: 'green',
  saml: 'purple',
};

// 协议类型展示名（小写枚举 → 惯例写法），未知值回退原文
const typeLabel: Record<string, string> = {
  ldap: 'LDAP',
  oauth2: 'OAuth 2.0',
  oidc: 'OIDC',
  saml: 'SAML',
};

function typeToName(type?: string): string {
  if (!type) return '-';
  return typeLabel[type] ?? type;
}

async function loadProviders() {
  loading.value = true;
  try {
    providers.value = await listProvidersApi();
  } finally {
    loading.value = false;
  }
}

function openCreate() {
  editing.value = null;
  drawerOpen.value = true;
}

function openEdit(record: any) {
  editing.value = record;
  drawerOpen.value = true;
}

/** 抽屉提交：创建或更新（更新时 name 不可改）。 */
async function onSubmitted(payload: {
  config: string;
  displayName: string;
  enabled: boolean;
  iconUrl: string;
  name: string;
  sortOrder: number;
  type: string;
}) {
  if (editing.value?.id) {
    await updateProviderApi({
      config: payload.config,
      displayName: payload.displayName,
      enabled: payload.enabled,
      iconUrl: payload.iconUrl,
      id: editing.value.id,
      sortOrder: payload.sortOrder,
    });
    message.success($t('page.identityProvider.updated'));
  } else {
    await createProviderApi(payload);
    message.success($t('page.identityProvider.created'));
  }
  drawerOpen.value = false;
  await loadProviders();
}

async function onToggleEnabled(record: any, checked: boolean) {
  await updateProviderApi({
    config: record.config,
    displayName: record.displayName,
    enabled: checked,
    iconUrl: record.iconUrl,
    id: record.id,
    sortOrder: record.sortOrder ?? 0,
  });
  message.success(
    checked
      ? $t('page.identityProvider.enabledOn')
      : $t('page.identityProvider.enabledOff'),
  );
  await loadProviders();
}

async function onDelete(record: any) {
  await deleteProviderApi(record.id ?? '');
  message.success($t('page.identityProvider.deleted'));
  await loadProviders();
}

onMounted(loadProviders);
</script>

<template>
  <Page :title="$t('page.identityProvider.moduleName')">
    <Card>
      <div class="mb-4 flex items-center justify-between">
        <span class="text-muted-foreground text-sm">
          {{ $t('page.identityProvider.description') }}
        </span>
        <Button type="primary" @click="openCreate">
          {{ $t('page.identityProvider.create') }}
        </Button>
      </div>

      <Table
        :columns="columns"
        :data-source="providers"
        :loading="loading"
        :pagination="false"
        row-key="id"
      >
        <template #bodyCell="{ column, record }">
          <template v-if="column.key === 'type'">
            <Tag :color="typeColor[record.type] ?? 'default'">
              {{ typeToName(record.type) }}
            </Tag>
          </template>
          <template v-else-if="column.key === 'enabled'">
            <Switch
              :checked="record.enabled"
              @change="(v: any) => onToggleEnabled(record, Boolean(v))"
            />
          </template>
          <template v-else-if="column.key === 'action'">
            <Space>
              <Button size="small" type="link" @click="openEdit(record)">
                {{ $t('common.edit') }}
              </Button>
              <Popconfirm
                :title="$t('page.identityProvider.deleteConfirm')"
                @confirm="onDelete(record)"
              >
                <Button danger size="small" type="link">
                  {{ $t('common.delete') }}
                </Button>
              </Popconfirm>
            </Space>
          </template>
        </template>
      </Table>
    </Card>

    <ProviderDrawer
      v-model:open="drawerOpen"
      :editing="editing"
      @submitted="onSubmitted"
    />
  </Page>
</template>
