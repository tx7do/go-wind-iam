<script lang="ts" setup>
import type { VxeGridProps } from '#/adapter/vxe-table';
import type { IdentityProvider } from '#/generated/api/admin/service/v1';

import { h, ref } from 'vue';

import { Page } from '@vben/common-ui';
import { LucideFilePenLine, LucideTrash2 } from '@vben/icons';

import { message, Switch, Tag } from 'ant-design-vue';

import { useVbenVxeGrid } from '#/adapter/vxe-table';
import {
  createProviderApi,
  deleteProviderApi,
  listProvidersApi,
  updateProviderApi,
} from '#/api/composables';
import TableActions, { type TableAction } from '#/components/TableActions.vue';
import TableAddButton from '#/components/TableAddButton.vue';
import { $t } from '#/locales';

import ProviderDrawer from './provider-drawer.vue';

defineOptions({ name: 'IdentityProviderManagement' });

const drawerOpen = ref(false);
const editing = ref<IdentityProvider | null>(null);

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

const gridOptions: VxeGridProps<IdentityProvider> = {
  toolbarConfig: { custom: true, refresh: true, zoom: true },
  height: 'auto',
  pagerConfig: { enabled: false },
  rowConfig: { isHover: true, keyField: 'id' },
  stripe: true,
  // 全量小列表：整表取回后走 proxy 返回形状，开关/删除后 reload 复用同一链路
  proxyConfig: {
    ajax: {
      query: async () => {
        const items = await listProvidersApi();
        return { items: items ?? [], total: items?.length ?? 0 };
      },
    },
  },
  columns: [
    { title: $t('page.identityProvider.name'), field: 'name', width: 160 },
    {
      title: $t('page.identityProvider.displayName'),
      field: 'displayName',
      width: 160,
    },
    {
      title: $t('page.identityProvider.type'),
      field: 'type',
      width: 110,
      slots: { default: 'type' },
    },
    {
      title: $t('page.identityProvider.enabled'),
      field: 'enabled',
      width: 90,
      slots: { default: 'enabled' },
    },
    {
      title: $t('page.identityProvider.sortOrder'),
      field: 'sortOrder',
      width: 80,
    },
    {
      title: $t('ui.table.action'),
      field: 'action',
      width: 180,
      slots: { default: 'action' },
    },
  ],
};

const [Grid, gridApi] = useVbenVxeGrid({ gridOptions });

function openCreate() {
  editing.value = null;
  drawerOpen.value = true;
}

function openEdit(row: any) {
  editing.value = row;
  drawerOpen.value = true;
}

/** 抽屉提交：创建或更新（更新时 name 不可改）。 */
async function onSubmitted(payload: {
  config: string;
  displayName: string;
  emailDomains: string[];
  emailDomainsText: string;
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
      emailDomains: payload.emailDomains,
      enabled: payload.enabled,
      iconUrl: payload.iconUrl,
      id: editing.value.id,
      sortOrder: payload.sortOrder,
    });
    message.success($t('page.identityProvider.updated'));
  } else {
    await createProviderApi({
      config: payload.config,
      displayName: payload.displayName,
      emailDomains: payload.emailDomains,
      enabled: payload.enabled,
      iconUrl: payload.iconUrl,
      name: payload.name,
      sortOrder: payload.sortOrder,
      type: payload.type,
    });
    message.success($t('page.identityProvider.created'));
  }
  drawerOpen.value = false;
  await gridApi.reload();
}

async function onToggleEnabled(row: any, checked: boolean) {
  await updateProviderApi({
    config: row.config,
    displayName: row.displayName,
    emailDomains: row.emailDomains ?? [],
    enabled: checked,
    iconUrl: row.iconUrl,
    id: row.id,
    sortOrder: row.sortOrder ?? 0,
  });
  message.success(
    checked
      ? $t('page.identityProvider.enabledOn')
      : $t('page.identityProvider.enabledOff'),
  );
  await gridApi.reload();
}

async function onDelete(row: any) {
  await deleteProviderApi(row.id ?? '');
  message.success($t('page.identityProvider.deleted'));
  await gridApi.reload();
}

/* 操作列描述符：编辑行内、删除 Popconfirm 确认（TableActions 统一定式） */
function buildRowActions(): TableAction[] {
  return [
    {
      key: 'edit',
      label: $t('common.edit'),
      icon: h(LucideFilePenLine),
      onClick: openEdit,
    },
    {
      key: 'delete',
      label: $t('common.delete'),
      icon: h(LucideTrash2),
      danger: true,
      confirm: { title: $t('page.identityProvider.deleteConfirm') },
      onClick: onDelete,
    },
  ];
}
</script>

<template>
  <Page :title="$t('page.identityProvider.moduleName')" auto-content-height>
    <div class="flex h-full min-h-0 flex-col gap-3">
      <p class="text-muted-foreground text-sm">
        {{ $t('page.identityProvider.description') }}
      </p>

      <div class="min-h-0 flex-1">
      <Grid>
        <template #toolbar-tools>
          <TableAddButton
            :text="$t('page.identityProvider.create')"
            @click="openCreate"
          />
        </template>
        <template #type="{ row }">
          <Tag :color="typeColor[row.type] ?? 'default'">
            {{ typeToName(row.type) }}
          </Tag>
        </template>
        <template #enabled="{ row }">
          <Switch
            :checked="row.enabled"
            @change="(v: any) => onToggleEnabled(row, Boolean(v))"
          />
        </template>
        <template #action="{ row }">
          <TableActions :row="row" :actions="buildRowActions()" />
        </template>
      </Grid>
      </div>
    </div>

    <ProviderDrawer
      v-model:open="drawerOpen"
      :editing="editing"
      @submitted="onSubmitted"
    />
  </Page>
</template>
