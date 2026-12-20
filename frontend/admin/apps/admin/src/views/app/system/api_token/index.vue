<script lang="ts" setup>
/**
 * Scoped 管理 API 令牌：清单（prefix/scopes/状态/最近使用）→ 创建（一次性明文
 * 在抽屉里只展示一次）→ 停用/启用/删除（立即失效）。
 * 契约：i_api_token.proto（admin BFF 门面转发 core）。
 */
import type { VxeGridProps } from '#/adapter/vxe-table';
import type { TableAction } from '#/components/TableActions.vue';

import { h } from 'vue';

import { Page, useVbenDrawer, type VbenFormProps } from '@vben/common-ui';
import { LucideTrash } from '@vben/icons';

import { notification, Tag, Typography } from 'ant-design-vue';

import { useVbenVxeGrid } from '#/adapter/vxe-table';
import {
  fetchListApiTokens,
  useDeleteApiToken,
  useUpdateApiTokenStatus,
} from '#/api';
import TableActions from '#/components/TableActions.vue';
import TableAddButton from '#/components/TableAddButton.vue';
import { $t } from '#/locales';

import ApiTokenDrawer from './api-token-drawer.vue';

const { mutateAsync: deleteToken } = useDeleteApiToken();
const { mutateAsync: updateStatus } = useUpdateApiTokenStatus();

const formOptions: VbenFormProps = {
  collapsed: false,
  showCollapseButton: false,
  submitOnEnter: true,
  schema: [
    {
      component: 'Input',
      fieldName: 'name',
      label: $t('page.apiToken.name'),
      componentProps: {
        placeholder: $t('ui.placeholder.input'),
        allowClear: true,
      },
    },
  ],
};

const gridOptions: VxeGridProps = {
  toolbarConfig: {
    custom: true,
    refresh: true,
    zoom: true,
  },
  height: 'auto',
  pagerConfig: {},
  rowConfig: {
    isHover: true,
  },
  stripe: true,
  proxyConfig: {
    ajax: {
      // 令牌清单量小（管理面资产），全量拉取后前端过滤/展示
      query: async () => {
        const resp = await fetchListApiTokens();
        const items = resp?.items ?? [];
        return { items, total: items.length };
      },
    },
  },
  columns: [
    {
      title: $t('page.apiToken.name'),
      field: 'name',
      fixed: 'left',
      minWidth: 140,
    },
    {
      title: $t('page.apiToken.prefix'),
      field: 'tokenPrefix',
      minWidth: 110,
      slots: { default: 'prefix' },
    },
    {
      title: $t('page.apiToken.scopes'),
      field: 'scopes',
      minWidth: 260,
      slots: { default: 'scopes' },
    },
    {
      title: $t('page.apiToken.status'),
      field: 'status',
      width: 96,
      slots: { default: 'status' },
    },
    {
      title: $t('page.apiToken.lastUsedAt'),
      field: 'lastUsedAt',
      minWidth: 150,
      formatter: ({ cellValue }) =>
        cellValue ? String(cellValue).replace('T', ' ').slice(0, 19) : '—',
    },
    {
      title: $t('page.apiToken.createdAt'),
      field: 'createdAt',
      minWidth: 150,
      formatter: ({ cellValue }) =>
        cellValue ? String(cellValue).replace('T', ' ').slice(0, 19) : '—',
    },
    {
      title: $t('ui.table.action'),
      field: 'action',
      fixed: 'right',
      width: 160,
      slots: { default: 'action' },
    },
  ],
};

const [ApiTokenGrid, gridApi] = useVbenVxeGrid({ gridOptions, formOptions });

const [Drawer, drawerApi] = useVbenDrawer({
  // 连接抽离的抽屉组件
  connectedComponent: ApiTokenDrawer,

  onOpenChange(isOpen: boolean) {
    if (!isOpen) {
      // 关闭（含创建成功后）重载表格
      gridApi.reload();
    }
  },
});

function onOpenCreate() {
  drawerApi.setData({});
  drawerApi.open();
}

/* 操作列描述符：停用/启用行内、删除 Popconfirm 确认（定式由 TableActions 统一执行） */
function buildRowActions(row: any): TableAction[] {
  const actions: TableAction[] = [];
  if (row.status === 'ENABLED') {
    actions.push({
      key: 'disable',
      label: $t('page.apiToken.disable'),
      onClick: async () => {
        await updateStatus({ id: row.id, status: 'DISABLED' });
        notification.success({ message: $t('page.apiToken.disabled') });
        gridApi.reload();
      },
    });
  } else {
    actions.push({
      key: 'enable',
      label: $t('page.apiToken.enable'),
      onClick: async () => {
        await updateStatus({ id: row.id, status: 'ENABLED' });
        notification.success({ message: $t('page.apiToken.enabled') });
        gridApi.reload();
      },
    });
  }
  actions.push({
    key: 'delete',
    label: $t('page.apiToken.delete'),
    icon: h(LucideTrash),
    danger: true,
    confirm: {
      title: $t('page.apiToken.deleteConfirm'),
    },
    onClick: async () => {
      await deleteToken(row.id);
      notification.success({ message: $t('page.apiToken.deleted') });
      gridApi.reload();
    },
  });
  return actions;
}
</script>

<template>
  <Page auto-content-height>
    <ApiTokenGrid>
      <template #toolbar-tools>
        <TableAddButton
          :text="$t('page.apiToken.create')"
          @click="onOpenCreate"
        />
      </template>
      <template #prefix="{ row }">
        <Typography.Text code>…{{ row.tokenPrefix }}</Typography.Text>
      </template>
      <template #scopes="{ row }">
        <Tag v-for="sc in row.scopes || []" :key="sc" class="mb-1" color="blue">
          {{ sc }}
        </Tag>
        <span
          v-if="(row.scopes || []).length === 0"
          class="text-muted-foreground"
        >
          —
        </span>
      </template>
      <template #status="{ row }">
        <Tag :color="row.status === 'ENABLED' ? 'green' : 'orange'">
          {{
            row.status === 'ENABLED'
              ? $t('page.apiToken.statusEnabled')
              : $t('page.apiToken.statusDisabled')
          }}
        </Tag>
      </template>
      <template #action="{ row }">
        <TableActions :actions="buildRowActions(row)" :row="row" />
      </template>
    </ApiTokenGrid>

    <Drawer />
  </Page>
</template>
