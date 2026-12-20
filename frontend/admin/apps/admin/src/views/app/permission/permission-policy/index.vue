<script lang="ts" setup>
import type { VxeGridProps } from '#/adapter/vxe-table';
import type { TableAction } from '#/components/TableActions.vue';
import type { permissionservicev1_PermissionPolicy as PermissionPolicy } from '#/generated/api/admin/service/v1';

import { h } from 'vue';

import { Page, useVbenDrawer, type VbenFormProps } from '@vben/common-ui';
import { LucideFilePenLine, LucideTrash2 } from '@vben/icons';

import { notification } from 'ant-design-vue';

import { useVbenVxeGrid } from '#/adapter/vxe-table';
import {
  fetchListPermissionPolicies,
  PaginationQuery,
  useDeletePermissionPolicy,
} from '#/api';
import TableActions from '#/components/TableActions.vue';
import TableAddButton from '#/components/TableAddButton.vue';
import TableExportButton from '#/components/TableExportButton.vue';
import { $t } from '#/locales';

import PermissionPolicyDrawer from './permission-policy-drawer.vue';

const { mutateAsync: deletePolicy } = useDeletePermissionPolicy();

// 策略引擎展示名（CASBIN/OPA/CEL/SQL 枚举 → 本地化文案）
const POLICY_ENGINES = ['CASBIN', 'OPA', 'CEL', 'SQL'] as const;

function policyEngineToName(engine?: string): string {
  if (!engine) return '-';
  return POLICY_ENGINES.includes(engine as any)
    ? $t(`page.permissionPolicy.engine.${engine}`)
    : engine;
}

const formOptions: VbenFormProps = {
  collapsed: false,
  showCollapseButton: false,
  submitOnEnter: true,
  schema: [
    {
      component: 'Input',
      fieldName: 'permissionId',
      label: $t('page.permissionPolicy.permissionId'),
      componentProps: {
        placeholder: $t('ui.placeholder.input'),
        allowClear: true,
      },
    },
    {
      component: 'Select',
      fieldName: 'policyEngine',
      label: $t('page.permissionPolicy.policyEngine'),
      componentProps: {
        options: POLICY_ENGINES.map((value) => ({
          label: policyEngineToName(value),
          value,
        })),
        placeholder: $t('ui.placeholder.select'),
        allowClear: true,
      },
    },
  ],
};

const gridOptions: VxeGridProps<PermissionPolicy> = {
  toolbarConfig: { custom: true, export: true, refresh: true, zoom: true },
  height: 'auto',
  exportConfig: {},
  pagerConfig: {},
  rowConfig: { isHover: true },
  stripe: true,
  proxyConfig: {
    ajax: {
      query: async ({ page }, formValues) => {
        return await fetchListPermissionPolicies(
          new PaginationQuery({
            paging: { page: page.currentPage, pageSize: page.pageSize },
            formValues,
          }),
        );
      },
    },
  },
  columns: [
    { title: $t('ui.table.seq'), type: 'seq', width: 50 },
    { title: $t('page.permissionPolicy.permissionId'), field: 'permissionId' },
    {
      title: $t('page.permissionPolicy.policyEngine'),
      field: 'policyEngine',
      formatter: ({ cellValue }) => policyEngineToName(cellValue),
      width: 140,
    },
    {
      title: $t('page.permissionPolicy.definition'),
      field: 'definition',
      showOverflow: true,
    },
    {
      title: $t('page.permissionPolicy.evalOrder'),
      field: 'evalOrder',
      width: 100,
    },
    { title: $t('page.permissionPolicy.version'), field: 'version', width: 90 },
    {
      title: $t('page.permissionPolicy.status'),
      field: 'status',
      slots: { default: 'status' },
      width: 100,
    },
    {
      title: $t('ui.table.createdAt'),
      field: 'createdAt',
      formatter: 'formatDateTime',
      width: 160,
    },
    {
      title: $t('ui.table.action'),
      field: 'action',
      fixed: 'right',
      slots: { default: 'action' },
      width: 140,
    },
  ],
};

const exportFetcher = (page: number, pageSize: number) =>
  fetchListPermissionPolicies(
    new PaginationQuery({ paging: { page, pageSize } }),
  );

const [Grid, gridApi] = useVbenVxeGrid({ gridOptions, formOptions });

const [Drawer, drawerApi] = useVbenDrawer({
  connectedComponent: PermissionPolicyDrawer,
  onOpenChange(isOpen: boolean) {
    if (!isOpen) {
      gridApi.reload();
    }
  },
});

function openDrawer(create: boolean, row?: any) {
  drawerApi.setData({ create, row });
  drawerApi.open();
}

function handleCreate() {
  openDrawer(true);
}

function handleEdit(row: any) {
  openDrawer(false, row);
}

async function handleDelete(row: any) {
  try {
    await deletePolicy({ id: row.id });
    notification.success({ message: $t('ui.notification.delete_success') });
    await gridApi.reload();
  } catch {
    notification.error({ message: $t('ui.notification.delete_failed') });
  }
}

function buildRowActions(): TableAction[] {
  return [
    {
      key: 'edit',
      label: $t('common.edit'),
      icon: h(LucideFilePenLine),
      onClick: handleEdit,
    },
    {
      key: 'delete',
      label: $t('common.delete'),
      icon: h(LucideTrash2),
      danger: true,
      confirm: {
        title: $t('ui.text.do_you_want_delete', {
          moduleName: $t('page.permissionPolicy.moduleName'),
        }),
      },
      onClick: handleDelete,
    },
  ];
}
</script>

<template>
  <Page auto-content-height>
    <Grid :table-title="$t('menu.permission.permissionPolicy')">
      <template #toolbar-tools>
        <TableExportButton
          :fetcher="exportFetcher"
          :columns="gridOptions.columns"
          filename="permission-policies"
        />
        <TableAddButton @click="handleCreate" />
      </template>
      <template #status="{ row }">
        <a-tag :color="row.status === 'ON' ? 'green' : 'default'">
          {{
            row.status === 'ON'
              ? $t('page.permissionPolicy.on')
              : $t('page.permissionPolicy.off')
          }}
        </a-tag>
      </template>
      <template #action="{ row }">
        <TableActions :row="row" :actions="buildRowActions()" />
      </template>
    </Grid>
    <Drawer />
  </Page>
</template>
