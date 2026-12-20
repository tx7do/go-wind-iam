<script lang="ts" setup>
import type { VxeGridProps } from '#/adapter/vxe-table';
import type { TableAction } from '#/components/TableActions.vue';
import type { permissionservicev1_DynamicGroup as DynamicGroup } from '#/generated/api/admin/service/v1';

import { h } from 'vue';

import { Page, useVbenDrawer, type VbenFormProps } from '@vben/common-ui';
import { LucideFilePenLine, LucideRefreshCw, LucideTrash2 } from '@vben/icons';

import { notification } from 'ant-design-vue';

import { useVbenVxeGrid } from '#/adapter/vxe-table';
import {
  fetchListDynamicGroups,
  PaginationQuery,
  useDeleteDynamicGroup,
  useReconcileAllDynamicGroups,
  useReconcileDynamicGroup,
} from '#/api';
import TableActions from '#/components/TableActions.vue';
import TableAddButton from '#/components/TableAddButton.vue';
import TableExportButton from '#/components/TableExportButton.vue';
import { $t } from '#/locales';

import DynamicGroupDrawer from './dynamic-group-drawer.vue';

const { mutateAsync: deleteDynamicGroup } = useDeleteDynamicGroup();
const { mutateAsync: reconcileDynamicGroup } = useReconcileDynamicGroup();
const { mutateAsync: reconcileAllDynamicGroups } =
  useReconcileAllDynamicGroups();

const formOptions: VbenFormProps = {
  collapsed: false,
  showCollapseButton: false,
  submitOnEnter: true,
  schema: [
    {
      component: 'Input',
      fieldName: 'code',
      label: $t('page.dynamicGroup.code'),
      componentProps: {
        placeholder: $t('ui.placeholder.input'),
        allowClear: true,
      },
    },
    {
      component: 'Input',
      fieldName: 'name',
      label: $t('page.dynamicGroup.name'),
      componentProps: {
        placeholder: $t('ui.placeholder.input'),
        allowClear: true,
      },
    },
  ],
};

const gridOptions: VxeGridProps<DynamicGroup> = {
  toolbarConfig: {
    custom: true,
    export: true,
    refresh: true,
    zoom: true,
  },
  height: 'auto',
  exportConfig: {},
  pagerConfig: {},
  rowConfig: { isHover: true },
  stripe: true,

  proxyConfig: {
    ajax: {
      query: async ({ page }, formValues) => {
        return await fetchListDynamicGroups(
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
    { title: $t('page.dynamicGroup.name'), field: 'name' },
    { title: $t('page.dynamicGroup.code'), field: 'code' },
    { title: $t('page.dynamicGroup.rule'), field: 'rule', showOverflow: true },
    { title: $t('page.dynamicGroup.roleId'), field: 'roleId' },
    { title: $t('page.dynamicGroup.memberCount'), field: 'memberCount' },
    {
      title: $t('page.dynamicGroup.status'),
      field: 'status',
      slots: { default: 'status' },
      width: 100,
    },
    {
      title: $t('page.dynamicGroup.lastReconciledAt'),
      field: 'lastReconciledAt',
      formatter: 'formatDateTime',
      width: 160,
    },
    {
      title: $t('ui.table.action'),
      field: 'action',
      fixed: 'right',
      slots: { default: 'action' },
      // 3 个「图标+双字」动作（重算/编辑/删除）的实际渲染宽约 215px，160 会把末位裁掉
      width: 230,
    },
  ],
};

const exportFetcher = (page: number, pageSize: number) =>
  fetchListDynamicGroups(new PaginationQuery({ paging: { page, pageSize } }));

const [Grid, gridApi] = useVbenVxeGrid({ gridOptions, formOptions });

const [Drawer, drawerApi] = useVbenDrawer({
  connectedComponent: DynamicGroupDrawer,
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
    await deleteDynamicGroup({ id: row.id });
    notification.success({ message: $t('ui.notification.delete_success') });
    await gridApi.reload();
  } catch {
    notification.error({ message: $t('ui.notification.delete_failed') });
  }
}

async function handleReconcile(row: any) {
  try {
    const resp = await reconcileDynamicGroup({ id: row.id, prune: true });
    notification.success({
      message: $t('page.dynamicGroup.reconcileResult', {
        matched: resp.matched ?? 0,
        added: resp.added ?? 0,
        removed: resp.removed ?? 0,
      }),
    });
    await gridApi.reload();
  } catch {
    notification.error({ message: $t('page.dynamicGroup.reconcileFailed') });
  }
}

async function handleReconcileAll() {
  try {
    await reconcileAllDynamicGroups({ prune: true });
    notification.success({
      message: $t('page.dynamicGroup.reconcileAllSuccess'),
    });
    await gridApi.reload();
  } catch {
    notification.error({ message: $t('page.dynamicGroup.reconcileFailed') });
  }
}

function buildRowActions(): TableAction[] {
  return [
    {
      key: 'reconcile',
      label: $t('page.dynamicGroup.reconcile'),
      icon: h(LucideRefreshCw),
      onClick: handleReconcile,
    },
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
          moduleName: $t('page.dynamicGroup.moduleName'),
        }),
      },
      onClick: handleDelete,
    },
  ];
}
</script>

<template>
  <Page auto-content-height>
    <Grid :table-title="$t('menu.permission.dynamicGroup')">
      <template #toolbar-tools>
        <TableExportButton
          :fetcher="exportFetcher"
          :columns="gridOptions.columns"
          filename="dynamic-groups"
        />
        <a-button @click="handleReconcileAll">
          <LucideRefreshCw class="mr-1" />
          {{ $t('page.dynamicGroup.reconcileAll') }}
        </a-button>
        <TableAddButton @click="handleCreate" />
      </template>
      <template #status="{ row }">
        <a-tag :color="row.status === 'ENABLED' ? 'green' : 'default'">
          {{
            row.status === 'ENABLED'
              ? $t('page.dynamicGroup.enabled')
              : $t('page.dynamicGroup.disabled')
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
