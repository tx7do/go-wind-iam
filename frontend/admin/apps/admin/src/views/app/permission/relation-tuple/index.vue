<script lang="ts" setup>
import type { VxeGridProps } from '#/adapter/vxe-table';
import type { TableAction } from '#/components/TableActions.vue';
import type { permissionservicev1_RelationTuple as RelationTuple } from '#/generated/api/admin/service/v1';

import { h } from 'vue';

import { Page, useVbenDrawer, type VbenFormProps } from '@vben/common-ui';
import { LucideFilePenLine, LucideSearch, LucideTrash2 } from '@vben/icons';

import { notification } from 'ant-design-vue';

import { useVbenVxeGrid } from '#/adapter/vxe-table';
import {
  fetchListRelationTuples,
  PaginationQuery,
  useCheckRelationTuple,
  useDeleteRelationTuple,
} from '#/api';
import TableActions from '#/components/TableActions.vue';
import TableAddButton from '#/components/TableAddButton.vue';
import TableExportButton from '#/components/TableExportButton.vue';
import { $t } from '#/locales';

import RelationTupleCheckModal from './relation-tuple-check-modal.vue';
import RelationTupleDrawer from './relation-tuple-drawer.vue';
import RelationTupleImportModal from './relation-tuple-import-modal.vue';
import RelationTupleUsersModal from './relation-tuple-users-modal.vue';

const { mutateAsync: deleteTuple } = useDeleteRelationTuple();
const { mutateAsync: checkTuple } = useCheckRelationTuple();

const formOptions: VbenFormProps = {
  collapsed: false,
  showCollapseButton: false,
  submitOnEnter: true,
  schema: [
    {
      component: 'Input',
      fieldName: 'user',
      label: $t('page.relationTuple.user'),
      componentProps: {
        placeholder: $t('ui.placeholder.input'),
        allowClear: true,
      },
    },
    {
      component: 'Input',
      fieldName: 'relation',
      label: $t('page.relationTuple.relation'),
      componentProps: {
        placeholder: $t('ui.placeholder.input'),
        allowClear: true,
      },
    },
    {
      component: 'Input',
      fieldName: 'object',
      label: $t('page.relationTuple.object'),
      componentProps: {
        placeholder: $t('ui.placeholder.input'),
        allowClear: true,
      },
    },
  ],
};

const gridOptions: VxeGridProps<RelationTuple> = {
  toolbarConfig: { custom: true, export: true, refresh: true, zoom: true },
  height: 'auto',
  exportConfig: {},
  pagerConfig: {},
  rowConfig: { isHover: true },
  stripe: true,
  proxyConfig: {
    ajax: {
      query: async ({ page }, formValues) => {
        return await fetchListRelationTuples(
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
    { title: $t('page.relationTuple.user'), field: 'user' },
    { title: $t('page.relationTuple.relation'), field: 'relation' },
    { title: $t('page.relationTuple.object'), field: 'object' },
    {
      title: $t('page.relationTuple.tenantId'),
      field: 'tenantId',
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
      // 检查/编辑/删除 三钮并排，210 起放得下
      width: 210,
    },
  ],
};

const exportFetcher = (page: number, pageSize: number) =>
  fetchListRelationTuples(new PaginationQuery({ paging: { page, pageSize } }));

const [Grid, gridApi] = useVbenVxeGrid({ gridOptions, formOptions });

const [Drawer, drawerApi] = useVbenDrawer({
  connectedComponent: RelationTupleDrawer,
  onOpenChange(isOpen: boolean) {
    if (!isOpen) {
      gridApi.reload();
    }
  },
});

const [CheckModal, checkModalApi] = useVbenDrawer({
  connectedComponent: RelationTupleCheckModal,
});

const [ImportModal, importModalApi] = useVbenDrawer({
  connectedComponent: RelationTupleImportModal,
});

const [UsersModal, usersModalApi] = useVbenDrawer({
  connectedComponent: RelationTupleUsersModal,
});

function handleImport() {
  importModalApi.setData({});
  importModalApi.open();
}

function handleUsersForObject() {
  usersModalApi.setData({});
  usersModalApi.open();
}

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

function handleCheck() {
  checkModalApi.setData({});
  checkModalApi.open();
}

async function handleDelete(row: any) {
  try {
    await deleteTuple({ id: row.id });
    notification.success({ message: $t('ui.notification.delete_success') });
    await gridApi.reload();
  } catch {
    notification.error({ message: $t('ui.notification.delete_failed') });
  }
}

function buildRowActions(): TableAction[] {
  return [
    {
      key: 'check',
      label: $t('page.relationTuple.check'),
      icon: h(LucideSearch),
      onClick: async (row) => {
        try {
          const resp = await checkTuple({
            user: row.user,
            relation: row.relation,
            object: row.object,
          });
          notification.info({
            message: $t('page.relationTuple.checkResult', {
              allowed: resp.allowed ? 'true' : 'false',
            }),
          });
        } catch {
          notification.error({ message: $t('page.relationTuple.checkFailed') });
        }
      },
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
          moduleName: $t('page.relationTuple.moduleName'),
        }),
      },
      onClick: handleDelete,
    },
  ];
}
</script>

<template>
  <Page auto-content-height>
    <Grid :table-title="$t('menu.permission.relationTuple')">
      <template #toolbar-tools>
        <TableExportButton
          :fetcher="exportFetcher"
          :columns="gridOptions.columns"
          filename="relation-tuples"
        />
        <a-button @click="handleImport">
          {{ $t('page.relationTuple.import') }}
        </a-button>
        <a-button @click="handleUsersForObject">
          {{ $t('page.relationTuple.usersForObject') }}
        </a-button>
        <a-button @click="handleCheck">
          <LucideSearch class="mr-1" />
          {{ $t('page.relationTuple.check') }}
        </a-button>
        <TableAddButton @click="handleCreate" />
      </template>
      <template #action="{ row }">
        <TableActions :row="row" :actions="buildRowActions()" />
      </template>
    </Grid>
    <Drawer />
    <CheckModal />
    <ImportModal @reload="gridApi.reload()" />
    <UsersModal />
  </Page>
</template>
