<script lang="ts" setup>
import type { VxeGridProps } from '#/adapter/vxe-table';
import type { TableAction } from '#/components/TableActions.vue';
import type { permissionservicev1_PrivilegeElevation as PrivilegeElevation } from '#/generated/api/admin/service/v1';

import { h } from 'vue';

import { Page, useVbenDrawer, type VbenFormProps } from '@vben/common-ui';
import { LucideCheck, LucideCircleStop, LucideRotateCcw } from '@vben/icons';

import { Modal, notification } from 'ant-design-vue';

import { useVbenVxeGrid } from '#/adapter/vxe-table';
import {
  fetchListPrivilegeElevations,
  PaginationQuery,
  useApprovePrivilegeElevation,
  useExpirePrivilegeElevations,
  useRevokePrivilegeElevation,
} from '#/api';
import TableActions from '#/components/TableActions.vue';
import TableAddButton from '#/components/TableAddButton.vue';
import TableExportButton from '#/components/TableExportButton.vue';
import { $t } from '#/locales';

import PrivilegeElevationDrawer from './privilege-elevation-drawer.vue';

const { mutateAsync: approveElevation } = useApprovePrivilegeElevation();
const { mutateAsync: revokeElevation } = useRevokePrivilegeElevation();
const { mutateAsync: expireElevations } = useExpirePrivilegeElevations();

const statusColor: Record<string, string> = {
  PENDING: 'blue',
  APPROVED: 'green',
  REJECTED: 'red',
  REVOKED: 'orange',
  EXPIRED: 'default',
};

/** 激活状态展示名（PENDING/APPROVED/... 枚举 → 本地化文案，未知值回退原文） */
function statusToName(status?: string): string {
  if (!status) return '-';
  const key = `enum.privilegeElevation.status.${status}`;
  return $t(key) === key ? status : $t(key);
}

const formOptions: VbenFormProps = {
  collapsed: false,
  showCollapseButton: false,
  submitOnEnter: true,
  schema: [
    {
      component: 'Input',
      fieldName: 'userId',
      label: $t('page.privilegeElevation.userId'),
      componentProps: {
        placeholder: $t('ui.placeholder.input'),
        allowClear: true,
      },
    },
    {
      component: 'Select',
      fieldName: 'status',
      label: $t('page.privilegeElevation.status'),
      componentProps: {
        options: Object.keys(statusColor).map((value) => ({
          label: statusToName(value),
          value,
        })),
        placeholder: $t('ui.placeholder.select'),
        allowClear: true,
      },
    },
  ],
};

const gridOptions: VxeGridProps<PrivilegeElevation> = {
  toolbarConfig: { custom: true, export: true, refresh: true, zoom: true },
  height: 'auto',
  exportConfig: {},
  pagerConfig: {},
  rowConfig: { isHover: true },
  stripe: true,
  proxyConfig: {
    ajax: {
      query: async ({ page }, formValues) => {
        return await fetchListPrivilegeElevations(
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
    { title: $t('page.privilegeElevation.userId'), field: 'userId' },
    { title: $t('page.privilegeElevation.roleId'), field: 'roleId' },
    {
      title: $t('page.privilegeElevation.reason'),
      field: 'reason',
      showOverflow: true,
    },
    {
      title: $t('page.privilegeElevation.durationMinutes'),
      field: 'durationMinutes',
    },
    {
      title: $t('page.privilegeElevation.status'),
      field: 'status',
      slots: { default: 'status' },
      width: 110,
    },
    {
      title: $t('page.privilegeElevation.expiresAt'),
      field: 'expiresAt',
      formatter: 'formatDateTime',
      width: 160,
    },
    {
      title: $t('ui.table.action'),
      field: 'action',
      fixed: 'right',
      slots: { default: 'action' },
      // 3 个「图标+双字」动作（批准/驳回/撤销）的实际渲染宽约 215px，180 会把末位裁掉
      width: 230,
    },
  ],
};

const exportFetcher = (page: number, pageSize: number) =>
  fetchListPrivilegeElevations(
    new PaginationQuery({ paging: { page, pageSize } }),
  );

const [Grid, gridApi] = useVbenVxeGrid({ gridOptions, formOptions });

const [Drawer, drawerApi] = useVbenDrawer({
  connectedComponent: PrivilegeElevationDrawer,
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

function handleApprove(row: any) {
  Modal.confirm({
    title: $t('page.privilegeElevation.approveTitle'),
    content: $t('page.privilegeElevation.approveConfirm'),
    onOk: async () => {
      try {
        await approveElevation({
          id: row.id,
          approved: true,
          comment: '',
          durationMinutes: 0,
        });
        notification.success({
          message: $t('page.privilegeElevation.approveSuccess'),
        });
        await gridApi.reload();
      } catch {
        notification.error({
          message: $t('page.privilegeElevation.approveFailed'),
        });
      }
    },
  });
}

function handleReject(row: any) {
  Modal.confirm({
    title: $t('page.privilegeElevation.rejectTitle'),
    content: $t('page.privilegeElevation.rejectConfirm'),
    onOk: async () => {
      try {
        await approveElevation({
          id: row.id,
          approved: false,
          comment: '',
          durationMinutes: 0,
        });
        notification.success({
          message: $t('page.privilegeElevation.rejectSuccess'),
        });
        await gridApi.reload();
      } catch {
        notification.error({
          message: $t('page.privilegeElevation.approveFailed'),
        });
      }
    },
  });
}

async function handleRevoke(row: any) {
  try {
    await revokeElevation({ id: row.id, comment: '' });
    notification.success({
      message: $t('page.privilegeElevation.revokeSuccess'),
    });
    await gridApi.reload();
  } catch {
    notification.error({ message: $t('page.privilegeElevation.revokeFailed') });
  }
}

async function handleExpireAll() {
  try {
    const resp = await expireElevations({ userId: '0' });
    notification.success({
      message: $t('page.privilegeElevation.expireResult', {
        expired: resp.expired ?? 0,
      }),
    });
    await gridApi.reload();
  } catch {
    notification.error({ message: $t('page.privilegeElevation.expireFailed') });
  }
}

function buildRowActions(): TableAction[] {
  return [
    {
      key: 'approve',
      label: $t('page.privilegeElevation.approve'),
      icon: h(LucideCheck),
      onClick: handleApprove,
    },
    {
      key: 'reject',
      label: $t('page.privilegeElevation.reject'),
      icon: h(LucideCircleStop),
      onClick: handleReject,
    },
    {
      key: 'revoke',
      label: $t('page.privilegeElevation.revoke'),
      icon: h(LucideRotateCcw),
      onClick: handleRevoke,
    },
  ];
}
</script>

<template>
  <Page auto-content-height>
    <Grid :table-title="$t('menu.permission.privilegeElevation')">
      <template #toolbar-tools>
        <TableExportButton
          :fetcher="exportFetcher"
          :columns="gridOptions.columns"
          filename="privilege-elevations"
        />
        <a-button @click="handleExpireAll">
          <LucideRotateCcw class="mr-1" />
          {{ $t('page.privilegeElevation.expireAll') }}
        </a-button>
        <TableAddButton @click="handleCreate" />
      </template>
      <template #status="{ row }">
        <a-tag :color="statusColor[row.status] ?? 'default'">
          {{ statusToName(row.status) }}
        </a-tag>
      </template>
      <template #action="{ row }">
        <TableActions :row="row" :actions="buildRowActions()" />
      </template>
    </Grid>
    <Drawer />
  </Page>
</template>
