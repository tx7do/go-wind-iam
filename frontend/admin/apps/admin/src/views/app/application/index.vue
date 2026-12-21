<script lang="ts" setup>
import type { VxeGridProps } from '#/adapter/vxe-table';
import type { TableAction } from '#/components/TableActions.vue';
import type { applicationservicev1_Application as Application } from '#/generated/api/admin/service/v1';

import { h, ref } from 'vue';

import { Page, useVbenDrawer, type VbenFormProps } from '@vben/common-ui';
import {
  createIconifyIcon,
  LucideFilePenLine,
  LucideTrash2,
} from '@vben/icons';

import { message, notification, Tag } from 'ant-design-vue';

import { useVbenVxeGrid } from '#/adapter/vxe-table';
import {
  fetchListApplications,
  PaginationQuery,
  statusList,
  statusToColor,
  statusToName,
  useDeleteApplication,
  useResetClientSecret,
} from '#/api';
import TableActions from '#/components/TableActions.vue';
import TableAddButton from '#/components/TableAddButton.vue';
import TableExportButton from '#/components/TableExportButton.vue';
import { $t } from '#/locales';

import ApplicationDrawer from './application-drawer.vue';
import OidcDebugDrawer from './oidc-debug-drawer.vue';

defineOptions({ name: 'ApplicationManagement' });

const LuKeyRound = createIconifyIcon('lucide:key-round');
const LuBug = createIconifyIcon('lucide:bug-play');

/**
 * 接入应用管理（OIDC client 注册表）：
 * client_id 服务端按应用名派生签发；client_secret 哈希存储，
 * 仅创建/重置时明文返回一次（见 secretOpen 一次性弹窗）。
 */
const { mutateAsync: deleteApplication } = useDeleteApplication();
const { mutateAsync: resetClientSecret } = useResetClientSecret();

const formOptions: VbenFormProps = {
  collapsed: false,
  showCollapseButton: false,
  submitOnEnter: true,
  schema: [
    {
      component: 'Input',
      fieldName: 'name',
      label: $t('page.application.name'),
      componentProps: {
        placeholder: $t('ui.placeholder.input'),
        allowClear: true,
      },
    },
    {
      component: 'Input',
      fieldName: 'clientId',
      label: $t('page.application.clientId'),
      componentProps: {
        placeholder: $t('ui.placeholder.input'),
        allowClear: true,
      },
    },
    {
      component: 'Select',
      fieldName: 'status',
      label: $t('ui.table.status'),
      componentProps: {
        options: statusList,
        placeholder: $t('ui.placeholder.select'),
        allowClear: true,
        showSearch: true,
      },
    },
  ],
};

const gridOptions: VxeGridProps<Application> = {
  toolbarConfig: { custom: true, export: true, refresh: true, zoom: true },
  exportConfig: {},
  pagerConfig: {},
  rowConfig: { isHover: true, keyField: 'id' },
  stripe: true,
  height: 'auto',
  proxyConfig: {
    ajax: {
      query: async ({ page }, formValues) => {
        return await fetchListApplications(
          new PaginationQuery({
            paging: { page: page.currentPage, pageSize: page.pageSize },
            formValues,
            orderBy: ['-created_at'],
          }),
        );
      },
    },
  },
  columns: [
    {
      title: $t('page.application.name'),
      field: 'name',
      fixed: 'left',
      minWidth: 160,
    },
    {
      title: $t('page.application.clientId'),
      field: 'clientId',
      width: 190,
      slots: { default: 'clientId' },
    },
    {
      title: $t('page.application.redirectUris'),
      field: 'redirectUris',
      minWidth: 220,
      showOverflow: 'tooltip',
      formatter: ({ cellValue }) => (cellValue ?? []).join(' , ') || '-',
    },
    {
      title: $t('page.application.grantTypes'),
      field: 'grantTypes',
      minWidth: 180,
      slots: { default: 'grantTypes' },
    },
    {
      title: $t('page.application.scopes'),
      field: 'scopes',
      minWidth: 170,
      slots: { default: 'scopes' },
    },
    {
      title: $t('ui.table.status'),
      field: 'status',
      slots: { default: 'status' },
      width: 90,
    },
    {
      title: $t('page.application.updatedAt'),
      field: 'updatedAt',
      formatter: 'formatDateTime',
      width: 160,
    },
    {
      title: $t('ui.table.action'),
      field: 'action',
      fixed: 'right',
      slots: { default: 'action' },
      // 编辑/调试/重置密钥 行内 + "更多"：重置密钥 4 字钮，250 起放得下
      width: 250,
    },
  ],
};

const [Grid, gridApi] = useVbenVxeGrid({ gridOptions, formOptions });

const [DebugDrawer, debugDrawerApi] = useVbenDrawer({
  connectedComponent: OidcDebugDrawer,
});

const [Drawer, drawerApi] = useVbenDrawer({
  connectedComponent: ApplicationDrawer,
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
    await deleteApplication({ id: row.id });
    notification.success({ message: $t('ui.notification.delete_success') });
    await gridApi.reload();
  } catch (error: any) {
    console.error('[application] delete failed', error);
    notification.error({ message: $t('ui.notification.delete_failed') });
  }
}

// ============ 一次性密钥展示（创建 / 重置共用） ============
const secretOpen = ref(false);
const secretValue = ref('');
const secretTitle = ref('');
const secretCopied = ref(false);

function showSecretOnce(secret: string, title: string) {
  secretValue.value = secret;
  secretTitle.value = title;
  secretCopied.value = false;
  secretOpen.value = true;
}

function onSecretIssued(secret: string) {
  showSecretOnce(secret, $t('page.application.secretTitle'));
}

async function handleCopySecret() {
  try {
    await navigator.clipboard.writeText(secretValue.value);
    secretCopied.value = true;
    message.success($t('page.application.secretCopied'));
  } catch {
    // 剪贴板不可用（非安全上下文等）时退回选中文本
    message.error($t('ui.notification.operation_failed'));
  }
}

/* 打开 OIDC 调试抽屉（模拟授权码流程） */
function handleDebugOidc(row: any) {
  debugDrawerApi.setData({ row });
  debugDrawerApi.open();
}

/* Popconfirm 已做「旧密钥立即失效」确认，这里直接执行重置并展示一次性明文 */
async function handleResetSecret(row: any) {
  try {
    const resp = await resetClientSecret({ id: row.id });
    notification.success({ message: $t('page.application.resetSuccess') });
    showSecretOnce(resp.clientSecret ?? '', $t('page.application.secretTitle'));
    gridApi.reload();
  } catch (error: any) {
    console.error('[application] reset secret failed', error);
    notification.error({ message: $t('page.application.resetFailed') });
  }
}

/* 操作列描述符：编辑 + 重置密钥 + 删除（danger 双确认） */
function buildRowActions(): TableAction[] {
  return [
    {
      key: 'edit',
      label: $t('common.edit'),
      icon: h(LucideFilePenLine),
      onClick: handleEdit,
    },
    {
      key: 'debug-oidc',
      label: $t('page.application.debug.action'),
      icon: h(LuBug),
      onClick: (row: any) => handleDebugOidc(row),
    },
    {
      key: 'reset-secret',
      label: $t('page.application.reset'),
      icon: h(LuKeyRound),
      confirm: { title: $t('page.application.resetConfirm') },
      onClick: handleResetSecret,
    },
    {
      key: 'delete',
      label: $t('common.delete'),
      icon: h(LucideTrash2),
      danger: true,
      confirm: {
        title: $t('ui.text.do_you_want_delete', {
          moduleName: $t('page.application.moduleName'),
        }),
      },
      onClick: handleDelete,
    },
  ];
}

const exportFetcher = (page: number, pageSize: number) =>
  fetchListApplications(new PaginationQuery({ paging: { page, pageSize } }));
</script>

<template>
  <Page auto-content-height>
    <Grid :table-title="$t('menu.application.moduleName')">
      <template #toolbar-tools>
        <TableExportButton
          :fetcher="exportFetcher"
          :columns="gridOptions.columns"
          filename="applications"
        />
        <TableAddButton @click="handleCreate" />
      </template>
      <template #clientId="{ row }">
        <span class="font-mono text-xs">{{ row.clientId || '-' }}</span>
      </template>
      <template #grantTypes="{ row }">
        <Tag
          v-for="gt in row.grantTypes ?? []"
          :key="gt"
          class="mb-0"
          color="geekblue"
        >
          {{ gt }}
        </Tag>
        <span v-if="(row.grantTypes ?? []).length === 0">-</span>
      </template>
      <template #scopes="{ row }">
        <Tag v-for="sc in row.scopes ?? []" :key="sc" class="mb-0" color="cyan">
          {{ sc }}
        </Tag>
        <span v-if="(row.scopes ?? []).length === 0">-</span>
      </template>
      <template #status="{ row }">
        <a-tag :color="statusToColor(row.status)">
          {{ statusToName(row.status) }}
        </a-tag>
      </template>
      <template #action="{ row }">
        <TableActions :row="row" :actions="buildRowActions()" />
      </template>
    </Grid>
    <!-- 创建签发的 client_secret 明文经 secretIssued 事件交给父级的一次性弹窗展示 -->
    <Drawer @secret-issued="onSecretIssued" />
    <DebugDrawer />

    <!-- 一次性密钥展示 -->
    <a-modal
      v-model:open="secretOpen"
      :footer="null"
      :title="secretTitle"
      destroy-on-close
      :width="520"
    >
      <a-alert
        class="mb-3"
        show-icon
        type="warning"
        :message="$t('page.application.secretHint')"
      />
      <div
        class="border-border bg-background-deep flex items-center gap-2 rounded-lg border p-3"
      >
        <code
          class="min-w-0 flex-1 select-all break-all font-mono text-xs leading-relaxed"
        >
          {{ secretValue }}
        </code>
        <a-button size="small" type="primary" @click="handleCopySecret">
          {{
            secretCopied
              ? $t('page.application.secretCopied')
              : $t('page.application.secretCopy')
          }}
        </a-button>
      </div>
      <div class="mt-4 text-right">
        <a-button type="primary" @click="() => (secretOpen = false)">
          {{ $t('page.application.secretDone') }}
        </a-button>
      </div>
    </a-modal>
  </Page>
</template>
