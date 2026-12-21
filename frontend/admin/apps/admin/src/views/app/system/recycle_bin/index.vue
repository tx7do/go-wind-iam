<script lang="ts" setup>
import type { VxeGridProps } from '#/adapter/vxe-table';
import type { TableAction } from '#/components/TableActions.vue';
import type {
  RecycleBinItem,
  RecycleEntityType,
} from '#/api';

import { h, onMounted, ref } from 'vue';

import { Page } from '@vben/common-ui';
import { createIconifyIcon, LucideRefreshCw, LucideTrash2 } from '@vben/icons';

import { Input as AInput, message, Select, Tag } from 'ant-design-vue';

import { useVbenVxeGrid } from '#/adapter/vxe-table';
import {
  fetchRecycleBin,
  purgeRecycleBinItem,
  recycleEntityTypeToName,
  RECYCLE_ENTITY_TYPES,
  restoreRecycleBinItem,
} from '#/api';
import TableActions from '#/components/TableActions.vue';
import { $t } from '#/locales';

defineOptions({ name: 'RecycleBinManagement' });

const LuRestore = createIconifyIcon('lucide:archive-restore');

/**
 * 回收站（平台管理员）：软删行集中视图（用户/角色/租户/应用），
 * 支持恢复（清删除标记）与彻底删除（真实硬删，失败=存在从属数据）。
 */
const loading = ref(false);
const rows = ref<RecycleBinItem[]>([]);

const filterType = ref<RecycleEntityType | undefined>(undefined);
const keyword = ref('');

const gridOptions: VxeGridProps<RecycleBinItem> = {
  toolbarConfig: { refresh: false, zoom: true, custom: false, export: false },
  height: 'auto',
  pagerConfig: { pageSize: 20 },
  rowConfig: { isHover: true },
  stripe: true,
  proxyConfig: {
    ajax: {
      // 全量一次拉回（上限 200），前端按页切片
      query: async ({ page }) => {
        loading.value = true;
        try {
          const resp = await fetchRecycleBin({
            entityType: filterType.value,
            keyword: keyword.value,
          });
          rows.value = resp.items ?? [];
          const start = (page.currentPage - 1) * page.pageSize;
          return {
            total: rows.value.length,
            items: rows.value.slice(start, start + page.pageSize),
          };
        } finally {
          loading.value = false;
        }
      },
    },
  },
  columns: [
    {
      title: $t('page.recycleBin.entityType'),
      field: 'entityType',
      width: 120,
      slots: { default: 'entityType' },
    },
    { title: $t('page.recycleBin.name'), field: 'name', minWidth: 180 },
    {
      title: $t('page.recycleBin.extra'),
      field: 'extra',
      minWidth: 180,
      formatter: ({ cellValue }) => cellValue || '-',
    },
    {
      title: $t('page.recycleBin.tenantId'),
      field: 'tenantId',
      width: 110,
      formatter: ({ cellValue }) => cellValue || '-',
    },
    {
      title: $t('page.recycleBin.deletedAt'),
      field: 'deletedAt',
      width: 170,
      slots: { default: 'deletedAt' },
    },
    {
      title: $t('page.recycleBin.deletedBy'),
      field: 'deletedBy',
      width: 110,
      formatter: ({ cellValue }) => cellValue || '-',
    },
    {
      title: $t('ui.table.action'),
      field: 'action',
      fixed: 'right',
      slots: { default: 'action' },
      // 恢复 + 彻底删除（4 字钮），170 起放得下
      width: 170,
    },
  ],
};

const [Grid, gridApi] = useVbenVxeGrid({ gridOptions });

function load() {
  void gridApi.query();
}

function buildRowActions(row: RecycleBinItem): TableAction[] {
  return [
    {
      key: 'restore',
      label: $t('page.recycleBin.restore'),
      icon: h(LuRestore),
      confirm: {
        title: $t('page.recycleBin.restoreConfirm', {
          name: row.name ?? '',
        }),
      },
      onClick: () => handleRestore(row),
    },
    {
      key: 'purge',
      label: $t('page.recycleBin.purge'),
      icon: h(LucideTrash2),
      danger: true,
      confirm: {
        title: $t('page.recycleBin.purgeConfirm', { name: row.name ?? '' }),
      },
      onClick: () => handlePurge(row),
    },
  ];
}

async function handleRestore(row: RecycleBinItem) {
  try {
    await restoreRecycleBinItem(
      row.entityType as RecycleEntityType,
      row.id ?? '',
    );
    message.success(
      $t('page.recycleBin.restoreSuccess', { name: row.name ?? '' }),
    );
    load();
  } catch (error: any) {
    console.error('[recycle-bin] restore failed', error);
  }
}

async function handlePurge(row: RecycleBinItem) {
  try {
    await purgeRecycleBinItem(row.entityType as RecycleEntityType, row.id ?? '');
    message.success($t('page.recycleBin.purgeSuccess', { name: row.name ?? '' }));
    load();
  } catch (error: any) {
    console.error('[recycle-bin] purge failed', error);
  }
}

function typeLabel(value?: RecycleEntityType) {
  return recycleEntityTypeToName(value, (key) => $t(key));
}

function formatTime(value?: string) {
  if (!value) return '-';
  const d = new Date(value);
  return Number.isNaN(d.getTime())
    ? value
    : d.toLocaleString('sv-SE').replace('T', ' ');
}

function onSearch() {
  load();
}

onMounted(load);
</script>

<template>
  <Page auto-content-height>
    <div class="flex h-full min-h-0 flex-col gap-3">
      <div class="flex flex-wrap items-center gap-2">
        <Select
          v-model:value="filterType"
          class="w-44"
          :placeholder="$t('page.recycleBin.allTypes')"
          allow-clear
          :options="
            RECYCLE_ENTITY_TYPES.map((t) => ({
              label: $t(t.labelKey),
              value: t.value,
            }))
          "
          @change="load"
        />
        <AInput
          v-model:value="keyword"
          class="w-64"
          :placeholder="$t('page.recycleBin.keywordPlaceholder')"
          allow-clear
          @press-enter="onSearch"
        />
        <a-button :loading="loading" @click="load">
          <template #icon>
            <LucideRefreshCw />
          </template>
          {{ $t('common.refresh') }}
        </a-button>
      </div>

      <div class="min-h-0 flex-1">
        <Grid :table-title="$t('page.recycleBin.moduleName')">
          <template #entityType="{ row }">
            <Tag color="orange">{{ typeLabel(row.entityType) }}</Tag>
          </template>
          <template #deletedAt="{ row }">
            {{ formatTime(row.deletedAt) }}
          </template>
          <template #action="{ row }">
            <TableActions :row="row" :actions="buildRowActions(row)" />
          </template>
        </Grid>
      </div>

      <div class="text-muted-foreground flex items-center gap-1 text-xs">
        <LuRestore class="size-3.5" />
        {{ $t('page.recycleBin.hint') }}
      </div>
    </div>
  </Page>
</template>
