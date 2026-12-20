<script lang="ts" setup>
import type { VxeGridProps } from '#/adapter/vxe-table';
import type { PeriodicTask } from '#/api';

import { onMounted, ref } from 'vue';

import { Page } from '@vben/common-ui';
import { LucideRefreshCw } from '@vben/icons';

import {
  Alert,
  notification,
  Popconfirm,
  Switch,
  Tag,
} from 'ant-design-vue';

import { useVbenVxeGrid } from '#/adapter/vxe-table';
import { fetchPeriodicTasks, setPeriodicTaskEnabled } from '#/api';
import { $t } from '#/locales';

// 周期任务管理（configs/authenticator.yaml 的 periodic 段）。
// 开关停/起即时生效（handler 每次执行前现读现判，下一个 tick 空转）；
// cron 由 asynq 注册期读死，只能看不能改（要改直接编辑 yaml 后重启 core）。
const loading = ref(false);
const toggling = ref<string>('');
const editable = ref(true);

const gridOptions: VxeGridProps<PeriodicTask> = {
  toolbarConfig: { custom: true, zoom: true },
  height: 'auto',
  pagerConfig: { enabled: false },
  rowConfig: { isHover: true, keyField: 'name' },
  stripe: true,
  data: [],
  columns: [
    {
      title: $t('page.periodicTask.colName'),
      field: 'name',
      width: 220,
      slots: { default: 'name' },
    },
    {
      title: $t('page.periodicTask.colCron'),
      field: 'cron',
      width: 140,
      slots: { default: 'cron' },
    },
    { title: $t('page.periodicTask.colDescription'), field: 'description' },
    {
      title: $t('page.periodicTask.colEnabled'),
      field: 'enabled',
      width: 90,
      slots: { default: 'enabled' },
    },
  ],
};

const [Grid, gridApi] = useVbenVxeGrid({ gridOptions });

async function load() {
  loading.value = true;
  try {
    const resp = await fetchPeriodicTasks();
    gridApi.setGridOptions({ data: resp.items ?? [] });
    editable.value = resp.editable !== false;
  } catch {
    notification.error({ message: $t('page.periodicTask.loadFailed') });
  } finally {
    loading.value = false;
  }
}

async function handleToggle(row: PeriodicTask, checked: boolean) {
  const name = row.name ?? '';
  toggling.value = name;
  try {
    const resp = await setPeriodicTaskEnabled(name, checked);
    gridApi.setGridOptions({ data: resp.items ?? [] });
    notification.success({
      message: checked
        ? $t('page.periodicTask.enableSuccess')
        : $t('page.periodicTask.disableSuccess'),
    });
  } catch {
    notification.error({ message: $t('page.periodicTask.toggleFailed') });
  } finally {
    toggling.value = '';
  }
}

onMounted(load);
</script>

<template>
  <Page auto-content-height>
    <div class="flex h-full min-h-0 flex-col gap-3">
      <Alert
        :message="$t('page.periodicTask.tip')"
        show-icon
        type="info"
      />

      <div class="min-h-0 flex-1">
        <Grid :table-title="$t('page.periodicTask.moduleName')">
          <template #toolbar-tools>
            <a-button @click="load">
              <template #icon>
                <LucideRefreshCw />
              </template>
              {{ $t('page.periodicTask.refresh') }}
            </a-button>
          </template>
          <template #name="{ row }">
            <div class="flex items-center gap-2">
              <span class="font-medium">{{ row.name }}</span>
              <Tag color="default">{{ row.type }}</Tag>
            </div>
          </template>
          <template #cron="{ row }">
            <code>{{ row.cron }}</code>
          </template>
          <template #enabled="{ row }">
            <Popconfirm
              v-if="editable"
              :title="
                row.enabled
                  ? $t('page.periodicTask.disableConfirm')
                  : $t('page.periodicTask.enableConfirm')
              "
              @confirm="handleToggle(row, !row.enabled)"
            >
              <Switch
                :checked="row.enabled"
                :disabled="toggling === row.name"
                size="small"
              />
            </Popconfirm>
            <Switch v-else :checked="row.enabled" disabled size="small" />
          </template>
        </Grid>
      </div>
    </div>
  </Page>
</template>
