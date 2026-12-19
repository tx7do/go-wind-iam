<script lang="ts" setup>
import type { PeriodicTask } from '#/api';

import { onMounted, ref } from 'vue';

import { Page } from '@vben/common-ui';
import { LucideRefreshCw } from '@vben/icons';

import {
  Alert,
  Button,
  Card,
  notification,
  Popconfirm,
  Spin,
  Switch,
  Table,
  Tag,
} from 'ant-design-vue';

import { fetchPeriodicTasks, setPeriodicTaskEnabled } from '#/api';
import { $t } from '#/locales';

// 周期任务管理（configs/authenticator.yaml 的 periodic 段）。
// 开关停/起即时生效（handler 每次执行前现读现判，下一个 tick 空转）；
// cron 由 asynq 注册期读死，只能看不能改（要改直接编辑 yaml 后重启 core）。
const loading = ref(false);
const toggling = ref<string>('');
const editable = ref(true);
const items = ref<PeriodicTask[]>([]);

const columns = [
  {
    title: $t('page.periodicTask.colName'),
    dataIndex: 'name',
    key: 'name',
    width: 220,
  },
  {
    title: $t('page.periodicTask.colCron'),
    dataIndex: 'cron',
    key: 'cron',
    width: 140,
  },
  {
    title: $t('page.periodicTask.colDescription'),
    dataIndex: 'description',
    key: 'description',
    ellipsis: true,
  },
  { title: $t('page.periodicTask.colEnabled'), key: 'enabled', width: 90 },
];

async function load() {
  loading.value = true;
  try {
    const resp = await fetchPeriodicTasks();
    items.value = resp.items ?? [];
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
    items.value = resp.items ?? [];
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
    <div class="flex h-full flex-col gap-3">
      <Card :loading="loading" :title="$t('page.periodicTask.moduleName')">
        <template #extra>
          <Button @click="load">
            <LucideRefreshCw class="mr-1" />
            {{ $t('page.periodicTask.refresh') }}
          </Button>
        </template>

        <Alert
          class="mb-4"
          :message="$t('page.periodicTask.tip')"
          show-icon
          type="info"
        />

        <Spin :spinning="loading">
          <Table
            v-if="items.length > 0"
            :columns="columns"
            :data-source="items"
            :pagination="false"
            row-key="name"
            size="middle"
          >
            <template #bodyCell="{ column, record }">
              <template v-if="column.key === 'name'">
                <div class="flex items-center gap-2">
                  <span class="font-medium">{{
                    (record as PeriodicTask).name
                  }}</span>
                  <Tag color="default">{{ (record as PeriodicTask).type }}</Tag>
                </div>
              </template>
              <template v-else-if="column.key === 'cron'">
                <code>{{ (record as PeriodicTask).cron }}</code>
              </template>
              <template v-else-if="column.key === 'enabled'">
                <Popconfirm
                  v-if="editable"
                  :title="
                    (record as PeriodicTask).enabled
                      ? $t('page.periodicTask.disableConfirm')
                      : $t('page.periodicTask.enableConfirm')
                  "
                  @confirm="
                    handleToggle(
                      record as PeriodicTask,
                      !(record as PeriodicTask).enabled,
                    )
                  "
                >
                  <Switch
                    :checked="(record as PeriodicTask).enabled"
                    :disabled="toggling === (record as PeriodicTask).name"
                    size="small"
                  />
                </Popconfirm>
                <Switch
                  v-else
                  :checked="(record as PeriodicTask).enabled"
                  disabled
                  size="small"
                />
              </template>
            </template>
          </Table>
        </Spin>
      </Card>
    </div>
  </Page>
</template>
