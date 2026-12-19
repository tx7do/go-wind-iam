<script lang="ts" setup>
import { ref } from 'vue';

import { useVbenDrawer } from '@vben/common-ui';
import { $t } from '@vben/locales';

import { notification, Tag } from 'ant-design-vue';

import { listUsersForObject } from '#/api';

/**
 * 反向查询：谁对该对象拥有该关系（P20-3）。
 * 含 userset 组展开与 parent 继承；结果为主体标签列表。
 */
const objectName = ref('');
const relation = ref('');
const users = ref<string[]>([]);
const loading = ref(false);

async function handleQuery() {
  if (!objectName.value.trim() || !relation.value.trim()) {
    notification.warning({
      message: $t('page.relationTuple.usersRequired'),
    });
    return;
  }
  loading.value = true;
  try {
    const resp = await listUsersForObject({
      object: objectName.value.trim(),
      relation: relation.value.trim(),
    });
    users.value = resp.users ?? [];
  } catch {
    notification.error({ message: $t('page.relationTuple.usersFailed') });
  } finally {
    loading.value = false;
  }
}

const [Modal] = useVbenDrawer({ footer: false });
</script>

<template>
  <Modal class="w-[520px]" :title="$t('page.relationTuple.usersForObject')">
    <div class="flex flex-col gap-3">
      <div class="flex items-center gap-2">
        <a-input
          v-model:value="objectName"
          :placeholder="$t('page.relationTuple.objectPlaceholder')"
          style="width: 220px"
        />
        <a-input
          v-model:value="relation"
          :placeholder="$t('page.relationTuple.relationPlaceholder')"
          style="width: 140px"
        />
        <a-button :loading="loading" type="primary" @click="handleQuery">
          {{ $t('page.relationTuple.check') }}
        </a-button>
      </div>
      <div v-if="users.length > 0" class="flex flex-wrap gap-2">
        <Tag v-for="u in users" :key="u" color="blue">{{ u }}</Tag>
      </div>
      <a-empty
        v-else-if="!loading"
        :description="$t('page.relationTuple.noUsers')"
      />
    </div>
  </Modal>
</template>
