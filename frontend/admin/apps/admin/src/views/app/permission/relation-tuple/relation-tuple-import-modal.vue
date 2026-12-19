<script lang="ts" setup>
import { ref } from 'vue';

import { useVbenDrawer } from '@vben/common-ui';
import { $t } from '@vben/locales';

import { notification } from 'ant-design-vue';

import { bulkWriteRelationTuples } from '#/api';

/**
 * 关系元组批量导入（P20-3）。
 *
 * 粘贴多行 `object#relation@user`（如 document:readme#viewer@user:42），
 * 每行一条；重复的元组服务端幂等跳过，完成后展示写入/跳过数。
 */
const emit = defineEmits<{ reload: [] }>();

const text = ref('');
const saving = ref(false);
const resultText = ref('');

function parseLines(raw: string) {
  const items: Array<{
    object: string;
    relation: string;
    user: string;
  }> = [];
  for (const line of raw.split(/\r?\n/)) {
    const s = line.trim();
    if (!s || s.startsWith('#')) continue;
    const atIdx = s.lastIndexOf('@');
    const hashIdx = s.indexOf('#');
    if (atIdx <= 0 || hashIdx <= 0 || hashIdx >= atIdx) continue;
    items.push({
      object: s.slice(0, hashIdx),
      relation: s.slice(hashIdx + 1, atIdx),
      user: s.slice(atIdx + 1),
    });
  }
  return items;
}

async function handleImport() {
  const items = parseLines(text.value);
  if (items.length === 0) {
    notification.warning({ message: $t('page.relationTuple.importEmpty') });
    return;
  }
  saving.value = true;
  try {
    const resp = await bulkWriteRelationTuples(items);
    resultText.value = $t('page.relationTuple.importResult', {
      written: resp.written ?? 0,
      skipped: resp.skipped ?? 0,
    });
    notification.success({ message: resultText.value });
    text.value = '';
    emit('reload');
  } catch {
    notification.error({ message: $t('page.relationTuple.importFailed') });
  } finally {
    saving.value = false;
  }
}

const [Modal] = useVbenDrawer({
  footer: false,
  onOpenChange(isOpen) {
    if (!isOpen) {
      resultText.value = '';
    }
  },
});
</script>

<template>
  <Modal class="w-[560px]" :title="$t('page.relationTuple.import')">
    <div class="flex flex-col gap-3">
      <p class="text-muted-foreground text-sm">
        {{ $t('page.relationTuple.importTip') }}
      </p>
      <a-textarea
        v-model:value="text"
        :rows="10"
        :placeholder="$t('page.relationTuple.importPlaceholder')"
      />
      <a-button
        :disabled="saving || !text.trim()"
        :loading="saving"
        type="primary"
        @click="handleImport"
      >
        {{ $t('page.relationTuple.doImport') }}
      </a-button>
      <a-alert
        v-if="resultText"
        :message="resultText"
        show-icon
        type="success"
      />
    </div>
  </Modal>
</template>
