<script lang="ts" setup>
import { ref } from 'vue';

import { message } from 'ant-design-vue';

import { $t } from '#/locales';

defineOptions({ name: 'SecretOnceModal' });

const props = defineProps<{
  secret: string;
}>();

/**
 * client_secret 一次性展示弹窗：创建 / 重置成功后共用。
 * 服务端只存哈希，关闭即无法再查看——强调当场复制保存。
 * 关闭交互刻意从简（无右上角 X / ESC / 点遮罩关闭），只能走「我已保存」。
 */
const open = defineModel<boolean>('open', { default: false });

const copied = ref(false);

async function handleCopy() {
  try {
    await navigator.clipboard.writeText(props.secret);
    copied.value = true;
    message.success($t('page.application.secretCopied'));
  } catch {
    message.error($t('ui.notification.operation_failed'));
  }
}

function handleDone() {
  open.value = false;
  copied.value = false;
}
</script>

<template>
  <a-modal
    :footer="null"
    :keyboard="false"
    :mask-closable="false"
    :closable="false"
    :open="open"
    :title="$t('page.application.secretTitle')"
    :width="520"
    destroy-on-close
  >
    <a-alert
      class="mb-3"
      show-icon
      type="warning"
      :message="$t('page.application.secretHint')"
    />
    <div
      class="border-border bg-background-deep flex items-start gap-2 rounded-lg border p-3"
    >
      <code
        class="min-w-0 flex-1 select-all break-all font-mono text-xs leading-relaxed"
      >
        {{ secret }}
      </code>
      <a-button size="small" type="primary" @click="handleCopy">
        {{
          copied
            ? $t('page.application.secretCopied')
            : $t('page.application.secretCopy')
        }}
      </a-button>
    </div>
    <div class="mt-4 text-right">
      <a-button type="primary" @click="handleDone">
        {{ $t('page.application.secretDone') }}
      </a-button>
    </div>
  </a-modal>
</template>
