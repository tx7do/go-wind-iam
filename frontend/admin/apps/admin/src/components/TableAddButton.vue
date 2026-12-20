<script lang="ts" setup>
import { LucidePlus } from '@vben/icons';

/**
 * 列表工具栏「新增」按钮（与 TableExportButton 配对）。
 * icon↔文本间距与 y 轴居中由全局 .ant-btn flex 基座统一负责
 * （framework/styles/antd/index.css）；按钮间距由 use-vxe-grid 的
 * toolbar-tools 容器（gap-x-2）统一负责，此处不再自带 margin；
 * 默认文案 ui.button.add、加号图标；@click、disabled 等属性透传内部
 * a-button；text 传最终文案（需自行翻译）。
 */
defineProps<{ text?: string }>();
</script>

<template>
  <a-button type="primary" ghost class="whitespace-nowrap">
    <template #icon>
      <LucidePlus />
    </template>
    {{ text ?? $t('ui.button.add') }}
  </a-button>
</template>
