<script lang="ts" setup>
import { nextTick, ref, watch } from 'vue';

import { $t } from '@vben/locales';
import {
  EchartsUI,
  type EchartsUIType,
  useEcharts,
} from '@vben/plugins/echarts';
import { usePreferences } from '@vben/preferences';

import { getThemeColor } from './chart-theme';

interface StatusSlice {
  count: number;
  key: string;
  label: string;
}

const props = withDefaults(
  defineProps<{
    height?: string;
    items: StatusSlice[];
  }>(),
  { height: '220px' },
);

const chartRef = ref<EchartsUIType>();
const { renderEcharts } = useEcharts(chartRef);
const { isDark } = usePreferences();

function colorFor(key: string): string {
  switch (key) {
    case 'failed': {
      return getThemeColor('--destructive');
    }
    case 'locked': {
      return getThemeColor('--primary');
    }
    case 'partial': {
      return getThemeColor('--warning');
    }
    case 'success': {
      return getThemeColor('--success');
    }
    default: {
      return '#94A3B8';
    }
  }
}

// 返回 any 以避开 echarts 重复类型声明冲突（与 @vben/plugins 的渲染签名对齐）
function buildOption(): any {
  const items = (props.items ?? []).filter((item) => item.count > 0);
  return {
    series: [
      {
        avoidLabelOverlap: true,
        center: ['50%', '50%'],
        data: items.map((item) => ({
          itemStyle: { color: colorFor(item.key) },
          name: item.label,
          value: item.count,
        })),
        emphasis: {
          label: { fontSize: 12, fontWeight: 'bold', show: false },
        },
        itemStyle: { borderColor: getThemeColor('--card'), borderWidth: 2 },
        label: { show: false },
        labelLine: { show: false },
        name: $t('page.dashboard.overview.chart.statusDist'),
        radius: ['58%', '82%'],
        type: 'pie',
      },
    ],
    tooltip: {
      trigger: 'item',
    },
  };
}

watch(
  () => props.items,
  () => {
    renderEcharts(buildOption());
  },
  { deep: true, immediate: true },
);

watch(isDark, async () => {
  await nextTick();
  renderEcharts(buildOption());
});
</script>

<template>
  <EchartsUI ref="chartRef" :height="height" />
</template>
