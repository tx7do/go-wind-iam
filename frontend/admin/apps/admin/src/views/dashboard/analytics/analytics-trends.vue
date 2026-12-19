<script lang="ts" setup>
import type { LoginTrendPoint } from '#/api';

import { nextTick, ref, watch } from 'vue';

import { $t } from '@vben/locales';
import {
  EchartsUI,
  type EchartsUIType,
  useEcharts,
} from '@vben/plugins/echarts';
import { usePreferences } from '@vben/preferences';

import { getTextColor, getThemeColor } from './chart-theme';

defineOptions({ name: 'AnalyticsTrends' });

const props = withDefaults(
  defineProps<{
    height?: string;
    points: LoginTrendPoint[];
  }>(),
  { height: '280px' },
);

const chartRef = ref<EchartsUIType>();
const { renderEcharts } = useEcharts(chartRef);
const { isDark } = usePreferences();

// 近 7 天登录趋势：按日堆叠柱（成功 / 失败 / 其他），数据已在前端补零
// 返回值用 any：@vben/plugins/echarts 的渲染签名与 echarts 内部类型存在重复声明冲突
function buildOption(): any {
  const points = props.points ?? [];
  const muted = getTextColor('muted');
  const border = getThemeColor('--border');
  const seriesData = (key: keyof LoginTrendPoint) =>
    points.map((p) => Number(p[key] ?? 0));

  return {
    grid: {
      bottom: 4,
      containLabel: true,
      left: 8,
      right: 8,
      top: 36,
    },
    legend: {
      icon: 'roundRect',
      itemHeight: 8,
      itemWidth: 8,
      right: 0,
      textStyle: { color: muted, fontSize: 12 },
      top: 0,
    },
    series: [
      {
        barWidth: 18,
        data: seriesData('success'),
        itemStyle: { color: getThemeColor('--success') },
        name: $t('page.dashboard.overview.chart.success'),
        stack: 'login',
        type: 'bar',
      },
      {
        barWidth: 18,
        data: seriesData('failed'),
        itemStyle: { color: getThemeColor('--destructive') },
        name: $t('page.dashboard.overview.chart.failed'),
        stack: 'login',
        type: 'bar',
      },
      {
        barWidth: 18,
        data: seriesData('other'),
        itemStyle: { color: '#94A3B8' },
        name: $t('page.dashboard.overview.chart.other'),
        stack: 'login',
        type: 'bar',
      },
    ],
    tooltip: {
      axisPointer: { type: 'shadow' },
      trigger: 'axis',
    },
    xAxis: {
      axisLabel: { color: muted },
      axisLine: { lineStyle: { color: border } },
      axisTick: { show: false },
      data: points.map((p) => p.label),
      type: 'category',
    },
    yAxis: {
      axisLabel: { color: muted },
      minInterval: 1,
      splitLine: { lineStyle: { color: border, type: 'dashed' } },
      type: 'value',
    },
  };
}

watch(
  () => props.points,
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
