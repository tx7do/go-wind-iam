/**
 * ECharts 主题色辅助：从 <html> 上的主题 CSS 变量读取色值并包裹为 hsl() 串。
 * 变量由 vben 偏好系统在主题切换时更新，返回颜色随亮/暗模式自动变化。
 */
function readHsl(varName: string): string {
  const raw = getComputedStyle(document.documentElement)
    .getPropertyValue(varName)
    .trim();
  if (!raw) {
    return 'transparent';
  }
  const parts = raw.split(/\s+/);
  if (parts.length !== 3) {
    return 'transparent';
  }
  // 必须输出逗号分隔形式：ECharts 的 zrender 颜色解析在 hover/emphasis 时只认
  // 逗号分隔的 hsl()，空格分隔会回退成黑色（与 go-wind-admin 图表同一坑）。
  return `hsl(${parts[0]}, ${parts[1]}, ${parts[2]})`;
}

/** 读取主题语义色（--primary / --success / --warning / --destructive 等）。 */
export function getThemeColor(varName: string): string {
  return readHsl(varName);
}

/** 文本颜色：muted 用于坐标轴/次要文字，normal 用于强调文字。 */
export function getTextColor(kind: 'muted' | 'normal' = 'normal'): string {
  return readHsl(kind === 'muted' ? '--muted-foreground' : '--foreground');
}
