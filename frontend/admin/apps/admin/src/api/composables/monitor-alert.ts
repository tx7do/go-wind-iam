import type {
  CreateMonitorAlertRuleRequest,
  DeleteMonitorAlertRuleRequest,
  EvaluateMonitorMetricsResponse,
  ListMonitorAlertRulesResponse,
  MonitorAlertRule,
  UpdateMonitorAlertRuleRequest,
} from '#/generated/api/admin/service/v1';

import { apiClient } from '#/api/client';

// ==============================
// 监控告警规则（平台管理员）：规则 CRUD + 指标实时评估
// 规则量级小（个位数~十位数），列表一次全量拉取、页内分片。
// ==============================

export type {
  Comparator,
  MetricType,
  MetricValue,
  MonitorAlertRule,
  RuleEvaluation,
} from '#/generated/api/admin/service/v1';

export async function fetchMonitorAlertRules(): Promise<ListMonitorAlertRulesResponse> {
  return apiClient.monitorAlertRuleService.List({
    pageSize: 100,
  } as any);
}

export async function createMonitorAlertRule(
  data: MonitorAlertRule,
): Promise<MonitorAlertRule> {
  const req: CreateMonitorAlertRuleRequest = { data };
  return apiClient.monitorAlertRuleService.Create(req);
}

export async function updateMonitorAlertRule(
  id: string,
  data: MonitorAlertRule,
): Promise<void> {
  const req: UpdateMonitorAlertRuleRequest = { data, id };
  await apiClient.monitorAlertRuleService.Update(req);
}

export async function deleteMonitorAlertRule(id: string): Promise<void> {
  const req: DeleteMonitorAlertRuleRequest = { id };
  await apiClient.monitorAlertRuleService.Delete(req);
}

export async function evaluateMonitorMetrics(): Promise<EvaluateMonitorMetricsResponse> {
  return apiClient.monitorAlertRuleService.Status({});
}

// ==============================
// 枚举 → 展示文案（列翻译用 ToName helper 模式）
// ==============================

export const MONITOR_METRICS: Array<{
  labelKey: string;
  value: NonNullable<MonitorAlertRule['metric']>;
}> = [
  { labelKey: 'page.monitorAlert.metrics.failedLogins', value: 'METRIC_FAILED_LOGINS' },
  { labelKey: 'page.monitorAlert.metrics.highRiskEvents', value: 'METRIC_HIGH_RISK_EVENTS' },
  { labelKey: 'page.monitorAlert.metrics.activeSessions', value: 'METRIC_ACTIVE_SESSIONS' },
];

export const MONITOR_COMPARATORS: Array<{
  label: string;
  value: NonNullable<MonitorAlertRule['comparator']>;
}> = [
  { label: '>', value: 'COMPARATOR_GT' },
  { label: '≥', value: 'COMPARATOR_GTE' },
  { label: '<', value: 'COMPARATOR_LT' },
  { label: '≤', value: 'COMPARATOR_LTE' },
];

export const MONITOR_SEVERITIES: Array<{
  labelKey: string;
  value: NonNullable<MonitorAlertRule['severity']>;
}> = [
  { labelKey: 'enum.monitorAlert.severity.info', value: 'SEVERITY_INFO' },
  { labelKey: 'enum.monitorAlert.severity.warning', value: 'SEVERITY_WARNING' },
  { labelKey: 'enum.monitorAlert.severity.critical', value: 'SEVERITY_CRITICAL' },
];

export function monitorMetricToName(
  value: MonitorAlertRule['metric'],
  translate: (key: string) => string,
): string {
  const hit = MONITOR_METRICS.find((m) => m.value === value);
  return hit ? translate(hit.labelKey) : (value ?? '-');
}

export function monitorSeverityToName(
  value: MonitorAlertRule['severity'],
  translate: (key: string) => string,
): string {
  const hit = MONITOR_SEVERITIES.find((s) => s.value === value);
  return hit ? translate(hit.labelKey) : (value ?? '-');
}

export function monitorComparatorToSymbol(
  value: MonitorAlertRule['comparator'],
): string {
  const hit = MONITOR_COMPARATORS.find((c) => c.value === value);
  return hit ? hit.label : '?';
}
