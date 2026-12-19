import type { UseQueryOptions } from '@tanstack/vue-query';

import { useQuery } from '@tanstack/vue-query';

import { requestApi } from '#/transport/rest';

// ==============================
// 自适应风控策略（管理面）
// ==============================
//
// 后端：admin BFF 的 GET/PUT /admin/v1/risk/policy
// 由 app/admin/service/internal/server/risk_http.go 手写路由提供。
// 策略落在 configs/authenticator.yaml 的 risk 段，保存后立即热更新评分型评估器。

export interface RiskTenantOverride {
  enabled?: boolean;
  observe_only?: boolean;
}

export interface RiskPolicy {
  enabled: boolean;
  threshold_mfa: number;
  threshold_deny: number;
  fail_weight: number;
  fail_cap: number;
  distinct_ip_weight: number;
  new_device_weight: number;
  new_ip_weight: number;
  /** 仅观察模式：判定照常记审计与告警，但 MFA/Deny 降级为放行 */
  observe_only?: boolean;
  /** 按租户例外（key = 租户ID 十进制串） */
  tenant_overrides?: Record<string, RiskTenantOverride>;
}

export interface RiskEvent {
  id: number;
  tenantId: number;
  userId: number;
  username: string;
  ip: string;
  userAgent: string;
  deviceFingerprint: string;
  /** none/low/medium/high */
  level: string;
  score: number;
  reason: string;
  deny: boolean;
  requireMfa: boolean;
  observeOnly: boolean;
  createdAt?: string;
}

export interface RiskEventListResponse {
  total: number;
  items: RiskEvent[];
}

export interface RiskPolicyResponse {
  policy: RiskPolicy;
  editable?: boolean;
}

async function getJson<T>(path: string): Promise<T> {
  const resp = await requestApi({ path, method: 'GET', body: null });
  return resp as unknown as T;
}

export async function fetchRiskPolicy() {
  return getJson<RiskPolicyResponse>('/admin/v1/risk/policy');
}

export async function updateRiskPolicy(policy: RiskPolicy) {
  const resp = await requestApi({
    path: '/admin/v1/risk/policy',
    method: 'PUT',
    body: policy as unknown as string,
  });
  return resp as unknown as RiskPolicyResponse;
}

export function useRiskPolicy(
  options?: UseQueryOptions<RiskPolicyResponse, Error>,
) {
  return useQuery({
    queryKey: ['riskPolicy'],
    queryFn: fetchRiskPolicy,
    ...options,
  });
}

export const RISK_QUERY_KEYS = ['riskPolicy'];

// ── 风控判定事件（管理面回溯）──

export interface RiskEventQuery {
  page?: number;
  pageSize?: number;
  username?: string;
  level?: string;
}

/** 查询风控判定事件（分页;username/level 过滤走标准 query 参数） */
export async function fetchRiskEvents(params: RiskEventQuery = {}) {
  const search = new URLSearchParams();
  if (params.page) search.set('page', String(params.page));
  if (params.pageSize) search.set('pageSize', String(params.pageSize));
  if (params.username) search.set('query', params.username);
  if (params.level) search.set('level', params.level);
  const qs = search.toString();
  return getJson<RiskEventListResponse>(
    `/admin/v1/risk/events${qs ? `?${qs}` : ''}`,
  );
}

export function useRiskEvents(
  params: () => RiskEventQuery,
  options?: UseQueryOptions<RiskEventListResponse, Error>,
) {
  return useQuery({
    queryKey: ['riskEvents', params],
    queryFn: () => fetchRiskEvents(params()),
    ...options,
  });
}
