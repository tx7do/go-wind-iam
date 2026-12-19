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

export interface RiskPolicy {
  enabled: boolean;
  threshold_mfa: number;
  threshold_deny: number;
  fail_weight: number;
  fail_cap: number;
  distinct_ip_weight: number;
  new_device_weight: number;
  new_ip_weight: number;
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
