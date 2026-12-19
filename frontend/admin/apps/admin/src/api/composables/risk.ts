import type { UseQueryOptions } from '@tanstack/vue-query';

import type { RiskPolicy } from '#/generated/api/admin/service/v1';

import { useQuery } from '@tanstack/vue-query';

import { apiClient } from '#/api/client';
import { requestApi } from '#/transport/rest';

// ==============================
// 自适应风控策略（管理面）
// ==============================
//
// 后端：RiskPolicyService（契约 admin/service/v1/i_risk_policy.proto，
// 原手写路由已契约化）。策略落在 configs/authenticator.yaml 的 risk 段，
// 保存后立即热更新 core 进程内的评分型评估器。

export type {
  RiskPolicy,
  RiskTenantOverride,
} from '#/generated/api/admin/service/v1';

export interface RiskPolicyResponse {
  policy: RiskPolicy;
  editable?: boolean;
}

export async function fetchRiskPolicy(): Promise<RiskPolicyResponse> {
  const resp = await apiClient.riskPolicyService.Get({});
  return {
    policy: (resp.policy ?? {}) as RiskPolicy,
    editable: resp.editable !== false,
  };
}

export async function updateRiskPolicy(
  policy: RiskPolicy,
): Promise<RiskPolicyResponse> {
  const resp = await apiClient.riskPolicyService.Update({
    policy: policy as RiskPolicy,
  });
  return {
    policy: (resp.policy ?? {}) as RiskPolicy,
    editable: resp.editable !== false,
  };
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

// ── 风控判定事件（管理面回溯;契约 i_risk_event.proto）──

export interface RiskEventQuery {
  page?: number;
  pageSize?: number;
  /** 用户名模糊匹配（走标准 query 参数,entCrud 列表过滤） */
  username?: string;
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

/** 查询风控判定事件（分页;username 模糊过滤） */
export async function fetchRiskEvents(params: RiskEventQuery = {}) {
  const search = new URLSearchParams();
  if (params.page) search.set('page', String(params.page));
  if (params.pageSize) search.set('pageSize', String(params.pageSize));
  if (params.username) search.set('query', params.username);
  const qs = search.toString();
  const resp = await requestApi({
    path: `/admin/v1/risk/events${qs ? `?${qs}` : ''}`,
    method: 'GET',
    body: null,
  });
  return resp as unknown as RiskEventListResponse;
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
