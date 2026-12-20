import type { UseQueryOptions } from '@tanstack/vue-query';

import type { RiskPolicy } from '#/generated/api/admin/service/v1';

import { useQuery } from '@tanstack/vue-query';

import { apiClient } from '#/api/client';
import { $t } from '#/locales';
import { PaginationQuery } from '#/transport/rest';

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

// ── 命中信号展示名 ──
//
// 后端 reason 是逗号分隔的信号 token（pkg/risk/scoring.go reasonOf），
// 形如 `failed_attempts=12,new_device`；展示层翻译成人话，
// 未知键（后端新增信号 / 测试数据里的变体）原样透出，保证审计可对照原文。

/** 单个信号 token（`key` 或 `key=value`）→ 本地化文本 */
function riskSignalText(token: string): string {
  const eq = token.indexOf('=');
  const key = (eq === -1 ? token : token.slice(0, eq)).trim();
  const value = eq === -1 ? '' : token.slice(eq + 1).trim();
  switch (key) {
    case 'blacklisted_ip': {
      return $t('page.risk.signalBlacklistedIp');
    }
    case 'distinct_ips': {
      return value
        ? $t('page.risk.signalDistinctIpsCount', { count: value })
        : $t('page.risk.signalDistinctIps');
    }
    case 'failed_attempts': {
      return value
        ? $t('page.risk.signalFailedAttemptsCount', { count: value })
        : $t('page.risk.signalFailedAttempts');
    }
    case 'new_device': {
      return $t('page.risk.signalNewDevice');
    }
    case 'new_ip': {
      return $t('page.risk.signalNewIp');
    }
    default: {
      return token;
    }
  }
}

/** 风控命中原因（逗号分隔信号串）→ 本地化可读文本；空入参原样返回 */
export function riskReasonToText(reason?: string): string {
  if (!reason) return reason ?? '';
  return reason
    .split(',')
    .map((token) => token.trim())
    .filter(Boolean)
    .map((token) => riskSignalText(token))
    .join($t('page.risk.signalJoin'));
}

/** 查询风控判定事件（分页;username 模糊过滤走标准 query 参数） */
export async function fetchRiskEvents(params: RiskEventQuery = {}) {
  const query = new PaginationQuery({
    paging: { page: params.page ?? 1, pageSize: params.pageSize ?? 20 },
    formValues: params.username ? { username: params.username } : null,
  });
  const resp = await apiClient.riskEventService.List(query.toRawParams());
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
