import type {
  CreateProvisionTargetRequest,
  CreateScimTokenRequest,
  CreateScimTokenResponse,
  ProvisionTarget,
  PushProvisionResponse,
  ScimToken,
  SyncDirectoryRequest,
  SyncDirectoryResponse,
} from '#/generated/api/admin/service/v1';

import { apiClient } from '#/api/client';

/**
 * SCIM 2.0 目录同步（企业目录同步：Okta / Azure AD / Entra ID）。
 * 契约对应 backend/api/protos/admin/service/v1/i_scim.proto。
 *
 * 管理面走平台 JWT + OPA；SCIM 协议端点 /scim/v2/* 由 SCIM 客户端带
 * SCIM Token 调用，不在前端管理页范围内。
 */

// ────────────────────────── SCIM 令牌 ──────────────────────────

/** SCIM 令牌列表 */
export async function listScimTokensApi(): Promise<ScimToken[]> {
  const resp = await apiClient.scimTokenService.ListScimTokens({});
  return resp.items ?? [];
}

/** 创建 SCIM 令牌（明文令牌只返回一次） */
export function createScimTokenApi(req: CreateScimTokenRequest) {
  return apiClient.scimTokenService.CreateScimToken(req);
}

/** 删除 SCIM 令牌 */
export function deleteScimTokenApi(id: string) {
  return apiClient.scimTokenService.DeleteScimToken({ id });
}

// ────────────────────────── 出向推送目标 ──────────────────────────

/** 出向推送目标列表 */
export async function listProvisionTargetsApi(): Promise<ProvisionTarget[]> {
  const resp = await apiClient.scimTokenService.ListProvisionTargets({});
  return resp.items ?? [];
}

/** 创建出向推送目标 */
export function createProvisionTargetApi(req: CreateProvisionTargetRequest) {
  return apiClient.scimTokenService.CreateProvisionTarget(req);
}

/** 删除出向推送目标 */
export function deleteProvisionTargetApi(id: string) {
  return apiClient.scimTokenService.DeleteProvisionTarget({ id });
}

/** 启用/禁用出向推送目标 */
export function setProvisionTargetEnabledApi(id: string, enabled: boolean) {
  return apiClient.scimTokenService.SetProvisionTargetEnabled({
    enabled,
    id,
  });
}

/** 立即推送某个用户（targetIds 为空则推给全部启用的目标） */
export function pushUserToTargetsApi(
  userId: string,
  targetIds?: string[],
): Promise<PushProvisionResponse> {
  return apiClient.scimTokenService.PushUserToTargets({
    targetIds,
    userId,
  });
}

/** 立即推送某个组（组织单元） */
export function pushGroupToTargetsApi(
  orgUnitId: string,
  targetIds?: string[],
): Promise<PushProvisionResponse> {
  return apiClient.scimTokenService.PushGroupToTargets({
    orgUnitId,
    targetIds,
  });
}

/** 全量对账推送（把租户下全部用户与组织单元推给目标） */
export function pushAllToTargetApi(id: string): Promise<PushProvisionResponse> {
  return apiClient.scimTokenService.PushAllToTarget({ id });
}

/** 格式化推送结果摘要（pushed / failed / 首条错误；文案键由调用方注入以便 i18n） */
export function formatPushResult(
  resp: PushProvisionResponse,
  t: (key: string, params?: Record<string, any>) => string,
): string {
  const pushed = Number(resp.pushed ?? 0);
  const failed = Number(resp.failed ?? 0);
  const firstError = resp.errors?.[0];
  if (failed > 0 && firstError) {
    return t('page.provisionTargets.pushSummaryError', {
      error: firstError,
      failed,
      pushed,
    });
  }
  if (failed > 0) {
    return t('page.provisionTargets.pushSummary', { failed, pushed });
  }
  return t('page.provisionTargets.pushSummaryOk', { pushed });
}

/** 创建结果类型（便于调用方拿到明文令牌） */
export type { CreateScimTokenResponse };

// ────────────────────────── 入向目录同步（LDAP / AD 惰性导入） ──────────────────────────

/** 已注册的目录连接器名称（如 mockldap / ldap） */
export async function listDirectoryConnectorsApi(): Promise<string[]> {
  const resp = await apiClient.directorySyncService.ListDirectoryConnectors({});
  return resp.names ?? [];
}

/** 触发一次目录同步（full=true 为全量对账，false 为增量） */
export function syncDirectoryApi(
  req: SyncDirectoryRequest,
): Promise<SyncDirectoryResponse> {
  return apiClient.directorySyncService.SyncDirectory(req);
}
