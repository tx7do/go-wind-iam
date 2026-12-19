import type {
  Consent,
  Session,
  TrustedDevice,
} from '#/generated/api/admin/service/v1';

import { apiClient } from '#/api/client';

/**
 * 会话管理（我的登录设备 / 管理员代管）。
 * 契约对应 backend/api/protos/admin/service/v1/i_session.proto。
 */

/** 我的活跃会话（最近活跃在前） */
export async function listMySessionsApi(): Promise<Session[]> {
  const resp = await apiClient.sessionService.ListMySessions({});
  return resp.items ?? [];
}

/** 踢出自己的一条会话（踢到当前设备等于登出） */
export function revokeMySessionApi(sessionId: string) {
  return apiClient.sessionService.RevokeMySession({ id: sessionId });
}

/** 踢出我的其他全部会话，保留当前设备；返回被踢数量 */
export async function revokeOtherSessionsApi(): Promise<number> {
  const resp = await apiClient.sessionService.RevokeOtherSessions({});
  return resp.revoked ?? 0;
}

/** 管理员：查看某用户的会话 */
export async function listUserSessionsApi(userId: string): Promise<Session[]> {
  const resp = await apiClient.sessionService.ListUserSessions({ id: userId });
  return resp.items ?? [];
}

/** 管理员：强制下线某用户（keepSessionId 可保留一条） */
export async function revokeUserSessionsApi(
  userId: string,
  keepSessionId?: string,
): Promise<number> {
  const resp = await apiClient.sessionService.RevokeUserSessions({
    id: userId,
    keepSessionId,
  });
  return resp.revoked ?? 0;
}

// ── 信任设备（MFA 记住本设备）──

/** 我的信任设备 */
export async function listMyTrustedDevicesApi(): Promise<TrustedDevice[]> {
  const resp = await apiClient.sessionService.ListMyTrustedDevices({});
  return resp.items ?? [];
}

/** 撤销我的一台信任设备（下次该设备登录重新走动态码） */
export function revokeMyTrustedDeviceApi(token: string) {
  return apiClient.sessionService.RevokeMyTrustedDevice({ token });
}

/** 撤销我的全部信任设备；返回撤销数量 */
export async function revokeAllMyTrustedDevicesApi(): Promise<number> {
  const resp = await apiClient.sessionService.RevokeAllMyTrustedDevices({});
  return resp.revoked ?? 0;
}

/** 管理员：查看某用户的信任设备 */
export async function listUserTrustedDevicesApi(
  userId: string,
): Promise<TrustedDevice[]> {
  const resp = await apiClient.sessionService.ListUserTrustedDevices({
    id: userId,
  });
  return resp.items ?? [];
}

/** 管理员：撤销某用户的全部信任设备 */
export async function revokeUserTrustedDevicesApi(
  userId: string,
): Promise<number> {
  const resp = await apiClient.sessionService.RevokeUserTrustedDevices({
    id: userId,
  });
  return resp.revoked ?? 0;
}

/** 我的已授权应用（OIDC consent） */
export async function listMyConsentsApi(): Promise<Consent[]> {
  const resp = await apiClient.sessionService.ListMyConsents({});
  return resp.items ?? [];
}

/** 撤销我的某应用授权（下次授权重新询问） */
export function revokeMyConsentApi(clientId: string) {
  return apiClient.sessionService.RevokeMyConsent({ id: clientId });
}
