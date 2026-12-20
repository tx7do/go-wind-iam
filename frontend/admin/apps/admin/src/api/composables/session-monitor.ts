import type { Session } from '#/generated/api/admin/service/v1';

import { apiClient } from '#/api/client';

// ==============================
// 在线会话监控（平台管理员"安全运维"视图）
//
// 事实源是 core 的 Redis 会话（iam:oidc:sess:*），ListAllSessions 走 all=true
// 分支全局 SCAN 按最后活跃倒序（上限 500），强制下线走 RevokeAnySession
// （连带 refresh 失效 + back-channel 通知该会话授权过的应用）。
// ==============================

export async function fetchAllSessions(): Promise<Session[]> {
  const resp = await apiClient.sessionService.ListAllSessions({});
  return resp.items ?? [];
}

/** 强制下线任一会话（旧密钥…不，旧令牌立即失效并 back-channel 通知已授权应用）。 */
export function revokeAnySessionApi(sessionId: string, userId: string) {
  return apiClient.sessionService.RevokeAnySession({
    sessionId,
    userId,
  });
}
