import type {
  monitorservicev1_AuthorizedApp as AuthorizedApp,
} from '#/generated/api/admin/service/v1';

import { apiClient } from '#/api/client';

// ==============================
// 我的授权应用（用户自助）：查看/撤销对第三方应用的授权同意
// ==============================

export type { AuthorizedApp };

export async function fetchMyAuthorizedApps(): Promise<AuthorizedApp[]> {
  const resp = await apiClient.userProfileService.ListMyAuthorizedApps({});
  return resp.items ?? [];
}

export async function revokeMyAuthorizedApp(clientId: string): Promise<void> {
  await apiClient.userProfileService.RevokeMyAuthorizedApp({
    clientId,
  } as never);
}
