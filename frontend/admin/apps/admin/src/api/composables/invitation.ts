import type {
  identityservicev1_AcceptInvitationRequest,
  identityservicev1_AcceptInvitationResponse,
  identityservicev1_CreateInvitationRequest,
  identityservicev1_CreateInvitationResponse,
  identityservicev1_Invitation,
} from '#/generated/api/admin/service/v1';

import { apiClient } from '#/api/client';

// 成员邀请（P17）：创建 / 查看 / 接受 / 撤销。

/** 创建邀请（可同时发送邀请邮件）。 */
export async function createInvitationApi(
  request: Partial<identityservicev1_CreateInvitationRequest> = {},
): Promise<identityservicev1_CreateInvitationResponse> {
  return apiClient.invitationService.CreateInvitation({
    email: request.email,
    inviteBaseUrl: request.inviteBaseUrl,
    orgUnitIds: request.orgUnitIds,
    roleIds: request.roleIds,
    sendEmail: request.sendEmail ?? true,
    tenantId: request.tenantId ?? '0',
  } as identityservicev1_CreateInvitationRequest);
}

/** 查看邀请详情（公开，邀请落地页用）。 */
export async function getInvitationApi(
  token: string,
): Promise<identityservicev1_Invitation> {
  return apiClient.invitationService.GetInvitation({ token });
}

/** 接受邀请（公开，被邀请人自助建号）。 */
export async function acceptInvitationApi(
  request: {
    token: string;
  } & Partial<identityservicev1_AcceptInvitationRequest>,
): Promise<identityservicev1_AcceptInvitationResponse> {
  return apiClient.invitationService.AcceptInvitation({
    nickname: request.nickname,
    password: request.password,
    realname: request.realname,
    token: request.token,
  } as identityservicev1_AcceptInvitationRequest);
}

/** 撤销邀请。 */
export async function revokeInvitationApi(token: string) {
  return apiClient.invitationService.RevokeInvitation({ token });
}

/** 生成邀请链接（用于前端展示/复制）：登录页分组下的 `/auth/invite/<token>`。 */
export function buildInviteLink(token: string): string {
  const origin = typeof window === 'undefined' ? '' : window.location.origin;
  return `${origin}/auth/invite/${token}`;
}

/** 管理端默认的邀请链接前缀（去掉末尾 `/auth/invite` 后的站点根）。 */
export function defaultInviteBaseUrl(): string {
  const origin = typeof window === 'undefined' ? '' : window.location.origin;
  return origin;
}
