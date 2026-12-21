import type {
  CreateProviderRequest,
  FederationCallbackRequest,
  IdentityProvider,
  UpdateProviderRequest,
  UserIdentity,
} from '#/generated/api/admin/service/v1';

import { apiClient } from '#/api/client';

/**
 * 身份联邦（外部身份源登录）。
 * 契约对应 backend/api/protos/admin/service/v1/i_federation.proto。
 */

/** 启用的身份源列表（登录页用，公开） */
export async function listEnabledProvidersApi(): Promise<IdentityProvider[]> {
  const resp = await apiClient.federationService.ListEnabledProviders({});
  return resp.items ?? [];
}

/**
 * 登录页身份源（B2B 组织感知）：优先走 core 协议端点（?tenant=&org=，
 * 组织 idp_filter_json 过滤）；失败回退 admin 全量启用列表（无过滤）。
 */
export async function listIdentitySourcesApi(
  tenantCode?: string,
  orgCode?: string,
): Promise<IdentityProvider[]> {
  try {
    const qs = new URLSearchParams();
    if (tenantCode) qs.set('tenant', tenantCode);
    if (orgCode) qs.set('org', orgCode);
    const resp = await fetch(
      `/oauth2/v2/identity-sources${qs.size > 0 ? `?${qs.toString()}` : ''}`,
    );
    if (!resp.ok) throw new Error(String(resp.status));
    const data = (await resp.json()) as { items?: IdentityProvider[] };
    if (Array.isArray(data.items) && data.items.length > 0) {
      return data.items;
    }
    // 空表可能是租户无身份源——回退全量列表保持旧行为
    return listEnabledProvidersApi();
  } catch {
    return listEnabledProvidersApi();
  }
}

/** 发起联邦登录：返回 IdP 授权地址，前端直接跳转 */
export async function federationAuthorizeApi(
  provider: string,
  redirectUri?: string,
) {
  return apiClient.federationService.Authorize({ provider, redirectUri });
}

/** 联邦登录回调：校验 state、链接账号并签发平台令牌 */
export async function federationCallbackApi(
  provider: string,
  params: FederationCallbackRequest['params'],
  redirectUri?: string,
) {
  return apiClient.federationService.Callback({
    code: undefined,
    params,
    provider,
    redirectUri,
    relayState: undefined,
    samlResponse: undefined,
    state: undefined,
  });
}

/** 身份源管理：列表 */
export async function listProvidersApi(): Promise<IdentityProvider[]> {
  const resp = await apiClient.federationService.ListProviders({});
  return resp.items ?? [];
}

/** 身份源管理：创建 */
export function createProviderApi(req: CreateProviderRequest) {
  return apiClient.federationService.CreateProvider(req);
}

/** 身份源管理：更新（name 不可改） */
export function updateProviderApi(req: UpdateProviderRequest) {
  return apiClient.federationService.UpdateProvider(req);
}

/** 身份源管理：删除（级联清理账号链接） */
export function deleteProviderApi(id: string) {
  return apiClient.federationService.DeleteProvider({ id });
}

/** 身份源管理：某身份源下的账号链接 */
export async function listProviderIdentitiesApi(
  id: string,
): Promise<UserIdentity[]> {
  const resp = await apiClient.federationService.ListProviderIdentities({ id });
  return resp.items ?? [];
}

/** 我的外部身份绑定（个人中心） */
export async function listMyIdentitiesApi(): Promise<UserIdentity[]> {
  const resp = await apiClient.federationService.ListMyIdentities({});
  return resp.items ?? [];
}

/** 解除我的外部身份绑定 */
export function unlinkMyIdentityApi(id: string) {
  return apiClient.federationService.UnlinkMyIdentity({ id });
}
