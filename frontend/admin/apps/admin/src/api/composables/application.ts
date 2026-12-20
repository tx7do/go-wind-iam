import type {
  applicationservicev1_CreateApplicationRequest,
  applicationservicev1_CreateApplicationResponse,
  applicationservicev1_DebugOidcFlowRequest,
  applicationservicev1_DebugOidcFlowResponse,
  applicationservicev1_DeleteApplicationRequest,
  applicationservicev1_ListApplicationResponse,
  applicationservicev1_ResetClientSecretRequest,
  applicationservicev1_ResetClientSecretResponse,
  applicationservicev1_UpdateApplicationRequest,
} from '#/generated/api/admin/service/v1';
import type { PaginationQuery } from '#/transport/rest';

import { useMutation, type UseMutationOptions } from '@tanstack/vue-query';

import { apiClient } from '#/api/client';
import { queryClient } from '#/plugins/vue-query';

// ==============================
// 接入应用（OIDC client 注册表的管理面）
//
// client_secret 服务端只存 sha256 hash：明文仅 Create / ResetClientSecret
// 的本次响应返回一次，页面侧必须当场展示给管理员复制保存。
// ==============================

const LIST_KEY = 'listApplications';

export async function fetchListApplications(params: PaginationQuery) {
  return queryClient.fetchQuery({
    queryKey: [LIST_KEY, params],
    queryFn: () =>
      apiClient.applicationService.List(
        params.toRawParams(),
      ) as Promise<applicationservicev1_ListApplicationResponse>,
    staleTime: 0,
    retry: 0,
  });
}

export function useCreateApplication(
  options?: UseMutationOptions<
    applicationservicev1_CreateApplicationResponse,
    Error,
    applicationservicev1_CreateApplicationRequest
  >,
) {
  return useMutation({
    mutationFn: (req: applicationservicev1_CreateApplicationRequest) =>
      apiClient.applicationService.Create(req),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: [LIST_KEY] });
    },
    ...options,
  });
}

export function useUpdateApplication(
  options?: UseMutationOptions<
    unknown,
    Error,
    applicationservicev1_UpdateApplicationRequest
  >,
) {
  return useMutation({
    mutationFn: (req: applicationservicev1_UpdateApplicationRequest) =>
      apiClient.applicationService.Update(req),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: [LIST_KEY] });
    },
    ...options,
  });
}

export function useDeleteApplication(
  options?: UseMutationOptions<
    unknown,
    Error,
    applicationservicev1_DeleteApplicationRequest
  >,
) {
  return useMutation({
    mutationFn: (req: applicationservicev1_DeleteApplicationRequest) =>
      apiClient.applicationService.Delete(req),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: [LIST_KEY] });
    },
    ...options,
  });
}

/** OIDC 集成调试：服务端模拟授权码流程（建码→兑令牌→userinfo→解 id_token claims）。 */
export async function debugOidcFlowApi(
  req: applicationservicev1_DebugOidcFlowRequest,
): Promise<applicationservicev1_DebugOidcFlowResponse> {
  return apiClient.applicationService.DebugOidcFlow(req);
}

/** 重置客户端密钥：旧密钥立即失效，新明文仅本次响应返回一次。 */
export function useResetClientSecret(
  options?: UseMutationOptions<
    applicationservicev1_ResetClientSecretResponse,
    Error,
    applicationservicev1_ResetClientSecretRequest
  >,
) {
  return useMutation({
    mutationFn: (req: applicationservicev1_ResetClientSecretRequest) =>
      apiClient.applicationService.ResetClientSecret(req),
    ...options,
  });
}

// 预置授权类型 / scope 候选（列表允许自定义追加，proto 是自由字符串数组）
// saml：标记本应用为 SAML SP（配合 samlConfigJson 使用，非 OAuth grant）
// ciba：OpenID CIBA 后通道授权（bc-authorize + 确认页 + token 端点轮询）
export const APPLICATION_GRANT_TYPES = [
  'authorization_code',
  'refresh_token',
  'client_credentials',
  'device_code',
  'ciba',
  'saml',
  'cas',
] as const;

export const APPLICATION_SCOPES = [
  'openid',
  'profile',
  'email',
  'phone',
  'offline_access',
] as const;
