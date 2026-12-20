import type {
  authenticationservicev1_CreateApiTokenResponse,
  authenticationservicev1_ListApiTokensResponse,
} from '#/generated/api/admin/service/v1';

import { useMutation, type UseMutationOptions } from '@tanstack/vue-query';

import { apiClient } from '#/api/client';
import { queryClient } from '#/plugins/vue-query';

// ==============================
// Scoped 管理 API 令牌（at_ 前缀 Bearer；scope=API path 模式）
// message 全部来自 authentication 包（admin 门面跨包复用）
// ==============================

export async function fetchListApiTokens() {
  return queryClient.fetchQuery({
    queryKey: ['listApiTokens'],
    queryFn: () =>
      apiClient.apiTokenService.List(
        {},
      ) as Promise<authenticationservicev1_ListApiTokensResponse>,
    staleTime: 0,
    retry: 0,
  });
}

export function useCreateApiToken(
  options?: UseMutationOptions<
    authenticationservicev1_CreateApiTokenResponse,
    Error,
    Record<string, any>
  >,
) {
  return useMutation({
    mutationFn: (values) =>
      apiClient.apiTokenService.Create({
        expiresAt: values.expiresAt || undefined,
        name: values.name,
        scopes: values.scopes,
      }) as Promise<authenticationservicev1_CreateApiTokenResponse>,
    ...options,
  });
}

export function useDeleteApiToken(
  options?: UseMutationOptions<object, Error, string>,
) {
  return useMutation({
    mutationFn: (id: string) => apiClient.apiTokenService.Delete({ id }),
    ...options,
  });
}

export function useUpdateApiTokenStatus(
  options?: UseMutationOptions<object, Error, { id: string; status: string }>,
) {
  return useMutation({
    mutationFn: ({ id, status }: { id: string; status: string }) =>
      apiClient.apiTokenService.UpdateStatus({ id, status }),
    ...options,
  });
}
