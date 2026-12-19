import type {
  permissionservicev1_ApprovePrivilegeElevationRequest,
  permissionservicev1_CreatePrivilegeElevationRequest,
  permissionservicev1_ExpirePrivilegeElevationsRequest,
  permissionservicev1_ExpirePrivilegeElevationsResponse,
  permissionservicev1_GetPrivilegeElevationRequest,
  permissionservicev1_ListPrivilegeElevationResponse,
  permissionservicev1_PrivilegeElevation,
  permissionservicev1_RevokePrivilegeElevationRequest,
} from '#/generated/api/admin/service/v1';

import {
  useMutation,
  type UseMutationOptions,
  useQuery,
  type UseQueryOptions,
} from '@tanstack/vue-query';

import { apiClient } from '#/api/client';
import { queryClient } from '#/plugins/vue-query';
import { type PaginationQuery } from '#/transport/rest';

// ==============================
// JIT 特权激活（P18-7）
// ==============================

export function useListPrivilegeElevations(
  query: PaginationQuery,
  options?: UseQueryOptions<
    permissionservicev1_ListPrivilegeElevationResponse,
    Error
  >,
) {
  return useQuery({
    queryKey: ['listPrivilegeElevations', query],
    queryFn: () =>
      apiClient.privilegeElevationService.List(query.toRawParams()),
    ...options,
  });
}

export async function fetchListPrivilegeElevations(params: PaginationQuery) {
  return queryClient.fetchQuery({
    queryKey: ['listPrivilegeElevations', params],
    queryFn: () =>
      apiClient.privilegeElevationService.List(params.toRawParams()),
    staleTime: 0,
    retry: 0,
  });
}

export function useGetPrivilegeElevation(
  req: permissionservicev1_GetPrivilegeElevationRequest,
  options?: UseQueryOptions<permissionservicev1_PrivilegeElevation, Error>,
) {
  return useQuery({
    queryKey: ['getPrivilegeElevation', req],
    queryFn: () => apiClient.privilegeElevationService.Get(req),
    ...options,
  });
}

export function useCreatePrivilegeElevation(
  options?: UseMutationOptions<
    permissionservicev1_PrivilegeElevation,
    Error,
    permissionservicev1_CreatePrivilegeElevationRequest
  >,
) {
  return useMutation({
    mutationFn: (req) => apiClient.privilegeElevationService.Create(req),
    ...options,
  });
}

export function useApprovePrivilegeElevation(
  options?: UseMutationOptions<
    object,
    Error,
    permissionservicev1_ApprovePrivilegeElevationRequest
  >,
) {
  return useMutation({
    mutationFn: (req) => apiClient.privilegeElevationService.Approve(req),
    ...options,
  });
}

export function useRevokePrivilegeElevation(
  options?: UseMutationOptions<
    object,
    Error,
    permissionservicev1_RevokePrivilegeElevationRequest
  >,
) {
  return useMutation({
    mutationFn: (req) => apiClient.privilegeElevationService.Revoke(req),
    ...options,
  });
}

export function useExpirePrivilegeElevations(
  options?: UseMutationOptions<
    permissionservicev1_ExpirePrivilegeElevationsResponse,
    Error,
    permissionservicev1_ExpirePrivilegeElevationsRequest
  >,
) {
  return useMutation({
    mutationFn: (req) => apiClient.privilegeElevationService.Expire(req),
    ...options,
  });
}
