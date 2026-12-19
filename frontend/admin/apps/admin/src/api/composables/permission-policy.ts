import type {
  permissionservicev1_DeletePermissionPolicyRequest,
  permissionservicev1_GetPermissionPolicyRequest,
  permissionservicev1_ListPermissionPolicyResponse,
  permissionservicev1_PermissionPolicy,
} from '#/generated/api/admin/service/v1';

import {
  useMutation,
  type UseMutationOptions,
  useQuery,
  type UseQueryOptions,
} from '@tanstack/vue-query';

import { apiClient } from '#/api/client';
import { queryClient } from '#/plugins/vue-query';
import { makeUpdateMask, type PaginationQuery } from '#/transport/rest';

// ==============================
// 权限策略（ABAC 条件策略，P18-1）
// ==============================

export function useListPermissionPolicies(
  query: PaginationQuery,
  options?: UseQueryOptions<
    permissionservicev1_ListPermissionPolicyResponse,
    Error
  >,
) {
  return useQuery({
    queryKey: ['listPermissionPolicies', query],
    queryFn: () => apiClient.permissionPolicyService.List(query.toRawParams()),
    ...options,
  });
}

export async function fetchListPermissionPolicies(params: PaginationQuery) {
  return queryClient.fetchQuery({
    queryKey: ['listPermissionPolicies', params],
    queryFn: () => apiClient.permissionPolicyService.List(params.toRawParams()),
    staleTime: 0,
    retry: 0,
  });
}

export function useGetPermissionPolicy(
  req: permissionservicev1_GetPermissionPolicyRequest,
  options?: UseQueryOptions<permissionservicev1_PermissionPolicy, Error>,
) {
  return useQuery({
    queryKey: ['getPermissionPolicy', req],
    queryFn: () => apiClient.permissionPolicyService.Get(req),
    ...options,
  });
}

export function useCreatePermissionPolicy(
  options?: UseMutationOptions<object, Error, Record<string, any>>,
) {
  return useMutation({
    mutationFn: (values) =>
      apiClient.permissionPolicyService.Create({
        data: { ...values } as permissionservicev1_PermissionPolicy,
      }),
    ...options,
  });
}

export function useUpdatePermissionPolicy(
  options?: UseMutationOptions<
    object,
    Error,
    { id: number | string; values: Record<string, any> }
  >,
) {
  return useMutation({
    mutationFn: ({
      id,
      values,
    }: {
      id: number | string;
      values: Record<string, any>;
    }) =>
      apiClient.permissionPolicyService.Update({
        data: { ...values, id: String(id) } as any,
        updateMask: makeUpdateMask(Object.keys(values ?? {})),
      }),
    ...options,
  });
}

export function useDeletePermissionPolicy(
  options?: UseMutationOptions<
    object,
    Error,
    permissionservicev1_DeletePermissionPolicyRequest
  >,
) {
  return useMutation({
    mutationFn: (req) => apiClient.permissionPolicyService.Delete(req),
    ...options,
  });
}
