import type {
  pagination_PagingRequest,
  permissionservicev1_CreateDynamicGroupRequest,
  permissionservicev1_DeleteDynamicGroupRequest,
  permissionservicev1_DynamicGroup,
  permissionservicev1_GetDynamicGroupRequest,
  permissionservicev1_ListDynamicGroupResponse,
  permissionservicev1_PreviewDynamicGroupRequest,
  permissionservicev1_PreviewDynamicGroupResponse,
  permissionservicev1_ReconcileAllDynamicGroupsRequest,
  permissionservicev1_ReconcileAllDynamicGroupsResponse,
  permissionservicev1_ReconcileDynamicGroupRequest,
  permissionservicev1_ReconcileDynamicGroupResponse,
  permissionservicev1_UpdateDynamicGroupRequest,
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
// 动态组管理（P18-6）
// ==============================

export function useListDynamicGroups(
  query: PaginationQuery,
  options?: UseQueryOptions<
    permissionservicev1_ListDynamicGroupResponse,
    Error
  >,
) {
  return useQuery({
    queryKey: ['listDynamicGroups', query],
    queryFn: () => apiClient.dynamicGroupService.List(query.toRawParams()),
    ...options,
  });
}

export async function fetchListDynamicGroups(params: PaginationQuery) {
  return queryClient.fetchQuery({
    queryKey: ['listDynamicGroups', params],
    queryFn: () => apiClient.dynamicGroupService.List(params.toRawParams()),
    staleTime: 0,
    retry: 0,
  });
}

export function useGetDynamicGroup(
  req: permissionservicev1_GetDynamicGroupRequest,
  options?: UseQueryOptions<permissionservicev1_DynamicGroup, Error>,
) {
  return useQuery({
    queryKey: ['getDynamicGroup', req],
    queryFn: () => apiClient.dynamicGroupService.Get(req),
    ...options,
  });
}

export function useCreateDynamicGroup(
  options?: UseMutationOptions<object, Error, Record<string, any>>,
) {
  return useMutation({
    mutationFn: (values) =>
      apiClient.dynamicGroupService.Create({
        data: { ...values } as permissionservicev1_DynamicGroup,
      } as permissionservicev1_CreateDynamicGroupRequest),
    ...options,
  });
}

export function useUpdateDynamicGroup(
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
      apiClient.dynamicGroupService.Update({
        data: { ...values, id: String(id) } as permissionservicev1_DynamicGroup,
      } as permissionservicev1_UpdateDynamicGroupRequest),
    ...options,
  });
}

export function useDeleteDynamicGroup(
  options?: UseMutationOptions<
    object,
    Error,
    permissionservicev1_DeleteDynamicGroupRequest
  >,
) {
  return useMutation({
    mutationFn: (req) => apiClient.dynamicGroupService.Delete(req),
    ...options,
  });
}

export function useReconcileDynamicGroup(
  options?: UseMutationOptions<
    permissionservicev1_ReconcileDynamicGroupResponse,
    Error,
    permissionservicev1_ReconcileDynamicGroupRequest
  >,
) {
  return useMutation({
    mutationFn: (req) => apiClient.dynamicGroupService.Reconcile(req),
    ...options,
  });
}

export function useReconcileAllDynamicGroups(
  options?: UseMutationOptions<
    permissionservicev1_ReconcileAllDynamicGroupsResponse,
    Error,
    permissionservicev1_ReconcileAllDynamicGroupsRequest
  >,
) {
  return useMutation({
    mutationFn: (req) => apiClient.dynamicGroupService.ReconcileAll(req),
    ...options,
  });
}

export function usePreviewDynamicGroup(
  options?: UseMutationOptions<
    permissionservicev1_PreviewDynamicGroupResponse,
    Error,
    permissionservicev1_PreviewDynamicGroupRequest
  >,
) {
  return useMutation({
    mutationFn: (req) => apiClient.dynamicGroupService.Preview(req),
    ...options,
  });
}

// 兼容：供列表页 formValues 组装（与其它模块一致，直接透传 PagingRequest）
export type { pagination_PagingRequest };
