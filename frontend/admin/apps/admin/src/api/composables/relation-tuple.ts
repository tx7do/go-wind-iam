import type {
  permissionservicev1_CheckRelationTupleRequest,
  permissionservicev1_CheckRelationTupleResponse,
  permissionservicev1_DeleteRelationTupleRequest,
  permissionservicev1_GetRelationTupleRequest,
  permissionservicev1_ListRelationTupleResponse,
  permissionservicev1_ListUsersForObjectRequest,
  permissionservicev1_RelationTuple,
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
// 关系元组（ReBAC / Zanzibar 子集，P18-2）
// ==============================

export function useListRelationTuples(
  query: PaginationQuery,
  options?: UseQueryOptions<
    permissionservicev1_ListRelationTupleResponse,
    Error
  >,
) {
  return useQuery({
    queryKey: ['listRelationTuples', query],
    queryFn: () => apiClient.relationTupleService.List(query.toRawParams()),
    ...options,
  });
}

export async function fetchListRelationTuples(params: PaginationQuery) {
  return queryClient.fetchQuery({
    queryKey: ['listRelationTuples', params],
    queryFn: () => apiClient.relationTupleService.List(params.toRawParams()),
    staleTime: 0,
    retry: 0,
  });
}

export function useGetRelationTuple(
  req: permissionservicev1_GetRelationTupleRequest,
  options?: UseQueryOptions<permissionservicev1_RelationTuple, Error>,
) {
  return useQuery({
    queryKey: ['getRelationTuple', req],
    queryFn: () => apiClient.relationTupleService.Get(req),
    ...options,
  });
}

export function useCreateRelationTuple(
  options?: UseMutationOptions<object, Error, Record<string, any>>,
) {
  return useMutation({
    mutationFn: (values) =>
      apiClient.relationTupleService.Create({
        data: { ...values } as permissionservicev1_RelationTuple,
      }),
    ...options,
  });
}

export function useUpdateRelationTuple(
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
      apiClient.relationTupleService.Update({
        data: { ...values, id: String(id) } as any,
      }),
    ...options,
  });
}

export function useDeleteRelationTuple(
  options?: UseMutationOptions<
    object,
    Error,
    permissionservicev1_DeleteRelationTupleRequest
  >,
) {
  return useMutation({
    mutationFn: (req) => apiClient.relationTupleService.Delete(req),
    ...options,
  });
}

export function useCheckRelationTuple(
  options?: UseMutationOptions<
    permissionservicev1_CheckRelationTupleResponse,
    Error,
    permissionservicev1_CheckRelationTupleRequest
  >,
) {
  return useMutation({
    mutationFn: (req) => apiClient.relationTupleService.Check(req),
    ...options,
  });
}

// ── 批量导入 / 导出 / 反向查询（P20-3）──

export function bulkWriteRelationTuples(
  items: Partial<permissionservicev1_RelationTuple>[],
) {
  return apiClient.relationTupleService.BulkWrite({
    items: items as permissionservicev1_RelationTuple[],
  });
}

export function exportRelationTuples() {
  return apiClient.relationTupleService.Export({});
}

export function listUsersForObject(
  req: permissionservicev1_ListUsersForObjectRequest,
) {
  return apiClient.relationTupleService.ListUsersForObject(req);
}
