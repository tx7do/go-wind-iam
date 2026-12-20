import type {
  auditservicev1_GetOperationAuditLogRequest,
  auditservicev1_ListOperationAuditLogResponse,
  auditservicev1_OperationAuditLog,
  auditservicev1_OperationAuditLog_ActionType as OperationActionType,
} from '#/generated/api/admin/service/v1';
import type { PaginationQuery } from '#/transport/rest';

import { computed } from 'vue';

import { i18n } from '@vben/locales';

import { useQuery, type UseQueryOptions } from '@tanstack/vue-query';

import { apiClient } from '#/api/client';
import { queryClient } from '#/plugins/vue-query';

const t = i18n.global.t;

// ==============================
// 操作审计日志
// ==============================

export function useListOperationAuditLogs(
  query: PaginationQuery,
  options?: UseQueryOptions<
    auditservicev1_ListOperationAuditLogResponse,
    Error
  >,
) {
  return useQuery({
    queryKey: ['listOperationAuditLogs', query],
    queryFn: () => apiClient.operationAuditLogService.List(query.toRawParams()),
    ...options,
  });
}

export async function fetchListOperationAuditLogs(params: PaginationQuery) {
  return queryClient.fetchQuery({
    queryKey: ['listOperationAuditLogs', params],
    queryFn: () =>
      apiClient.operationAuditLogService.List(params.toRawParams()),
    staleTime: 0,
    retry: 0,
  });
}

export function useGetOperationAuditLog(
  req: auditservicev1_GetOperationAuditLogRequest,
  options?: UseQueryOptions<auditservicev1_OperationAuditLog, Error>,
) {
  return useQuery({
    queryKey: ['getOperationAuditLog', req],
    queryFn: () => apiClient.operationAuditLogService.Get(req),
    ...options,
  });
}

// ==============================
// 操作审计日志枚举与工具函数
// ==============================

export const operationAuditLogActionList = computed(() => [
  { value: 'CREATE', label: t('enum.operationAuditLog.action.CREATE') },
  { value: 'UPDATE', label: t('enum.operationAuditLog.action.UPDATE') },
  { value: 'DELETE', label: t('enum.operationAuditLog.action.DELETE') },
  { value: 'READ', label: t('enum.operationAuditLog.action.READ') },
  { value: 'ASSIGN', label: t('enum.operationAuditLog.action.ASSIGN') },
  { value: 'UNASSIGN', label: t('enum.operationAuditLog.action.UNASSIGN') },
  { value: 'EXPORT', label: t('enum.operationAuditLog.action.EXPORT') },
  { value: 'IMPORT', label: t('enum.operationAuditLog.action.IMPORT') },
  { value: 'OTHER', label: t('enum.operationAuditLog.action.OTHER') },
]);

const OPERATION_AUDIT_LOG_ACTION_COLOR_MAP: Record<string, string> = {
  CREATE: '#1677FF',
  UPDATE: '#597EF7',
  DELETE: '#FF4D4F',
  READ: '#6B7280',
  ASSIGN: '#722ED1',
  UNASSIGN: '#A855F7',
  EXPORT: '#00B42A',
  IMPORT: '#36CFC9',
  OTHER: '#86909C',
  DEFAULT: '#86909C',
};

export function operationAuditLogActionToColor(action: OperationActionType) {
  return (
    OPERATION_AUDIT_LOG_ACTION_COLOR_MAP[action as string] ||
    OPERATION_AUDIT_LOG_ACTION_COLOR_MAP.DEFAULT
  );
}

export function operationAuditLogActionToName(action: OperationActionType) {
  const values = operationAuditLogActionList.value;
  const matchedItem = values.find((item) => item.value === action);
  return matchedItem ? matchedItem.label : '';
}

// ==============================
// 资源类型展示名
// resourceType（操作审计）与 targetType（权限审计）共用同一组自由字符串值
// （user/role/permission_policy/...，见 sys_operation_audit_logs 落库值）。
// 已知值走 enum.*.resourceType 本地化，未知值回退原文（前向兼容新资源类型）。
// ==============================

const AUDIT_RESOURCE_TYPE_KEYS = new Set([
  'api',
  'application',
  'dict',
  'directory_sync',
  'identity_provider',
  'internal_message',
  'login_policy',
  'menu',
  'notification',
  'org_unit',
  'permission',
  'permission_group',
  'permission_policy',
  'position',
  'privilege_elevation',
  'role',
  'tenant',
  'user',
]);

export function operationAuditLogResourceTypeToName(resourceType?: string) {
  if (!resourceType) return '-';
  return AUDIT_RESOURCE_TYPE_KEYS.has(resourceType)
    ? t(`enum.operationAuditLog.resourceType.${resourceType}`)
    : resourceType;
}
