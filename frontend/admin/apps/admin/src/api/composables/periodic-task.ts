import type { UseQueryOptions } from '@tanstack/vue-query';

import type { PeriodicTask } from '#/generated/api/admin/service/v1';

import { useQuery } from '@tanstack/vue-query';

import { apiClient } from '#/api/client';

// ==============================
// 周期任务管理（管理面）
// ==============================
//
// 后端：PeriodicTaskService（契约 admin/service/v1/i_periodic_task.proto，
// 原手写路由已契约化）。配置落在 configs/authenticator.yaml 的 periodic 段：
//   - enabled 停/起即时生效（handler 每次执行前现读现判）；
//   - cron 由 asynq 注册期读死，修改需重启 core，故端点只读展示。

export type { PeriodicTask } from '#/generated/api/admin/service/v1';

export interface PeriodicTaskListResponse {
  items: PeriodicTask[];
  editable?: boolean;
}

export async function fetchPeriodicTasks(): Promise<PeriodicTaskListResponse> {
  const resp = await apiClient.periodicTaskService.List({});
  return {
    items: (resp.items ?? []) as PeriodicTask[],
    editable: resp.editable !== false,
  };
}

export async function setPeriodicTaskEnabled(
  name: string,
  enabled: boolean,
): Promise<PeriodicTaskListResponse> {
  const resp = await apiClient.periodicTaskService.SetEnabled({
    name,
    enabled,
  });
  return {
    items: (resp.items ?? []) as PeriodicTask[],
    editable: resp.editable !== false,
  };
}

export function usePeriodicTasks(
  options?: UseQueryOptions<PeriodicTaskListResponse, Error>,
) {
  return useQuery({
    queryKey: ['periodicTasks'],
    queryFn: fetchPeriodicTasks,
    ...options,
  });
}

export const PERIODIC_TASK_QUERY_KEYS = ['periodicTasks'];
