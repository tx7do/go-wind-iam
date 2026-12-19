import type { UseQueryOptions } from '@tanstack/vue-query';

import { useQuery } from '@tanstack/vue-query';

import { requestApi } from '#/transport/rest';

// ==============================
// 周期任务管理（管理面）
// ==============================
//
// 后端：admin BFF 的 GET /admin/v1/periodic-tasks 与
// PUT /admin/v1/periodic-tasks/{name}/enabled
// 由 app/admin/service/internal/server/periodic_task_http.go 手写路由提供。
// 配置落在 configs/authenticator.yaml 的 periodic 段：
//   - enabled 停/起即时生效（handler 每次执行前现读现判）；
//   - cron 由 asynq 注册期读死，修改需重启 core，故端点只读展示。

export interface PeriodicTask {
  name: string;
  type: string;
  cron: string;
  enabled: boolean;
  description: string;
  cron_editable: boolean;
}

export interface PeriodicTaskListResponse {
  items: PeriodicTask[];
  editable?: boolean;
}

async function getJson<T>(path: string): Promise<T> {
  const resp = await requestApi({ path, method: 'GET', body: null });
  return resp as unknown as T;
}

export async function fetchPeriodicTasks() {
  return getJson<PeriodicTaskListResponse>('/admin/v1/periodic-tasks');
}

export async function setPeriodicTaskEnabled(name: string, enabled: boolean) {
  const resp = await requestApi({
    path: `/admin/v1/periodic-tasks/${name}/enabled`,
    method: 'PUT',
    body: JSON.stringify({ enabled }),
  });
  return resp as unknown as PeriodicTaskListResponse;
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
