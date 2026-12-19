import type { UseQueryOptions } from '@tanstack/vue-query';

import { useQuery } from '@tanstack/vue-query';

import { requestApi } from '#/transport/rest';

// ==============================
// 事件钩子（Hook / Action）可观测性（管理面）
// ==============================
//
// 后端：admin BFF 的 /admin/v1/hooks、/admin/v1/hooks/stats、/admin/v1/hooks/history
// 由 app/admin/service/internal/server/hook_http.go 手写路由提供（走平台 JWT + OPA）。

export interface HookMetrics {
  Actions: number;
  Dispatched: number;
  Succeeded: number;
  Failed: number;
}

export interface HookActionStat {
  Action: string;
  Succeeded: number;
  Failed: number;
  LastError: string;
  LastRunAt: string;
  LastDurationMS: number;
}

export interface HookOverview {
  enabled: boolean;
  actions: string[];
  metrics: HookMetrics;
  stats: HookActionStat[];
}

export interface HookRecordedResult {
  action: string;
  ok: boolean;
  error?: string;
  duration_ms: number;
}

export interface HookDeliveryRecord {
  event_type: string;
  tenant_id?: number;
  subject_id?: number;
  occurred_at: string;
  results: HookRecordedResult[];
}

export interface HookHistoryResponse {
  items: HookDeliveryRecord[];
  limit: number;
  fetched_at: string;
}

async function getJson<T>(path: string): Promise<T> {
  const resp = await requestApi({ path, method: 'GET', body: null });
  return resp as unknown as T;
}

export function useHookOverview(
  options?: UseQueryOptions<HookOverview, Error>,
) {
  return useQuery({
    queryKey: ['hookOverview'],
    queryFn: () => getJson<HookOverview>('/admin/v1/hooks'),
    ...options,
  });
}

export function useHookStats(
  options?: UseQueryOptions<HookActionStat[], Error>,
) {
  return useQuery({
    queryKey: ['hookStats'],
    queryFn: () => getJson<HookActionStat[]>('/admin/v1/hooks/stats'),
    ...options,
  });
}

export function useHookHistory(
  limit = 20,
  options?: UseQueryOptions<HookHistoryResponse, Error>,
) {
  return useQuery({
    queryKey: ['hookHistory', limit],
    queryFn: () =>
      getJson<HookHistoryResponse>(`/admin/v1/hooks/history?limit=${limit}`),
    ...options,
  });
}

export async function fetchHookOverview() {
  return getJson<HookOverview>('/admin/v1/hooks');
}

export async function fetchHookHistory(limit = 20) {
  return getJson<HookHistoryResponse>(`/admin/v1/hooks/history?limit=${limit}`);
}

// ── 派发记录（持久化事实,sys_hook_deliveries,跨重启可回溯）──

export interface HookDeliveryRow {
  id: number;
  event_type: string;
  action: string;
  tenant_id: number;
  actor_id: number;
  subject_id: number;
  success: boolean;
  error: string;
  duration_ms: number;
  created_at: string;
}

export interface HookDeliveriesResponse {
  total: number;
  items: HookDeliveryRow[];
}

/** 查询持久化派发记录（事件类型过滤 + 分页,时间倒序） */
export async function fetchHookDeliveries(
  eventType = '',
  page = 1,
  pageSize = 20,
): Promise<HookDeliveriesResponse> {
  const search = new URLSearchParams({
    page: String(page),
    pageSize: String(pageSize),
  });
  if (eventType) search.set('eventType', eventType);
  return getJson<HookDeliveriesResponse>(
    `/admin/v1/hooks/deliveries?${search}`,
  );
}

// ==============================
// 钩子配置（CRUD）
// ==============================
//
// 后端：admin BFF 的 /admin/v1/hooks/configs（GET/POST/PUT/DELETE）与
// /admin/v1/hooks/toggle（POST）。配置写回 configs/authenticator.yaml 的 hooks 段。

export interface HookConfig {
  name: string;
  event?: string;
  url: string;
  secret?: string;
  headers?: Record<string, string>;
  timeout_ms?: number;
}

export interface HookConfigListResponse {
  items: HookConfig[];
  editable: boolean;
}

async function postJson<T>(path: string, body: unknown): Promise<T> {
  const resp = await requestApi({
    path,
    method: 'POST',
    body: body as string,
  });
  return resp as unknown as T;
}

async function putJson<T>(path: string, body: unknown): Promise<T> {
  const resp = await requestApi({
    path,
    method: 'PUT',
    body: body as string,
  });
  return resp as unknown as T;
}

async function deleteJson<T>(path: string): Promise<T> {
  const resp = await requestApi({ path, method: 'DELETE', body: null });
  return resp as unknown as T;
}

export async function fetchHookConfigs() {
  return getJson<HookConfigListResponse>('/admin/v1/hooks/configs');
}

export async function createHookConfig(config: HookConfig) {
  return postJson<{ config: HookConfig }>('/admin/v1/hooks/configs', config);
}

export async function updateHookConfig(name: string, config: HookConfig) {
  return putJson<{ config: HookConfig }>(
    `/admin/v1/hooks/configs/${encodeURIComponent(name)}`,
    config,
  );
}

export async function deleteHookConfig(name: string) {
  return deleteJson<{ deleted: string }>(
    `/admin/v1/hooks/configs/${encodeURIComponent(name)}`,
  );
}

export async function toggleHooks(enabled: boolean) {
  return postJson<{ enabled: boolean }>('/admin/v1/hooks/toggle', { enabled });
}

// 配置修改后刷新页面数据的辅助：按当前查询键失效。
export const HOOK_QUERY_KEYS = ['hookOverview', 'hookStats', 'hookHistory'];
