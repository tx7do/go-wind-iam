import type {
  HookActionStat,
  HookConfig,
  HookDeliveryItem,
  HookHistoryItem,
  HookOverviewResponse,
  ListHookConfigsResponse,
} from '#/generated/api/admin/service/v1';

import { apiClient } from '#/api/client';

// ==============================
// 事件钩子（Hook / Action）管理（管理面）
// ==============================
//
// 后端：admin BFF 的 HookService（契约 admin/service/v1/i_hook.proto）。
// 运行时快照来自 core 进程内的 pkg/hook Handler（经装配回调代理）；
// 配置写回 configs/authenticator.yaml 的 hooks 段；
// 持久化派发记录事实源在 core 的 sys_hook_deliveries（经 gRPC 拉取）。

export type HookOverview = HookOverviewResponse;
export type HookActionStatRow = HookActionStat;
export type HookHistoryRow = HookHistoryItem;
export type HookDeliveryRow = HookDeliveryItem;
export type HookConfigRow = HookConfig;
export type HookConfigListResponse = ListHookConfigsResponse;

/** 总览（全局开关 + 指标 + 已注册动作） */
export async function fetchHookOverview(): Promise<HookOverview> {
  return apiClient.hookService.List({});
}

/** 按动作统计 */
export async function fetchHookStats() {
  return apiClient.hookService.Stats({});
}

/** 最近派发记录（进程内实时快照,重启即清空） */
export async function fetchHookHistory(limit = 20) {
  return apiClient.hookService.History({ limit });
}

/** 查询持久化派发记录（事件类型过滤 + 分页,时间倒序） */
export async function fetchHookDeliveries(
  eventType = '',
  page = 1,
  pageSize = 20,
) {
  return apiClient.hookService.ListDeliveries({
    eventType,
    page,
    pageSize,
  });
}

/** 钩子配置列表（authenticator.yaml hooks 段） */
export async function fetchHookConfigs(): Promise<HookConfigListResponse> {
  return apiClient.hookService.ListConfigs({});
}

/** 新增钩子配置 */
export async function createHookConfig(config: HookConfig) {
  return apiClient.hookService.CreateConfig({ config });
}

/** 更新钩子配置（按动作名） */
export async function updateHookConfig(name: string, config: HookConfig) {
  return apiClient.hookService.UpdateConfig({ name, config });
}

/** 删除钩子配置（按动作名） */
export async function deleteHookConfig(name: string) {
  return apiClient.hookService.DeleteConfig({ name });
}

/** 全局开关（停用后全部钩子跳过派发） */
export async function toggleHooks(enabled: boolean) {
  return apiClient.hookService.Toggle({ enabled });
}
