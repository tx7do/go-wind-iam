import type {
  monitorservicev1_RecycleBinItem as RecycleBinItem,
  monitorservicev1_RecycleEntityType as RecycleEntityType,
  RestoreRecycleBinItemRequest,
  PurgeRecycleBinItemRequest,
} from '#/generated/api/admin/service/v1';

import { apiClient } from '#/api/client';

// ==============================
// 回收站（平台管理员）：软删行集中查询 / 恢复 / 彻底删除
// 覆盖四类实体：用户 / 角色 / 租户 / 接入应用
// ==============================

export type {
  RecycleBinItem,
  RecycleEntityType,
};

export async function fetchRecycleBin(params: {
  entityType?: RecycleEntityType;
  keyword?: string;
  limit?: number;
}): Promise<{ total: string; items: RecycleBinItem[] }> {
  return apiClient.recycleBinService.List({
    entityType: params.entityType,
    keyword: params.keyword || undefined,
    limit: params.limit ?? 200,
  } as never) as Promise<{ total: string; items: RecycleBinItem[] }>;
}

export async function restoreRecycleBinItem(
  entityType: RecycleEntityType,
  id: string,
): Promise<void> {
  const req: RestoreRecycleBinItemRequest = { entityType, id };
  await apiClient.recycleBinService.Restore(req);
}

export async function purgeRecycleBinItem(
  entityType: RecycleEntityType,
  id: string,
): Promise<void> {
  const req: PurgeRecycleBinItemRequest = { entityType, id };
  await apiClient.recycleBinService.Purge(req);
}

/** 类型选项与文案键（列表翻译用 ToName helper 模式） */
export const RECYCLE_ENTITY_TYPES: Array<{
  labelKey: string;
  value: RecycleEntityType;
}> = [
  { labelKey: 'page.recycleBin.typeUser', value: 'RECYCLE_ENTITY_USER' },
  { labelKey: 'page.recycleBin.typeRole', value: 'RECYCLE_ENTITY_ROLE' },
  { labelKey: 'page.recycleBin.typeTenant', value: 'RECYCLE_ENTITY_TENANT' },
  {
    labelKey: 'page.recycleBin.typeApplication',
    value: 'RECYCLE_ENTITY_APPLICATION',
  },
];

export function recycleEntityTypeToName(
  value: RecycleEntityType | undefined,
  translate: (key: string) => string,
): string {
  const hit = RECYCLE_ENTITY_TYPES.find((t) => t.value === value);
  return hit ? translate(hit.labelKey) : (value ?? '-');
}
