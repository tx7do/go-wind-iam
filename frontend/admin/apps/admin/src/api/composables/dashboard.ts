import type { RiskEvent } from './risk';

import type { auditservicev1_LoginAuditLog } from '#/generated/api/admin/service/v1';

import dayjs from 'dayjs';

import { apiClient } from '#/api/client';
import { PaginationQuery } from '#/transport/rest';

import { fetchListDynamicGroups } from './dynamic-group';
import { fetchListLoginAuditLogs } from './login-audit-log';
import { fetchListOrgUnits } from './org-unit';
import { fetchListPermissions } from './permission';
import { fetchRiskEvents } from './risk';
import { fetchListRoles } from './role';
import { fetchListTenants } from './tenant';
import { fetchListUsers } from './user';

// ==============================
// 分析页（概览）数据聚合
//
// 后端暂无专用的统计聚合接口，这里用现有的契约 List 接口在前端做一次
// 轻量聚合：资源总数走 pageSize=1 的列表 total；登录趋势与状态分布取近 7 天
// 登录审计（分页拉取近 7 天，最多 1000 条，按时间倒序）在本地分桶；风控事件取最近 5 条。
// 后端分页器 pageSize 上限为 100，因此按 page 逐页拉取直到窗口取满或达到上限。
// 所有计数都受核心数据层的租户隔离约束，平台管理员看全局、租户管理员看本租户。
// ==============================

export interface DashboardResourceCounts {
  applications: null | number;
  dynamicGroups: null | number;
  orgUnits: null | number;
  permissions: null | number;
  roles: null | number;
  tenants: null | number;
  users: null | number;
}

export interface LoginTrendPoint {
  date: string;
  failed: number;
  label: string;
  other: number;
  success: number;
}

export interface DashboardLoginStats {
  failed: number;
  highRisk: number;
  locked: number;
  mediumRisk: number;
  other: number;
  partial: number;
  recent: auditservicev1_LoginAuditLog[];
  success: number;
  todayActiveUsers: number;
  todayAttempts: number;
  todayFailed: number;
  todaySuccess: number;
  totalAttempts: number;
  trend: LoginTrendPoint[];
  weekActiveUsers: number;
}

export interface DashboardRiskEvents {
  items: RiskEvent[];
  total: number;
}

const LOGIN_HISTORY_PAGE_SIZE = 100;
const LOGIN_HISTORY_MAX_PAGES = 10; // 最多拉 1000 条（后端单页上限 100）

function countQuery() {
  return new PaginationQuery({ paging: { page: 1, pageSize: 1 } });
}

async function countOrNull(
  loader: () => Promise<{ total?: number | string }>,
): Promise<null | number> {
  try {
    const resp = await loader();
    const total = Number(resp?.total ?? 0);
    return Number.isFinite(total) ? total : null;
  } catch {
    // 单个资源计数失败（如无权限）只隐藏那一格，不拖垮整页
    return null;
  }
}

/**
 * 资源概况计数。
 * 平台管理员看全局（租户/应用/权限点），租户管理员看租户内（组织/动态组）；
 * 无权限的项返回 null 由页面隐藏。
 */
export async function fetchDashboardResourceCounts(
  isPlatformAdmin: boolean,
): Promise<DashboardResourceCounts> {
  const [
    users,
    roles,
    orgUnits,
    permissions,
    tenants,
    applications,
    dynamicGroups,
  ] = await Promise.all([
    countOrNull(() => fetchListUsers(countQuery())),
    countOrNull(() => fetchListRoles(countQuery())),
    countOrNull(() => fetchListOrgUnits(countQuery())),
    isPlatformAdmin
      ? countOrNull(() => fetchListPermissions(countQuery()))
      : Promise.resolve(null),
    isPlatformAdmin
      ? countOrNull(() => fetchListTenants(countQuery()))
      : Promise.resolve(null),
    isPlatformAdmin
      ? countOrNull(() =>
          apiClient.applicationService.List(countQuery().toRawParams()),
        )
      : Promise.resolve(null),
    isPlatformAdmin
      ? Promise.resolve(null)
      : countOrNull(() => fetchListDynamicGroups(countQuery())),
  ]);

  return {
    applications,
    dynamicGroups,
    orgUnits,
    permissions,
    roles,
    tenants,
    users,
  };
}

function isLoginAction(row: auditservicev1_LoginAuditLog): boolean {
  return (
    !row.actionType ||
    row.actionType === 'ACTION_TYPE_UNSPECIFIED' ||
    row.actionType === 'LOGIN'
  );
}

/**
 * 近 N 天登录统计：趋势分桶、状态分布、今日指标与最近记录。
 * 只统计登录动作（LOGIN），登出/踢下线等动作不进登录率。
 */
export async function fetchDashboardLoginStats(
  days = 7,
): Promise<DashboardLoginStats> {
  const start = dayjs()
    .subtract(days - 1, 'day')
    .startOf('day');
  const startText = start.format('YYYY-MM-DD HH:mm:ss');

  const rows: auditservicev1_LoginAuditLog[] = [];
  let fetchedTotal = 0;
  for (let page = 1; page <= LOGIN_HISTORY_MAX_PAGES; page++) {
    const resp = await fetchListLoginAuditLogs(
      new PaginationQuery({
        paging: { page, pageSize: LOGIN_HISTORY_PAGE_SIZE },
        formValues: { created_at__gte: startText },
        orderBy: ['-created_at'],
      }),
    );
    const items = resp.items ?? [];
    fetchedTotal = Number(resp.total ?? 0);
    rows.push(...items);
    if (items.length < LOGIN_HISTORY_PAGE_SIZE || rows.length >= fetchedTotal) {
      break;
    }
    // 按时间倒序：本页最后一条已早于窗口起点，后续页只会更旧
    const oldest = items.at(-1)?.createdAt;
    if (oldest && dayjs(oldest).isBefore(start)) break;
  }

  const loginRows = rows.filter((row) => isLoginAction(row));
  const todayKey = dayjs().format('YYYY-MM-DD');

  const dayMap = new Map<string, LoginTrendPoint>();
  const trend: LoginTrendPoint[] = [];
  for (let i = days - 1; i >= 0; i--) {
    const day = dayjs().subtract(i, 'day');
    const point: LoginTrendPoint = {
      date: day.format('YYYY-MM-DD'),
      failed: 0,
      label: day.format('MM-DD'),
      other: 0,
      success: 0,
    };
    dayMap.set(point.date, point);
    trend.push(point);
  }

  let success = 0;
  let failed = 0;
  let partial = 0;
  let locked = 0;
  let other = 0;
  let highRisk = 0;
  let mediumRisk = 0;
  let todayAttempts = 0;
  let todaySuccess = 0;
  let todayFailed = 0;
  const todayUsers = new Set<string>();
  const weekUsers = new Set<string>();

  for (const row of loginRows) {
    const status = row.status;
    const dayKey = row.createdAt
      ? dayjs(row.createdAt).format('YYYY-MM-DD')
      : '';

    switch (status) {
      case 'FAILED': {
        failed++;

        break;
      }
      case 'LOCKED': {
        locked++;

        break;
      }
      case 'PARTIAL': {
        partial++;

        break;
      }
      case 'SUCCESS': {
        success++;

        break;
      }
      default: {
        other++;
      }
    }

    if (row.riskLevel === 'HIGH') highRisk++;
    if (row.riskLevel === 'MEDIUM') mediumRisk++;

    const point = dayMap.get(dayKey);
    if (point) {
      if (status === 'SUCCESS') {
        point.success++;
      } else if (status === 'FAILED') {
        point.failed++;
      } else {
        point.other++;
      }
    }

    if (dayKey === todayKey) {
      todayAttempts++;
      if (status === 'SUCCESS') todaySuccess++;
      if (status === 'FAILED') todayFailed++;
      if (row.username) todayUsers.add(row.username);
    }
    if (row.username) weekUsers.add(row.username);
  }

  return {
    failed,
    highRisk,
    locked,
    mediumRisk,
    other,
    partial,
    recent: loginRows.slice(0, 8),
    success,
    todayActiveUsers: todayUsers.size,
    todayAttempts,
    todayFailed,
    todaySuccess,
    totalAttempts: loginRows.length,
    trend,
    weekActiveUsers: weekUsers.size,
  };
}

/** 最近风控判定事件 + 累计条数；失败时返回空，不阻断页面。 */
export async function fetchDashboardRiskEvents(
  limit = 5,
): Promise<DashboardRiskEvents> {
  try {
    const resp = await fetchRiskEvents({ page: 1, pageSize: limit });
    return {
      items: resp.items ?? [],
      total: Number(resp.total ?? 0),
    };
  } catch {
    return { items: [], total: 0 };
  }
}
