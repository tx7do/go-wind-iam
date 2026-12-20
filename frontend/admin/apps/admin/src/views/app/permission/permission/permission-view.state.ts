import { defineStore } from 'pinia';

import {
  fetchListPermissionGroups,
  fetchListPermissions,
  PaginationQuery,
} from '#/api';
import {
  type permissionservicev1_ListPermissionGroupResponse as ListPermissionGroupResponse,
  type permissionservicev1_ListPermissionResponse as ListPermissionResponse,
} from '#/generated/api/admin/service/v1';
/**
 * 权限视图状态接口
 */
interface PermissionViewState {
  loading: boolean; // 加载状态
  needReloadGroupList: boolean; // 是否需要重新加载分组列表
  needReloadPermissionList: boolean; // 是否需要重新加载权限列表

  currentGroupId: null | number; // 当前选中的分组ID
  groupList: ListPermissionGroupResponse; // 权限分组列表
  permList: ListPermissionResponse; // 权限列表
}

/**
 * 权限视图状态
 */
export const usePermissionViewStore = defineStore('permission-view', {
  state: (): PermissionViewState => ({
    currentGroupId: null,
    loading: false,
    needReloadGroupList: false,
    needReloadPermissionList: false,
    groupList: { items: [], total: '0' },
    permList: { items: [], total: '0' },
  }),

  actions: {
    /**
     * 获取分组列表
     */
    async fetchGroupList(
      currentPage: number,
      pageSize: number,
      formValues: any,
    ) {
      this.loading = true;
      try {
        this.groupList = await fetchListPermissionGroups(
          new PaginationQuery({
            paging: { page: currentPage, pageSize },
            formValues,
          }),
        );
        return this.groupList;
      } catch (error) {
        console.error('获取权限分组失败:', error);
        this.resetGroupList();
      } finally {
        this.loading = false;
      }

      return this.groupList;
    },

    /**
     * 根据分组ID获取权限列表（含子分组：点目录型根分组也能带出整棵子树的权限点，
     * 走 group_id__in（go-crud In 支持数组值）而不是 group_id 精确匹配）
     * @param groupId 分组ID
     * @param currentPage
     * @param pageSize
     * @param formValues
     */
    async fetchPermissionList(
      groupId: null | number,
      currentPage: number,
      pageSize: number,
      formValues: any,
    ) {
      if (!groupId) {
        this.resetPermissionList();
        return this.permList;
      }

      this.loading = true;
      try {
        this.permList = await fetchListPermissions(
          new PaginationQuery({
            paging: { page: currentPage, pageSize },
            formValues: {
              ...formValues,
              group_id__in: this.collectGroupSubtreeIds(groupId),
            },
          }),
        );
      } catch (error) {
        console.error(`获取分组[${groupId}]的权限点失败:`, error);
        this.resetPermissionList();
      } finally {
        this.loading = false;
      }

      return this.permList;
    },

    /**
     * 收集分组及其全部后代分组 ID（BFS 展开已加载的分组树；leaf 分组返回自身）
     */
    collectGroupSubtreeIds(rootId: number): number[] {
      const ids: number[] = [];
      const queue: number[] = [rootId];
      const items = this.groupList.items ?? [];
      while (queue.length > 0) {
        const current = queue.shift();
        if (current === undefined || ids.includes(current)) continue;
        ids.push(current);
        for (const g of items) {
          const pid = Number(g.parentId ?? 0);
          const gid = Number(g.id ?? 0);
          if (pid === current && gid > 0 && !ids.includes(gid)) {
            queue.push(gid);
          }
        }
      }
      return ids;
    },

    /**
     * 设置当前选中的分组ID，并联动刷新权限列表
     * @param groupId 分组ID
     */
    async setCurrentGroupId(groupId: number) {
      this.currentGroupId = groupId; // 更新当前选中的分组ID
      this.needReloadPermissionList = true;
    },

    resetGroupList() {
      this.groupList = { items: [], total: '0' };
    },

    resetPermissionList() {
      this.permList = { items: [], total: '0' };
    },

    reloadGroupList() {
      this.groupList = { items: [], total: '0' };
      this.permList = { items: [], total: '0' };
      this.currentGroupId = 0;
      this.needReloadGroupList = true;
      this.needReloadPermissionList = true;
    },
  },
});
