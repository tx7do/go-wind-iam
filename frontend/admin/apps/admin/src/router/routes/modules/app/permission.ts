import type { RouteRecordRaw } from 'vue-router';

import { BasicLayout } from '#/layouts';
import { $t } from '#/locales';

const AUTH = ['sys:platform_admin', 'sys:tenant_manager'];

/**
 * 权限管理域：RBAC（权限点 / 角色 / 角色树 / 特权激活）+ 条件策略（ABAC）+
 * 关系元组（ReBAC）+ 动态组。事件钩子与风控策略属系统配置，归系统设置。
 */
const permission: RouteRecordRaw[] = [
  {
    path: '/permission',
    name: 'PermissionManagement',
    component: BasicLayout,
    redirect: '/permission/codes',
    meta: {
      order: 2002,
      icon: 'lucide:shield-check',
      title: $t('menu.permission.moduleName'),
      keepAlive: true,
      authority: AUTH,
    },
    children: [
      {
        path: 'codes',
        name: 'PermissionPointManagement',
        meta: {
          order: 1,
          icon: 'lucide:shield-ellipsis',
          title: $t('menu.permission.permission'),
          authority: ['sys:platform_admin'],
        },
        component: () => import('#/views/app/permission/permission/index.vue'),
      },
      {
        path: 'roles',
        name: 'RoleManagement',
        meta: {
          order: 2,
          icon: 'lucide:shield-user',
          title: $t('menu.permission.role'),
          authority: AUTH,
        },
        component: () => import('#/views/app/permission/role/index.vue'),
      },
      {
        path: 'role-tree',
        name: 'RoleTreeManagement',
        meta: {
          order: 3,
          icon: 'lucide:network',
          title: $t('menu.permission.roleTree'),
          authority: AUTH,
        },
        component: () => import('#/views/app/permission/role/role-tree.vue'),
      },
      {
        path: 'permission-policies',
        name: 'PermissionPolicyManagement',
        meta: {
          order: 4,
          icon: 'lucide:file-lock',
          title: $t('menu.permission.permissionPolicy'),
          authority: AUTH,
        },
        component: () =>
          import('#/views/app/permission/permission-policy/index.vue'),
      },
      {
        path: 'relation-tuples',
        name: 'RelationTupleManagement',
        meta: {
          order: 5,
          icon: 'lucide:git-branch',
          title: $t('menu.permission.relationTuple'),
          authority: AUTH,
        },
        component: () =>
          import('#/views/app/permission/relation-tuple/index.vue'),
      },
      {
        path: 'dynamic-groups',
        name: 'DynamicGroupManagement',
        meta: {
          order: 6,
          icon: 'lucide:users-round',
          title: $t('menu.permission.dynamicGroup'),
          authority: AUTH,
        },
        component: () =>
          import('#/views/app/permission/dynamic-group/index.vue'),
      },
      {
        path: 'privilege-elevations',
        name: 'PrivilegeElevationManagement',
        meta: {
          order: 7,
          icon: 'lucide:shield-plus',
          title: $t('menu.permission.privilegeElevation'),
          authority: AUTH,
        },
        component: () =>
          import('#/views/app/permission/privilege-elevation/index.vue'),
      },
    ],
  },
];

export default permission;
