import type { RouteRecordRaw } from 'vue-router';

import { BasicLayout } from '#/layouts';
import { $t } from '#/locales';

/** 租户管理域：租户列表（平台管理员专属）。 */
const tenant: RouteRecordRaw[] = [
  {
    path: '/tenant',
    name: 'TenantManagement',
    component: BasicLayout,
    redirect: '/tenant/tenants',
    meta: {
      order: 2000,
      icon: 'lucide:building-2',
      title: $t('menu.tenant.moduleName'),
      authority: ['sys:platform_admin'],
    },
    children: [
      {
        path: 'tenants',
        name: 'TenantList',
        meta: {
          order: 1,
          icon: 'lucide:list',
          title: $t('menu.tenant.member'),
          authority: ['sys:platform_admin'],
        },
        component: () => import('#/views/app/tenant/tenant/index.vue'),
      },
    ],
  },
];

export default tenant;
