import type { RouteRecordRaw } from 'vue-router';

import { BasicLayout } from '#/layouts';
import { $t } from '#/locales';

/**
 * 应用管理域：OIDC 接入应用（client 注册表）的管理面。
 * client_id 由服务端按应用名派生签发，client_secret 仅签发/重置时明文返回一次。
 */
const application: RouteRecordRaw[] = [
  {
    path: '/application',
    name: 'ApplicationManagement',
    component: BasicLayout,
    redirect: '/application/applications',
    meta: {
      order: 1999,
      icon: 'lucide:app-window',
      title: $t('menu.application.moduleName'),
      authority: ['sys:platform_admin'],
    },
    children: [
      {
        path: 'applications',
        name: 'ApplicationList',
        meta: {
          order: 1,
          icon: 'lucide:blocks', // 避免与租户列表 list 撞图标
          title: $t('menu.application.applications'),
          authority: ['sys:platform_admin'],
        },
        component: () => import('#/views/app/application/index.vue'),
      },
    ],
  },
];

export default application;
