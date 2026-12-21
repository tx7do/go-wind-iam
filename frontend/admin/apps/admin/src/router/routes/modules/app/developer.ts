import type { RouteRecordRaw } from 'vue-router';

import { BasicLayout } from '#/layouts';
import { $t } from '#/locales';

const AUTH = ['sys:platform_admin', 'sys:tenant_manager'];

/** 开发者域：API 管理 / 数据字典 / 任务调度 / 语言管理。任务调度沿用家族惯例对租户管理员开放。 */
const developer: RouteRecordRaw[] = [
  {
    path: '/developer',
    name: 'Developer',
    component: BasicLayout,
    redirect: '/developer/apis',
    meta: {
      order: 2007,
      icon: 'lucide:terminal',
      title: $t('menu.developer.moduleName'),
      keepAlive: true,
      authority: AUTH,
    },
    children: [
      {
        path: 'apis',
        name: 'APIManagement',
        meta: {
          order: 1,
          icon: 'lucide:route',
          title: $t('menu.developer.api'),
          authority: ['sys:platform_admin'],
        },
        component: () => import('#/views/app/system/api/index.vue'),
      },
      {
        path: 'dict',
        name: 'DictManagement',
        meta: {
          order: 2,
          icon: 'lucide:library-big',
          title: $t('menu.developer.dict'),
          authority: ['sys:platform_admin'],
        },
        component: () => import('#/views/app/system/dict/index.vue'),
      },
      {
        path: 'tasks',
        name: 'TaskManagement',
        meta: {
          order: 3,
          icon: 'lucide:list-todo',
          title: $t('menu.developer.task'),
          authority: AUTH,
        },
        component: () => import('#/views/app/system/task/index.vue'),
      },
      {
        path: 'languages',
        name: 'LanguageManagement',
        meta: {
          order: 4,
          icon: 'lucide:globe',
          title: $t('menu.developer.language'),
          authority: ['sys:platform_admin'],
        },
        component: () => import('#/views/app/system/language/index.vue'),
      },
    ],
  },
];

export default developer;
