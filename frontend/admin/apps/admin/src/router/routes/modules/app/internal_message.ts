import type { RouteRecordRaw } from 'vue-router';

import { BasicLayout } from '#/layouts';
import { $t } from '#/locales';

const AUTH = ['sys:platform_admin', 'sys:tenant_manager'];

/** 站内消息域：消息管理 / 消息分类 / 收件箱（隐藏菜单，入口在顶栏铃铛）。 */
const internal_message: RouteRecordRaw[] = [
  {
    path: '/internal-message',
    name: 'InternalMessageManagement',
    component: BasicLayout,
    redirect: '/internal-message/messages',
    meta: {
      order: 2003,
      icon: 'lucide:mails', // 避免与通知管理域 mail 撞图标
      title: $t('menu.internalMessage.moduleName'),
      keepAlive: true,
      authority: AUTH,
    },
    children: [
      {
        path: 'messages',
        name: 'InternalMessageList',
        meta: {
          order: 1,
          icon: 'lucide:message-circle-more',
          title: $t('menu.internalMessage.internalMessage'),
          authority: AUTH,
        },
        component: () =>
          import('#/views/app/internal_message/message/index.vue'),
      },
      {
        path: 'categories',
        name: 'InternalMessageCategoryManagement',
        meta: {
          order: 2,
          icon: 'lucide:calendar-check',
          title: $t('menu.internalMessage.internalMessageCategory'),
          authority: ['sys:platform_admin'],
        },
        component: () =>
          import('#/views/app/internal_message/category/index.vue'),
      },
      {
        // 收件箱不在侧边菜单展示（hideInMenu），入口为顶栏通知「查看所有消息」
        path: 'inbox',
        name: 'InternalMessageInbox',
        meta: {
          order: 3,
          icon: 'lucide:inbox',
          title: $t('menu.internalMessage.inbox'),
          hideInMenu: true,
          authority: AUTH,
        },
        component: () => import('#/views/app/internal_message/inbox/index.vue'),
      },
    ],
  },
];

export default internal_message;
