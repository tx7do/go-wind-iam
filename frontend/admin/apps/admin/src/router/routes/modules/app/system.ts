import type { RouteRecordRaw } from 'vue-router';

import { BasicLayout } from '#/layouts';
import { $t } from '#/locales';

const AUTH = ['sys:platform_admin', 'sys:tenant_manager'];

/**
 * 系统设置域：菜单 / 登录策略 / 身份源 / 企业目录同步（SCIM）/ 周期任务 /
 * 事件钩子 / 风控策略。
 * 各领域组（组织人员、权限管理、租户、站内消息、日志审计、通知管理、开发者）
 * 已按家族模板拆为独立顶层模块（modules/app/*.ts）。
 */
const system: RouteRecordRaw[] = [
  {
    path: '/system',
    name: 'System',
    component: BasicLayout,
    redirect: '/system/menus',
    meta: {
      order: 2005,
      icon: 'lucide:settings',
      title: $t('menu.system.moduleName'),
    },
    children: [
      {
        path: '/system/menus',
        name: 'MenuManagement',
        meta: {
          order: 1,
          icon: 'lucide:square-menu',
          title: $t('menu.system.menu'),
          authority: ['sys:platform_admin'],
        },
        component: () => import('#/views/app/system/menu/index.vue'),
      },
      {
        path: '/system/login-policies',
        name: 'LoginPolicyManagement',
        meta: {
          order: 2,
          icon: 'lucide:shield-x',
          title: $t('menu.system.loginPolicy'),
          authority: ['sys:platform_admin'],
        },
        component: () => import('#/views/app/system/login_policy/index.vue'),
      },
      {
        path: '/system/identity-providers',
        name: 'IdentityProviderManagement',
        meta: {
          order: 3,
          icon: 'lucide:key-round',
          title: $t('menu.system.identityProvider'),
          authority: AUTH,
        },
        component: () =>
          import('#/views/app/system/identity_provider/index.vue'),
      },
      {
        path: '/system/scim',
        name: 'ScimManagement',
        redirect: '/system/scim/tokens',
        meta: {
          order: 4,
          icon: 'lucide:scan-line',
          title: $t('menu.system.scim'),
          authority: AUTH,
        },
        children: [
          {
            path: '/system/scim/tokens',
            name: 'ScimTokenManagement',
            meta: {
              order: 1,
              icon: 'lucide:key-square',
              title: $t('menu.system.scimToken'),
              authority: AUTH,
            },
            component: () => import('#/views/app/system/scim/index.vue'),
          },
          {
            path: '/system/scim/provision-targets',
            name: 'ScimProvisionTargetManagement',
            meta: {
              order: 2,
              icon: 'lucide:send',
              title: $t('menu.system.scimProvisionTarget'),
              authority: AUTH,
            },
            component: () =>
              import('#/views/app/system/scim/provision-targets.vue'),
          },
          {
            path: '/system/scim/directory-sync',
            name: 'DirectorySyncManagement',
            meta: {
              order: 3,
              icon: 'lucide:refresh-cw',
              title: $t('menu.system.directorySync'),
              authority: AUTH,
            },
            component: () =>
              import('#/views/app/system/scim/directory-sync.vue'),
          },
        ],
      },
      {
        path: '/system/periodic-tasks',
        name: 'PeriodicTaskManagement',
        meta: {
          order: 5,
          icon: 'lucide:timer',
          title: $t('menu.system.periodicTask'),
          authority: ['sys:platform_admin'],
        },
        component: () => import('#/views/app/system/periodic-task/index.vue'),
      },
      {
        // 事件钩子（Hook/Action 扩展点）：配置 + 运行时可观测
        path: '/system/hooks',
        name: 'HookObservability',
        meta: {
          order: 6,
          icon: 'lucide:webhook',
          title: $t('menu.system.hook'),
          authority: AUTH,
        },
        component: () => import('#/views/app/system/hook/index.vue'),
      },
      {
        // 自适应风控策略：观察模式 / 租户例外 / 风控事件
        path: '/system/risk-policy',
        name: 'RiskPolicyManagement',
        meta: {
          order: 7,
          icon: 'lucide:shield-alert',
          title: $t('menu.system.riskPolicy'),
          authority: AUTH,
        },
        component: () => import('#/views/app/system/risk/index.vue'),
      },
      {
        // 在线会话监控：全量在线会话 + 强制下线（平台管理员专属）
        path: '/system/sessions',
        name: 'SessionMonitor',
        meta: {
          order: 8,
          icon: 'lucide:monitor-check',
          title: $t('menu.system.sessions'),
          authority: ['sys:platform_admin'],
        },
        component: () => import('#/views/app/system/session_monitor/index.vue'),
      },
      {
        // 密码策略：复杂度规则（覆盖创建/修改/重置全部密码写入路径）
        path: '/system/password-policy',
        name: 'PasswordPolicyManagement',
        meta: {
          order: 9,
          icon: 'lucide:lock-keyhole',
          title: $t('menu.system.passwordPolicy'),
          authority: ['sys:platform_admin'],
        },
        component: () => import('#/views/app/system/password_policy/index.vue'),
      },
      {
        // 监控告警：指标阈值规则 + 实时评估（越限发站内信）
        path: '/system/monitor-alert',
        name: 'MonitorAlertManagement',
        meta: {
          order: 10,
          icon: 'lucide:activity', // 避免与通知管理域 bell-ring 撞图标
          title: $t('menu.system.monitorAlert'),
          authority: ['sys:platform_admin'],
        },
        component: () => import('#/views/app/system/monitor_alert/index.vue'),
      },
      {
        // 回收站：软删行集中查询 / 恢复 / 彻底删除
        path: '/system/recycle-bin',
        name: 'RecycleBinManagement',
        meta: {
          order: 11,
          icon: 'lucide:trash-2',
          title: $t('menu.system.recycleBin'),
          authority: ['sys:platform_admin'],
        },
        component: () => import('#/views/app/system/recycle_bin/index.vue'),
      },
      {
        // Scoped 管理 API 令牌：at_ 前缀 Bearer，scope 圈定可访问 API
        path: '/system/api-tokens',
        name: 'ApiTokenManagement',
        meta: {
          order: 12,
          icon: 'lucide:token', // 避免与身份源管理 key-round 撞图标
          title: $t('menu.system.apiToken'),
          authority: ['sys:platform_admin'],
        },
        component: () => import('#/views/app/system/api_token/index.vue'),
      },
    ],
  },
];

export default system;
