import type { RouteRecordRaw } from 'vue-router';

import { BasicLayout } from '#/layouts';
import { $t } from '#/locales';

/**
 * 个人中心：两步验证（TOTP）等自助安全设置。
 * 完整的个人资料页在 /profile（隐藏路由，头像下拉进入，见 modules/user.ts）。
 */
const userProfile: RouteRecordRaw[] = [
  {
    component: BasicLayout,
    meta: {
      icon: 'lucide:user-round-cog',
      title: $t('menu.profile.moduleName'),
      order: 850,
    },
    name: 'UserProfile',
    path: '/user-profile',
    children: [
      {
        component: () => import('#/views/app/user-profile/index.vue'),
        meta: {
          icon: 'lucide:user-round-cog',
          title: $t('menu.profile.profileMfa'),
        },
        name: 'UserProfileIndex',
        path: '',
      },
    ],
  },
];

export default userProfile;
