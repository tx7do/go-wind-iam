import type { Router } from 'vue-router';

import { DEFAULT_HOME_PATH, LOGIN_PATH } from '@vben/constants';
import { preferences } from '@vben/preferences';
import { useAccessStore, useUserStore } from '@vben/stores';
import { startProgress, stopProgress } from '@vben/utils';

import { fetchAllDictEntries } from '#/api';
import { accessRoutes, coreRouteNames } from '#/router/routes';
import { useAuthStore } from '#/stores';

import { generateAccess } from './access';

/**
 * 通用守卫配置
 * @param router
 */
/**
 * 强制 MFA 注册引导：登录响应命中 mfa_enrollment_required（强制策略命中且未
 * 绑定因子）时，除登录页/绑定页/登出外的所有路由重定向到绑定页，直至注册完成。
 */
export function isMfaEnrollmentPending(): boolean {
  return sessionStorage.getItem('iam-mfa-enroll-required') === '1';
}

export function clearMfaEnrollmentPending() {
  sessionStorage.removeItem('iam-mfa-enroll-required');
}

/** 强制改密引导标志（登录响应 must_change_password → 登录成功回写）。 */
export function isMustChangePasswordPending(): boolean {
  return sessionStorage.getItem('iam-must-change-password') === '1';
}

export function clearMustChangePasswordPending() {
  sessionStorage.removeItem('iam-must-change-password');
}

const ENROLLMENT_ALLOW = ['/user-profile', '/auth/logout', '/auth/login'];

function setupMfaEnrollmentGuard(router: Router) {
  router.beforeEach((to) => {
    // 强制改密优先级最高：改密是账号安全底线（管理员重置后必须先改）
    if (isMustChangePasswordPending()) {
      if (ENROLLMENT_ALLOW.some((p) => to.path.startsWith(p))) {
        return true;
      }
      return { path: '/user-profile', query: { mustChangePassword: '1' } };
    }
    if (isMfaEnrollmentPending()) {
      if (ENROLLMENT_ALLOW.some((p) => to.path.startsWith(p))) {
        return true;
      }
      return { path: '/user-profile', query: { mfaEnroll: '1' } };
    }
    return true;
  });
}

function setupCommonGuard(router: Router) {
  // 记录已经加载的页面
  const loadedPaths = new Set<string>();

  router.beforeEach((to) => {
    to.meta.loaded = loadedPaths.has(to.path);

    // 页面加载进度条
    if (!to.meta.loaded && preferences.transition.progress) {
      startProgress();
    }
    return true;
  });

  router.afterEach((to) => {
    // 记录页面是否加载,如果已经加载，后续的页面切换动画等效果不在重复执行

    loadedPaths.add(to.path);

    // 关闭页面加载进度条
    if (preferences.transition.progress) {
      stopProgress();
    }
  });
}

/**
 * 权限访问守卫配置
 * @param router
 */
function setupAccessGuard(router: Router) {
  router.beforeEach(async (to, from) => {
    const accessStore = useAccessStore();
    const userStore = useUserStore();
    const authStore = useAuthStore();

    // 基本路由，这些路由不需要进入权限拦截
    if (coreRouteNames.includes(to.name as string)) {
      if (to.path === LOGIN_PATH && accessStore.accessToken) {
        return decodeURIComponent(
          (to.query?.redirect as string) ||
            userStore.userInfo?.homePath ||
            DEFAULT_HOME_PATH,
        );
      }
      return true;
    }

    // accessToken 检查
    if (!accessStore.accessToken) {
      // 明确声明忽略权限访问权限，则可以访问
      if (to.meta.ignoreAccess) {
        return true;
      }

      // 没有访问权限，跳转登录页面
      if (to.fullPath !== LOGIN_PATH) {
        return {
          path: LOGIN_PATH,
          // 如不需要，直接删除 query
          query:
            to.fullPath === DEFAULT_HOME_PATH
              ? {}
              : { redirect: encodeURIComponent(to.fullPath) },
          // 携带当前跳转的页面，登录后重新跳转该页面
          replace: true,
        };
      }
      return to;
    }

    // 是否已经生成过动态路由
    if (accessStore.isAccessChecked) {
      return true;
    }

    // 生成路由表
    // 当前登录用户拥有的角色标识列表

    const userPermissionCodes = await authStore.getUserPermissionCodes();
    if (!userPermissionCodes) {
      return false;
    }

    // 预先加载字典数据，部分页面可能会用到字典数据，如果没有预先加载，可能会导致页面闪烁
    await fetchAllDictEntries();

    // 生成菜单和路由
    const { accessibleMenus, accessibleRoutes } = await generateAccess({
      roles: userPermissionCodes,
      router,
      // 则会在菜单中显示，但是访问会被重定向到403
      routes: accessRoutes,
    });

    // 保存菜单信息和路由信息
    accessStore.setAccessMenus(accessibleMenus);
    accessStore.setAccessRoutes(accessibleRoutes);
    accessStore.setIsAccessChecked(true);

    const redirectPath = (from.query.redirect ??
      (to.path === DEFAULT_HOME_PATH
        ? userStore.userInfo?.homePath || DEFAULT_HOME_PATH
        : to.fullPath)) as string;

    return {
      ...router.resolve(decodeURIComponent(redirectPath)),
      replace: true,
    };
  });
}

/**
 * 项目守卫配置
 * @param router
 */
function createRouterGuard(router: Router) {
  /** 通用 */
  setupMfaEnrollmentGuard(router);
  setupCommonGuard(router);
  /** 权限访问 */
  setupAccessGuard(router);
}

export { createRouterGuard };
