<script lang="ts" setup>
import type {
  DashboardLoginStats,
  DashboardResourceCounts,
  DashboardRiskEvents,
} from '#/api';
import type { auditservicev1_LoginAuditLog as LoginAuditLog } from '#/generated/api/admin/service/v1';

import type { Component } from 'vue';
import { computed, onMounted, ref } from 'vue';
import { useRouter } from 'vue-router';

import { Page } from '@vben/common-ui';
import { createIconifyIcon, LucideRefreshCw, LucideUsers } from '@vben/icons';
import { $t } from '@vben/locales';
import { useUserStore } from '@vben/stores';

import { Card, Col, Row, Skeleton, Tag } from 'ant-design-vue';
import dayjs from 'dayjs';

import {
  fetchDashboardLoginStats,
  fetchDashboardResourceCounts,
  fetchDashboardRiskEvents,
  getLoginAuditLogRiskLevelColor,
  getLoginAuditLogStatusColor,
  loginAuditLogRiskLevelToName,
  loginAuditLogStatusToName,
  riskReasonToText,
} from '#/api';

import AnalyticsStatus from './analytics-status.vue';
import AnalyticsTrends from './analytics-trends.vue';

defineOptions({ name: 'IamDashboard' });

// 路由图标字符串里已验证可用的 lucide 名称优先复用，其余图标按需创建
const LuLogIn = createIconifyIcon('lucide:log-in');
const LuActivity = createIconifyIcon('lucide:activity');
const LuShieldAlert = createIconifyIcon('lucide:shield-alert');
const LuArrowRight = createIconifyIcon('lucide:arrow-right');
const LuShieldUser = createIconifyIcon('lucide:shield-user');
const LuShieldEllipsis = createIconifyIcon('lucide:shield-ellipsis');
const LuBuilding2 = createIconifyIcon('lucide:building-2');
const LuAppWindow = createIconifyIcon('lucide:app-window');
const LuLayers = createIconifyIcon('lucide:layers');
const LuUsersRound = createIconifyIcon('lucide:users-round');
const LuUserLock = createIconifyIcon('lucide:user-lock');
const LuBellRing = createIconifyIcon('lucide:bell-ring');
const LuKeyRound = createIconifyIcon('lucide:key-round');
const LuMessageCircle = createIconifyIcon('lucide:message-circle-more');
const LuWebhook = createIconifyIcon('lucide:webhook');

type Tone = 'destructive' | 'primary' | 'success' | 'warning';

// 图标底色/前景色均由主题 CSS 变量计算，随亮暗主题自动变化
const TONE_STYLES: Record<Tone, { backgroundColor: string; color: string }> = {
  destructive: {
    backgroundColor: 'hsl(var(--destructive) / 0.12)',
    color: 'hsl(var(--destructive))',
  },
  primary: {
    backgroundColor: 'hsl(var(--primary) / 0.12)',
    color: 'hsl(var(--primary))',
  },
  success: {
    backgroundColor: 'hsl(var(--success) / 0.12)',
    color: 'hsl(var(--success))',
  },
  warning: {
    backgroundColor: 'hsl(var(--warning) / 0.12)',
    color: 'hsl(var(--warning))',
  },
};

const STATUS_DOT_COLORS: Record<string, string> = {
  failed: 'hsl(var(--destructive))',
  locked: 'hsl(var(--primary))',
  other: '#94A3B8',
  partial: 'hsl(var(--warning))',
  success: 'hsl(var(--success))',
};

interface KpiCard {
  icon: Component;
  key: string;
  label: string;
  progress: null | number;
  sub: string;
  tone: Tone;
  value: number | string;
}

interface QuickLink {
  desc: string;
  icon: Component;
  path: string;
  title: string;
  tone: Tone;
}

interface ResourceItem {
  icon: Component;
  key: string;
  label: string;
  path: string;
  tone: Tone;
  value: null | number;
}

interface StatusItem {
  count: number;
  dotColor: string;
  key: string;
  label: string;
  percent: number;
}

const router = useRouter();
const userStore = useUserStore();

const isPlatformAdmin = computed(() =>
  (userStore.userInfo?.roles ?? []).includes('platform:admin'),
);

const username = computed(
  () =>
    (userStore.userInfo as { realname?: string; username?: string } | undefined)
      ?.realname ||
    userStore.userInfo?.username ||
    '',
);

const greeting = computed(() => {
  const hour = new Date().getHours();
  if (hour < 6) return $t('page.dashboard.overview.greeting.night');
  if (hour < 12) return $t('page.dashboard.overview.greeting.morning');
  if (hour < 18) return $t('page.dashboard.overview.greeting.afternoon');
  return $t('page.dashboard.overview.greeting.evening');
});

const initialLoading = ref(true);
const refreshing = ref(false);
const updatedAt = ref('');
const loginError = ref(false);

const resources = ref<DashboardResourceCounts>({
  applications: null,
  dynamicGroups: null,
  orgUnits: null,
  permissions: null,
  roles: null,
  tenants: null,
  users: null,
});
const loginStats = ref<DashboardLoginStats | null>(null);
const riskEvents = ref<DashboardRiskEvents>({ items: [], total: 0 });

const hasLoginData = computed(() => (loginStats.value?.totalAttempts ?? 0) > 0);

const recentLogins = computed(() => loginStats.value?.recent ?? []);

function toneStyle(tone: Tone) {
  return TONE_STYLES[tone];
}

function go(path: string) {
  if (path) router.push(path);
}

function formatTime(value?: string) {
  if (!value) return '-';
  const parsed = dayjs(value);
  return parsed.isValid() ? parsed.format('MM-DD HH:mm:ss') : value;
}

function loginStatusColor(row: LoginAuditLog) {
  return row.status ? getLoginAuditLogStatusColor(row.status) : '#86909C';
}

function loginStatusName(row: LoginAuditLog) {
  return row.status ? loginAuditLogStatusToName(row.status) || '-' : '-';
}

function loginRiskColor(row: LoginAuditLog) {
  return row.riskLevel
    ? getLoginAuditLogRiskLevelColor(row.riskLevel)
    : '#86909C';
}

function loginRiskName(row: LoginAuditLog) {
  return row.riskLevel
    ? loginAuditLogRiskLevelToName(row.riskLevel) || '-'
    : '-';
}

function riskLevelTag(level?: string): { color: string; label: string } {
  switch (level) {
    case 'high': {
      return {
        color: 'red',
        label: $t('page.dashboard.overview.recentRisk.levelHigh'),
      };
    }
    case 'low': {
      return {
        color: 'green',
        label: $t('page.dashboard.overview.recentRisk.levelLow'),
      };
    }
    case 'medium': {
      return {
        color: 'orange',
        label: $t('page.dashboard.overview.recentRisk.levelMedium'),
      };
    }
    case 'none': {
      return {
        color: 'default',
        label: $t('page.dashboard.overview.recentRisk.levelNone'),
      };
    }
    default: {
      return { color: 'default', label: level || '-' };
    }
  }
}

const resourceItems = computed<ResourceItem[]>(() => {
  const counts = resources.value;
  const items: ResourceItem[] = [
    {
      icon: LucideUsers,
      key: 'users',
      label: $t('page.dashboard.overview.resource.users'),
      path: '/opm/users',
      tone: 'primary',
      value: counts.users,
    },
    {
      icon: LuShieldUser,
      key: 'roles',
      label: $t('page.dashboard.overview.resource.roles'),
      path: '/permission/roles',
      tone: 'success',
      value: counts.roles,
    },
  ];

  if (isPlatformAdmin.value) {
    items.push(
      {
        icon: LuShieldEllipsis,
        key: 'permissions',
        label: $t('page.dashboard.overview.resource.permissions'),
        path: '/permission/codes',
        tone: 'warning',
        value: counts.permissions,
      },
      {
        icon: LuBuilding2,
        key: 'tenants',
        label: $t('page.dashboard.overview.resource.tenants'),
        path: '/tenant/tenants',
        tone: 'primary',
        value: counts.tenants,
      },
      {
        icon: LuAppWindow,
        key: 'applications',
        label: $t('page.dashboard.overview.resource.applications'),
        path: '/application/applications',
        tone: 'success',
        value: counts.applications,
      },
      {
        icon: LuLayers,
        key: 'orgUnits',
        label: $t('page.dashboard.overview.resource.orgUnits'),
        path: '/opm/org-units',
        tone: 'destructive',
        value: counts.orgUnits,
      },
    );
  } else {
    items.push(
      {
        icon: LuLayers,
        key: 'orgUnits',
        label: $t('page.dashboard.overview.resource.orgUnits'),
        path: '/opm/org-units',
        tone: 'warning',
        value: counts.orgUnits,
      },
      {
        icon: LuUsersRound,
        key: 'dynamicGroups',
        label: $t('page.dashboard.overview.resource.dynamicGroups'),
        path: '/permission/dynamic-groups',
        tone: 'success',
        value: counts.dynamicGroups,
      },
    );
  }

  return items;
});

const kpiCards = computed<KpiCard[]>(() => {
  const stats = loginStats.value;
  const total = stats?.totalAttempts ?? 0;
  const rate =
    stats && total > 0 ? Math.round((stats.success / total) * 1000) / 10 : null;

  return [
    {
      icon: LuLogIn,
      key: 'todayLogin',
      label: $t('page.dashboard.overview.kpi.todayLogin'),
      progress: null,
      sub: $t('page.dashboard.overview.kpi.todayLoginSub', {
        failed: stats?.todayFailed ?? 0,
        success: stats?.todaySuccess ?? 0,
      }),
      tone: 'primary',
      value: stats ? stats.todayAttempts : '—',
    },
    {
      icon: LuActivity,
      key: 'successRate',
      label: $t('page.dashboard.overview.kpi.successRate'),
      progress: rate,
      sub: $t('page.dashboard.overview.kpi.successRateSub', { total }),
      tone: 'success',
      value: rate === null ? '—' : `${rate}%`,
    },
    {
      icon: LuShieldAlert,
      key: 'highRisk',
      label: $t('page.dashboard.overview.kpi.highRisk'),
      progress: null,
      sub: $t('page.dashboard.overview.kpi.highRiskSub', {
        medium: stats?.mediumRisk ?? 0,
      }),
      tone: 'destructive',
      value: stats ? stats.highRisk : '—',
    },
    {
      icon: LucideUsers,
      key: 'activeUsers',
      label: $t('page.dashboard.overview.kpi.activeUsers'),
      progress: null,
      sub: $t('page.dashboard.overview.kpi.activeUsersSub', {
        week: stats?.weekActiveUsers ?? 0,
      }),
      tone: 'warning',
      value: stats ? stats.todayActiveUsers : '—',
    },
  ];
});

const statusItems = computed<StatusItem[]>(() => {
  const stats = loginStats.value;
  const total = stats?.totalAttempts ?? 0;
  const definitions = [
    {
      count: stats?.success ?? 0,
      key: 'success',
      label: $t('page.dashboard.overview.chart.success'),
    },
    {
      count: stats?.failed ?? 0,
      key: 'failed',
      label: $t('page.dashboard.overview.chart.failed'),
    },
    {
      count: stats?.partial ?? 0,
      key: 'partial',
      label: $t('page.dashboard.overview.chart.partial'),
    },
    {
      count: stats?.locked ?? 0,
      key: 'locked',
      label: $t('page.dashboard.overview.chart.locked'),
    },
    {
      count: stats?.other ?? 0,
      key: 'other',
      label: $t('page.dashboard.overview.chart.other'),
    },
  ];

  return definitions
    .filter((item) => item.key !== 'other' || item.count > 0)
    .map((item) => ({
      ...item,
      dotColor: STATUS_DOT_COLORS[item.key] ?? '#94A3B8',
      percent: total > 0 ? Math.round((item.count / total) * 1000) / 10 : 0,
    }));
});

const riskItems = computed(() =>
  riskEvents.value.items.map((item) => ({
    ...item,
    tag: riskLevelTag(item.level),
  })),
);

const quickLinks = computed<QuickLink[]>(() => {
  const links: QuickLink[] = [
    {
      desc: $t('page.dashboard.overview.quickLinks.usersDesc'),
      icon: LucideUsers,
      path: '/opm/users',
      title: $t('page.dashboard.overview.quickLinks.users'),
      tone: 'primary',
    },
    {
      desc: $t('page.dashboard.overview.quickLinks.rolesDesc'),
      icon: LuShieldUser,
      path: '/permission/roles',
      title: $t('page.dashboard.overview.quickLinks.roles'),
      tone: 'success',
    },
    {
      desc: $t('page.dashboard.overview.quickLinks.loginAuditDesc'),
      icon: LuUserLock,
      path: '/log/login-audit-logs',
      title: $t('page.dashboard.overview.quickLinks.loginAudit'),
      tone: 'destructive',
    },
    {
      desc: $t('page.dashboard.overview.quickLinks.riskPolicyDesc'),
      icon: LuShieldAlert,
      path: '/system/risk-policy',
      title: $t('page.dashboard.overview.quickLinks.riskPolicy'),
      tone: 'warning',
    },
    {
      desc: $t('page.dashboard.overview.quickLinks.messagesDesc'),
      icon: LuMessageCircle,
      path: '/internal-message/messages',
      title: $t('page.dashboard.overview.quickLinks.messages'),
      tone: 'primary',
    },
    {
      desc: $t('page.dashboard.overview.quickLinks.hooksDesc'),
      icon: LuWebhook,
      path: '/system/hooks',
      title: $t('page.dashboard.overview.quickLinks.hooks'),
      tone: 'success',
    },
  ];

  if (isPlatformAdmin.value) {
    links.push(
      {
        desc: $t('page.dashboard.overview.quickLinks.notificationsDesc'),
        icon: LuBellRing,
        path: '/notification/channels',
        title: $t('page.dashboard.overview.quickLinks.notifications'),
        tone: 'warning',
      },
      {
        desc: $t('page.dashboard.overview.quickLinks.identityProvidersDesc'),
        icon: LuKeyRound,
        path: '/system/identity-providers',
        title: $t('page.dashboard.overview.quickLinks.identityProviders'),
        tone: 'primary',
      },
      {
        desc: $t('page.dashboard.overview.quickLinks.tenantsDesc'),
        icon: LuBuilding2,
        path: '/tenant/tenants',
        title: $t('page.dashboard.overview.quickLinks.tenants'),
        tone: 'success',
      },
    );
  }

  return links;
});

const resourceGridClass = computed(() =>
  resourceItems.value.length > 4 ? 'xl:grid-cols-6' : 'xl:grid-cols-4',
);

async function loadData(isRefresh = false) {
  if (isRefresh) refreshing.value = true;
  const [resourceResult, loginResult, riskResult] = await Promise.allSettled([
    fetchDashboardResourceCounts(isPlatformAdmin.value),
    fetchDashboardLoginStats(7),
    fetchDashboardRiskEvents(5),
  ]);

  if (resourceResult.status === 'fulfilled') {
    resources.value = resourceResult.value;
  }
  if (loginResult.status === 'fulfilled') {
    loginStats.value = loginResult.value;
    loginError.value = false;
  } else {
    console.error('[dashboard] load login stats failed', loginResult.reason);
    if (!loginStats.value) loginError.value = true;
  }
  if (riskResult.status === 'fulfilled') {
    riskEvents.value = riskResult.value;
  }

  updatedAt.value = dayjs().format('HH:mm:ss');
  initialLoading.value = false;
  refreshing.value = false;
}

onMounted(() => {
  loadData(false);
});
</script>

<template>
  <Page :title="$t('page.dashboard.overview.title')">
    <!-- 欢迎横幅 -->
    <Card class="mb-4">
      <div class="flex flex-wrap items-center justify-between gap-4">
        <div class="min-w-0">
          <div class="flex flex-wrap items-center gap-2 text-xl font-semibold">
            <span>{{ greeting }}</span>
            <span v-if="username" class="text-muted-foreground">
              · {{ username }}
            </span>
          </div>
          <div class="text-muted-foreground mt-1 text-sm">
            {{ $t('page.dashboard.overview.welcome') }}
          </div>
        </div>
        <div class="flex items-center gap-3">
          <span
            v-if="updatedAt"
            class="text-muted-foreground hidden text-xs sm:inline"
          >
            {{ $t('page.dashboard.overview.updatedAt', { time: updatedAt }) }}
          </span>
          <a-button :loading="refreshing" @click="loadData(true)">
            <template #icon>
              <LucideRefreshCw />
            </template>
            {{ $t('page.dashboard.overview.refresh') }}
          </a-button>
        </div>
      </div>
    </Card>

    <a-alert
      v-if="loginError"
      class="mb-4"
      show-icon
      type="warning"
      :message="$t('page.dashboard.overview.loadFailed')"
    />

    <!-- 资源概况 -->
    <Card class="mb-4">
      <div
        class="text-muted-foreground mb-3 text-xs font-medium uppercase tracking-wide"
      >
        {{ $t('page.dashboard.overview.resource.title') }}
      </div>
      <div
        class="grid grid-cols-2 gap-2 sm:grid-cols-3"
        :class="resourceGridClass"
      >
        <div
          v-for="item in resourceItems"
          :key="item.key"
          class="border-border flex items-center gap-3 rounded-lg border px-3 py-2.5 transition"
          :class="item.path ? 'hover:border-primary cursor-pointer' : ''"
          @click="go(item.path)"
        >
          <div
            class="flex size-9 shrink-0 items-center justify-center rounded-lg"
            :style="toneStyle(item.tone)"
          >
            <component :is="item.icon" class="size-[18px]" />
          </div>
          <div class="min-w-0">
            <div class="text-muted-foreground truncate text-xs">
              {{ item.label }}
            </div>
            <div
              v-if="initialLoading"
              class="bg-border mt-1.5 h-4 w-10 animate-pulse rounded"
            ></div>
            <div v-else class="mt-0.5 text-lg font-semibold leading-none">
              {{ item.value ?? '—' }}
            </div>
          </div>
        </div>
      </div>
    </Card>

    <!-- 核心指标 -->
    <Row :gutter="[16, 16]" class="mb-4">
      <Col v-for="card in kpiCards" :key="card.key" :sm="12" :xl="6" :xs="24">
        <Card class="h-full">
          <div class="flex items-start justify-between gap-3">
            <div class="min-w-0 flex-1">
              <div class="text-muted-foreground text-sm">{{ card.label }}</div>
              <div v-if="initialLoading" class="mt-3">
                <Skeleton active :paragraph="{ rows: 1 }" :title="false" />
              </div>
              <template v-else>
                <div class="mt-2 text-2xl font-semibold leading-none">
                  {{ card.value }}
                </div>
                <div
                  class="text-muted-foreground mt-2 truncate text-xs"
                  :title="card.sub"
                >
                  {{ card.sub }}
                </div>
                <div
                  v-if="card.progress !== null"
                  class="bg-border mt-3 h-1.5 w-full overflow-hidden rounded-full"
                >
                  <div
                    class="h-full rounded-full transition-all"
                    :style="{
                      width: `${card.progress}%`,
                      backgroundColor: 'hsl(var(--success))',
                    }"
                  ></div>
                </div>
              </template>
            </div>
            <div
              class="flex size-10 shrink-0 items-center justify-center rounded-lg"
              :style="toneStyle(card.tone)"
            >
              <component :is="card.icon" class="size-5" />
            </div>
          </div>
        </Card>
      </Col>
    </Row>

    <!-- 登录趋势与结果分布 -->
    <Row :gutter="[16, 16]" class="mb-4">
      <Col :xl="16" :xs="24">
        <Card class="h-full">
          <template #title>
            {{ $t('page.dashboard.overview.chart.loginTrend') }}
          </template>
          <template #extra>
            <span class="text-muted-foreground hidden text-xs sm:inline">
              {{ $t('page.dashboard.overview.chart.loginTrendDesc') }}
            </span>
          </template>
          <Skeleton
            v-if="initialLoading"
            active
            :paragraph="{ rows: 5 }"
            :title="false"
          />
          <AnalyticsTrends
            v-else-if="hasLoginData"
            :points="loginStats?.trend ?? []"
            height="280px"
          />
          <div v-else class="flex h-[280px] items-center justify-center">
            <a-empty
              :description="$t('page.dashboard.overview.chart.noData')"
            />
          </div>
        </Card>
      </Col>
      <Col :xl="8" :xs="24">
        <Card class="h-full">
          <template #title>
            {{ $t('page.dashboard.overview.chart.statusDist') }}
          </template>
          <template #extra>
            <span class="text-muted-foreground hidden text-xs sm:inline">
              {{ $t('page.dashboard.overview.chart.statusDistDesc') }}
            </span>
          </template>
          <Skeleton
            v-if="initialLoading"
            active
            :paragraph="{ rows: 5 }"
            :title="false"
          />
          <template v-else-if="hasLoginData">
            <AnalyticsStatus :items="statusItems" height="220px" />
            <div class="mt-2 flex flex-col gap-1.5">
              <div
                v-for="item in statusItems"
                :key="item.key"
                class="flex items-center justify-between text-xs"
              >
                <span class="flex items-center gap-2">
                  <span
                    class="inline-block size-2.5 rounded-full"
                    :style="{ backgroundColor: item.dotColor }"
                  ></span>
                  {{ item.label }}
                </span>
                <span class="text-muted-foreground tabular-nums">
                  {{ item.count }} · {{ item.percent }}%
                </span>
              </div>
            </div>
          </template>
          <div v-else class="flex h-[220px] items-center justify-center">
            <a-empty
              :description="$t('page.dashboard.overview.chart.noData')"
            />
          </div>
        </Card>
      </Col>
    </Row>

    <!-- 最近登录与风控事件 -->
    <Row :gutter="[16, 16]" class="mb-4">
      <Col :xl="15" :xs="24">
        <Card class="h-full">
          <template #title>
            {{ $t('page.dashboard.overview.recentLogin.title') }}
          </template>
          <template #extra>
            <a-button
              type="link"
              size="small"
              @click="go('/log/login-audit-logs')"
            >
              {{ $t('page.dashboard.overview.recentLogin.viewAll') }}
              <LuArrowRight class="ml-1 inline size-3.5" />
            </a-button>
          </template>
          <Skeleton
            v-if="initialLoading"
            active
            :paragraph="{ rows: 5 }"
            :title="false"
          />
          <div v-else-if="recentLogins.length === 0" class="py-6">
            <a-empty
              :description="$t('page.dashboard.overview.recentLogin.empty')"
            />
          </div>
          <div v-else class="overflow-x-auto">
            <table class="w-full min-w-[520px] text-left text-sm">
              <thead>
                <tr class="text-muted-foreground text-xs">
                  <th class="pb-2 pr-3 font-medium">
                    {{ $t('page.dashboard.overview.recentLogin.username') }}
                  </th>
                  <th class="pb-2 pr-3 font-medium">
                    {{ $t('page.dashboard.overview.recentLogin.ip') }}
                  </th>
                  <th class="pb-2 pr-3 font-medium">
                    {{ $t('page.dashboard.overview.recentLogin.status') }}
                  </th>
                  <th class="pb-2 pr-3 font-medium">
                    {{ $t('page.dashboard.overview.recentLogin.risk') }}
                  </th>
                  <th class="pb-2 font-medium">
                    {{ $t('page.dashboard.overview.recentLogin.time') }}
                  </th>
                </tr>
              </thead>
              <tbody>
                <tr
                  v-for="(row, index) in recentLogins"
                  :key="row.id ?? index"
                  class="border-border border-t"
                >
                  <td class="py-2.5 pr-3 font-medium">
                    {{ row.username || '-' }}
                  </td>
                  <td
                    class="text-muted-foreground py-2.5 pr-3 font-mono text-xs"
                  >
                    {{ row.ipAddress || '-' }}
                  </td>
                  <td class="py-2.5 pr-3">
                    <Tag :color="loginStatusColor(row)">
                      {{ loginStatusName(row) }}
                    </Tag>
                  </td>
                  <td class="py-2.5 pr-3">
                    <Tag :color="loginRiskColor(row)">
                      {{ loginRiskName(row) }}
                    </Tag>
                  </td>
                  <td
                    class="text-muted-foreground whitespace-nowrap py-2.5 text-xs"
                  >
                    {{ formatTime(row.createdAt) }}
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
        </Card>
      </Col>
      <Col :xl="9" :xs="24">
        <Card class="h-full">
          <template #title>
            {{ $t('page.dashboard.overview.recentRisk.title') }}
          </template>
          <template #extra>
            <a-button
              type="link"
              size="small"
              @click="go('/system/risk-policy')"
            >
              {{ $t('page.dashboard.overview.recentRisk.viewAll') }}
              <LuArrowRight class="ml-1 inline size-3.5" />
            </a-button>
          </template>
          <Skeleton
            v-if="initialLoading"
            active
            :paragraph="{ rows: 5 }"
            :title="false"
          />
          <div v-else-if="riskItems.length === 0" class="py-6">
            <a-empty
              :description="$t('page.dashboard.overview.recentRisk.empty')"
            />
          </div>
          <div v-else class="flex flex-col gap-3">
            <div
              v-for="ev in riskItems"
              :key="ev.id"
              class="border-border rounded-lg border p-3"
            >
              <div class="flex items-center justify-between gap-2">
                <div class="flex min-w-0 items-center gap-2">
                  <Tag :color="ev.tag.color">{{ ev.tag.label }}</Tag>
                  <span class="truncate text-sm font-medium">
                    {{ ev.username || '-' }}
                  </span>
                </div>
                <span class="text-muted-foreground shrink-0 text-xs">
                  {{ formatTime(ev.createdAt) }}
                </span>
              </div>
              <div class="text-muted-foreground mt-2 text-xs">
                <!-- 信号原文留 title 悬浮（审计对照原文） -->
                <span :title="ev.reason">
                  {{ riskReasonToText(ev.reason) || '-' }}
                </span>
                · IP {{ ev.ip || '-' }} ·
                {{
                  $t('page.dashboard.overview.recentRisk.score', {
                    score: ev.score ?? 0,
                  })
                }}
              </div>
              <div
                v-if="ev.deny || ev.requireMfa || ev.observeOnly"
                class="mt-2 flex flex-wrap gap-1"
              >
                <Tag v-if="ev.deny" color="red">
                  {{ $t('page.dashboard.overview.recentRisk.deny') }}
                </Tag>
                <Tag v-if="ev.requireMfa" color="orange">
                  {{ $t('page.dashboard.overview.recentRisk.requireMfa') }}
                </Tag>
                <Tag v-if="ev.observeOnly">
                  {{ $t('page.dashboard.overview.recentRisk.observeOnly') }}
                </Tag>
              </div>
            </div>
          </div>
        </Card>
      </Col>
    </Row>

    <!-- 快捷入口 -->
    <Card class="mb-4" :title="$t('page.dashboard.overview.quickLinks.title')">
      <div class="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-3">
        <div
          v-for="link in quickLinks"
          :key="link.path"
          class="border-border hover:border-primary flex cursor-pointer items-center gap-3 rounded-lg border p-3 transition"
          @click="go(link.path)"
        >
          <div
            class="flex size-9 shrink-0 items-center justify-center rounded-lg"
            :style="toneStyle(link.tone)"
          >
            <component :is="link.icon" class="size-[18px]" />
          </div>
          <div class="min-w-0">
            <div class="text-sm font-medium">{{ link.title }}</div>
            <div class="text-muted-foreground mt-0.5 truncate text-xs">
              {{ link.desc }}
            </div>
          </div>
        </div>
      </div>
    </Card>
  </Page>
</template>
