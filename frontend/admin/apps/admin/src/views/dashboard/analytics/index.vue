<script lang="ts" setup>
import { computed } from 'vue';

import { useUserStore } from '@vben/stores';

import { Card, Col, Row } from 'ant-design-vue';

import { Page } from '@vben/common-ui';

defineOptions({ name: 'IamDashboard' });

const userStore = useUserStore();

const greeting = computed(() => {
  const hour = new Date().getHours();
  if (hour < 6) return '夜深了';
  if (hour < 12) return '早上好';
  if (hour < 18) return '下午好';
  return '晚上好';
});

const username = computed(
  () =>
    (userStore.userInfo as undefined | { username?: string; realname?: string })
      ?.username ?? '',
);

const quickLinks = [
  { icon: '🌐', text: '接入应用管理', path: '/applications' },
  { icon: '👥', text: '用户管理', path: '/users' },
  { icon: '🔑', text: '角色与权限', path: '/roles' },
  { icon: '🏢', text: '租户管理', path: '/tenants' },
];

const capabilities = [
  {
    title: 'OIDC 单点登录',
    desc: '授权码 + PKCE，第三方系统 Discovery 零适配接入',
  },
  { title: 'RBAC 鉴权', desc: '角色/权限 + 策略热更新，(path,method) 级控制' },
  { title: 'TOTP 两步验证', desc: '验证器 App 动态码，±1 窗口抗时钟漂移' },
  { title: '全量审计', desc: '登录/操作/权限/数据访问四类审计日志' },
];
</script>

<template>
  <Page title="概览">
    <Row :gutter="16" class="mb-4">
      <Col :span="24">
        <Card>
          <div class="text-lg font-medium">
            {{ greeting }}{{ username ? `，${username}` : '' }}
          </div>
          <div class="text-muted-foreground mt-1 text-sm">
            欢迎使用 GoWind IAM 统一认证中心管理控制台
          </div>
        </Card>
      </Col>
    </Row>

    <Row :gutter="16" class="mb-4">
      <Col v-for="c in capabilities" :key="c.title" :md="6" :xs="12">
        <Card class="mb-2">
          <div class="font-medium">{{ c.title }}</div>
          <div class="text-muted-foreground mt-1 text-xs">{{ c.desc }}</div>
        </Card>
      </Col>
    </Row>

    <Card title="快捷入口">
      <div class="flex flex-wrap gap-3">
        <div
          v-for="link in quickLinks"
          :key="link.path"
          class="hover:bg-primary/5 cursor-pointer rounded border px-4 py-3 transition"
          @click="$router.push(link.path)"
        >
          <span class="mr-2">{{ link.icon }}</span>
          <span>{{ link.text }}</span>
        </div>
      </div>
    </Card>
  </Page>
</template>
