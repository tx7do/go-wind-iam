<script lang="ts" setup>
import type { AuthorizedApp } from '#/api';

import { h, onMounted, ref } from 'vue';

import { createIconifyIcon, LucideTrash2 } from '@vben/icons';
import { $t } from '@vben/locales';

import { message, Modal, Tag } from 'ant-design-vue';

import { fetchMyAuthorizedApps, revokeMyAuthorizedApp } from '#/api';

const LuAppWindow = createIconifyIcon('lucide:app-window');
const LuShieldOff = createIconifyIcon('lucide:shield-off');

/**
 * 我的授权应用：本人对第三方应用的授权同意列表，支持撤销
 * （撤销后下次该应用再发起授权会重新询问）。
 */
const apps = ref<AuthorizedApp[]>([]);
const loading = ref(false);

async function load() {
  loading.value = true;
  try {
    apps.value = await fetchMyAuthorizedApps();
  } catch (error: any) {
    console.error('[authorized-apps] load failed', error);
  } finally {
    loading.value = false;
  }
}

function handleRevoke(app: AuthorizedApp) {
  Modal.confirm({
    title: $t('page.authorizedApps.revokeConfirm', {
      name: app.appName || app.clientId || '',
    }),
    okText: $t('page.authorizedApps.revoke'),
    okButtonProps: { danger: true },
    onOk: async () => {
      try {
        await revokeMyAuthorizedApp(app.clientId ?? '');
        message.success(
          $t('page.authorizedApps.revokeSuccess', {
            name: app.appName || app.clientId || '',
          }),
        );
        await load();
      } catch (error: any) {
        console.error('[authorized-apps] revoke failed', error);
      }
    },
  });
}

function formatTime(value?: string) {
  if (!value) return '-';
  const d = new Date(value);
  return Number.isNaN(d.getTime())
    ? value
    : d.toLocaleString('sv-SE').replace('T', ' ');
}

onMounted(load);
</script>

<template>
  <div class="p-4">
    <div
      v-if="!loading && apps.length === 0"
      class="text-muted-foreground py-10 text-center text-sm"
    >
      {{ $t('page.authorizedApps.empty') }}
    </div>

    <div class="flex flex-col gap-3">
      <div
        v-for="app in apps"
        :key="app.clientId"
        class="border-border flex items-center gap-3 rounded-lg border p-3"
      >
        <img
          v-if="app.logoUrl"
          :src="app.logoUrl"
          alt=""
          class="size-9 rounded"
        />
        <LuAppWindow v-else class="text-muted-foreground size-9" />
        <div class="min-w-0 flex-1">
          <div class="truncate font-medium">
            {{ app.appName || app.clientId }}
          </div>
          <div class="text-muted-foreground truncate text-xs">
            <span class="font-mono">{{ app.clientId }}</span>
          </div>
          <div class="mt-1 flex flex-wrap items-center gap-1">
            <Tag
              v-for="sc in (app.scope || '').split(' ').filter(Boolean)"
              :key="sc"
              color="blue"
              class="mb-0"
            >
              {{ sc }}
            </Tag>
          </div>
        </div>
        <div class="text-muted-foreground text-xs">
          {{ $t('page.authorizedApps.grantedAt') }}:
          {{ formatTime(app.grantedAt) }}
        </div>
        <a-button
          :icon="h(LucideTrash2)"
          danger
          size="small"
          @click="handleRevoke(app)"
        >
          {{ $t('page.authorizedApps.revoke') }}
        </a-button>
      </div>
    </div>

    <div class="text-muted-foreground mt-3 flex items-center gap-1 text-xs">
      <LuShieldOff class="size-3.5" />
      {{ $t('page.authorizedApps.hint') }}
    </div>
  </div>
</template>
