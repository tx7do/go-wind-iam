<script lang="ts" setup>
import type { applicationservicev1_DebugFlowStep } from '#/api';
import type { applicationservicev1_Application as Application } from '#/generated/api/admin/service/v1';

import { ref } from 'vue';

import { useVbenDrawer } from '@vben/common-ui';
import { createIconifyIcon } from '@vben/icons';
import { $t } from '@vben/locales';

import { message } from 'ant-design-vue';

import { debugOidcFlowApi } from '#/api';

const LuPlay = createIconifyIcon('lucide:play');
const LuCheck = createIconifyIcon('lucide:check-circle-2');
const LuX = createIconifyIcon('lucide:x-circle');

/**
 * OIDC 集成调试抽屉：服务端模拟一次授权码流程（建码→兑令牌→userinfo→解 claims）。
 * 密钥明文仅本次请求使用（真实校验 hash）；令牌展示值已脱敏。
 */
const row = ref<Application | null>(null);
const running = ref(false);
const result = ref<{
  clientId?: string;
  redirectUri?: string;
  scope?: string;
  steps: applicationservicev1_DebugFlowStep[];
} | null>(null);

const form = ref({
  clientSecret: '',
  nonce: '',
  scope: '',
});

const [Drawer, drawerApi] = useVbenDrawer({
  onOpenChange(isOpen: boolean) {
    if (isOpen) {
      const data = drawerApi.getData<{ row: Application }>();
      row.value = data?.row ?? null;
      result.value = null;
      form.value = {
        clientSecret: '',
        nonce: '',
        scope: (data?.row?.scopes ?? []).join(' '),
      };
    }
  },
});

const stepNameKeys: Record<string, string> = {
  id_token_claims: 'page.application.debug.stepClaims',
  issue_code: 'page.application.debug.stepCode',
  token: 'page.application.debug.stepToken',
  userinfo: 'page.application.debug.stepUserinfo',
};

function stepName(step?: string) {
  const key = step ? stepNameKeys[step] : undefined;
  return key ? $t(key) : (step ?? '-');
}

async function run() {
  if (!row.value?.id) return;
  if (!form.value.clientSecret) {
    message.error($t('page.application.debug.secretRequired'));
    return;
  }
  running.value = true;
  result.value = null;
  try {
    const resp = await debugOidcFlowApi({
      clientSecret: form.value.clientSecret,
      id: row.value.id,
      nonce: form.value.nonce || undefined,
      scope: form.value.scope || undefined,
    });
    result.value = {
      clientId: resp.clientId,
      redirectUri: resp.redirectUri,
      scope: resp.scope,
      steps: resp.steps ?? [],
    };
    const allOk = (resp.steps ?? []).every((s) => s.ok);
    message[allOk ? 'success' : 'warning'](
      allOk
        ? $t('page.application.debug.allPassed')
        : $t('page.application.debug.someFailed'),
    );
  } catch (error: any) {
    console.error('[oidc-debug] run failed', error);
  } finally {
    running.value = false;
  }
}

function pretty(dataJson?: string) {
  if (!dataJson) return '';
  try {
    return JSON.stringify(JSON.parse(dataJson), null, 2);
  } catch {
    return dataJson;
  }
}

defineExpose({
  open(appRow: Application) {
    row.value = appRow ?? null;
    drawerApi.setData({ row: appRow });
    drawerApi.open();
  },
});
</script>

<template>
  <Drawer
    :confirm-button-text="$t('page.application.debug.run')"
    :confirm-loading="running"
    :cancel-button-text="$t('ui.button.close')"
    :title="$t('page.application.debug.title')"
    class="w-[640px]"
  >
    <div class="flex flex-col gap-3">
      <div class="text-muted-foreground text-xs">
        {{ $t('page.application.debug.hint') }}
      </div>

      <a-form layout="vertical">
        <a-form-item :label="$t('page.application.debug.clientSecret')" required>
          <a-input-password
            v-model:value="form.clientSecret"
            :placeholder="$t('page.application.debug.secretPlaceholder')"
          />
        </a-form-item>
        <div class="grid grid-cols-2 gap-x-4">
          <a-form-item label="scope">
            <a-input
              v-model:value="form.scope"
              :placeholder="$t('page.application.debug.scopePlaceholder')"
            />
          </a-form-item>
          <a-form-item label="nonce">
            <a-input
              v-model:value="form.nonce"
              :placeholder="$t('page.application.debug.noncePlaceholder')"
            />
          </a-form-item>
        </div>
      </a-form>

      <a-button
        :loading="running"
        block
        type="primary"
        @click="run"
      >
        <template #icon>
          <LuPlay />
        </template>
        {{ $t('page.application.debug.run') }}
      </a-button>

      <template v-if="result">
        <div class="text-muted-foreground text-xs">
          client_id=<span class="font-mono">{{ result.clientId }}</span>
          · redirect_uri=<span class="font-mono">{{ result.redirectUri }}</span>
          · scope=<span class="font-mono">{{ result.scope }}</span>
        </div>

        <a-timeline class="mt-1">
          <a-timeline-item
            v-for="step in result.steps"
            :key="step.step"
            :color="step.ok ? 'green' : 'red'"
          >
            <div class="flex items-center gap-2">
              <component :is="step.ok ? LuCheck : LuX" class="size-4" :class="step.ok ? 'text-success' : 'text-destructive'" />
              <span class="font-medium">{{ stepName(step.step) }}</span>
              <span class="text-muted-foreground text-xs">{{ step.latencyMs }}ms</span>
            </div>
            <div class="mt-1 text-xs">{{ step.summary }}</div>
            <pre
              v-if="step.dataJson"
              class="bg-accent mt-2 max-h-64 overflow-auto rounded p-2 text-xs"
            ><code>{{ pretty(step.dataJson) }}</code></pre>
          </a-timeline-item>
        </a-timeline>
      </template>
    </div>
  </Drawer>
</template>
