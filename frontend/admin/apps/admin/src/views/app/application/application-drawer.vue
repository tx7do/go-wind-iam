<script lang="ts" setup>
import type { applicationservicev1_Application as Application } from '#/generated/api/admin/service/v1';

import { computed, reactive, ref } from 'vue';

import { useVbenDrawer } from '@vben/common-ui';

import { message, notification } from 'ant-design-vue';

import {
  APPLICATION_GRANT_TYPES,
  APPLICATION_SCOPES,
  useCreateApplication,
  useUpdateApplication,
} from '#/api';
import { $t } from '#/locales';
import { makeUpdateMask } from '#/transport/rest';

/**
 * 注册/编辑接入应用：
 * - client_id 由服务端按应用名派生签发（创建表单不收 clientId，编辑态只读展示）；
 * - client_secret 明文仅创建响应返回一次——弹窗放父级（本组件随抽屉卸载会连带销毁
 *   弹窗），通过 secretIssued 事件把明文交给父级展示；
 * - 更新按表单变化字段生成 updateMask（clientId 契约上签发后不可改，不进掩码）。
 * 关闭后由父级 onOpenChange 统一 reload 列表。
 */
const emit = defineEmits<{
  secretIssued: [secret: string];
}>();

const { mutateAsync: createApplication } = useCreateApplication();
const { mutateAsync: updateApplication } = useUpdateApplication();

const createMode = ref(true);
const editingId = ref<string>();
const editingRow = ref<Application>();

const form = reactive({
  name: '',
  description: '',
  redirectUris: [] as string[],
  grantTypes: ['authorization_code', 'refresh_token'] as string[],
  scopes: ['openid'] as string[],
  backchannelLogoutUri: '',
  customClaimsJson: '' as string,
  samlConfigJson: '' as string,
  status: 'ON',
  remark: '',
});

/** 是否 SAML SP 应用（授权类型含 saml 标记时展示 SAML 配置段） */
const isSamlApp = computed(() => form.grantTypes.includes('saml'));

// JSON 占位串放 script（模板里字符串字面量 v-bind 会撞 vue/no-useless-v-bind
// 与 vue/html-quotes 的双规则夹击）
const customClaimsPlaceholder = '{ "dept": "platform", "tier": 3 }';
const samlConfigPlaceholder =
  '{ "spEntityId": "demo-sp", "acsUrl": "https://app.example.com/saml/acs" }';

const title = computed(() =>
  createMode.value
    ? $t('page.application.create')
    : $t('page.application.edit'),
);

// 下拉项右侧的中文说明：已知值走词条，自定义输入值（tags 模式）留空
function grantTypeDesc(value: string): string {
  const key = `page.application.grantTypeDesc.${value}`;
  return $t(key) === key ? '' : $t(key);
}

function scopeDesc(value: string): string {
  const key = `page.application.scopeDesc.${value}`;
  return $t(key) === key ? '' : $t(key);
}

// ============ 集成信息（编辑态）：按部署 Issuer 推导 OIDC 端点，方便复制到对端配置 ============
const ISSUER_STORE_KEY = 'application-issuer-base';

const issuerBase = ref(localStorage.getItem(ISSUER_STORE_KEY) ?? '');

const issuerEndpoints = computed(() => {
  const base = issuerBase.value.trim().replace(/\/+$/, '');
  return [
    {
      key: 'discovery',
      path: '/.well-known/openid-configuration',
    },
    { key: 'jwks', path: '/jwks.json' },
    { key: 'authorize', path: '/oauth2/v2/authorize' },
    { key: 'token', path: '/oauth2/v2/token' },
    { key: 'userinfo', path: '/userinfo' },
  ].map(({ key, path }) => ({
    key,
    path,
    url: base ? `${base}${path}` : path,
  }));
});

function onIssuerInput(value: any) {
  issuerBase.value = String(value ?? '');
  localStorage.setItem(ISSUER_STORE_KEY, issuerBase.value);
}

async function copyText(text: string) {
  try {
    await navigator.clipboard.writeText(text);
    message.success($t('page.application.secretCopied'));
  } catch {
    message.error($t('ui.notification.operation_failed'));
  }
}

const [Drawer, drawerApi] = useVbenDrawer({
  onConfirm: () => handleSave(),
  onOpenChange(isOpen: boolean) {
    if (isOpen) {
      const data = drawerApi.getData<{ create: boolean; row?: Application }>();
      createMode.value = data?.create ?? true;
      editingRow.value = data?.row;
      editingId.value = data?.row?.id;
      const r = data?.row;
      Object.assign(form, {
        name: r?.name ?? '',
        description: r?.description ?? '',
        redirectUris: [...(r?.redirectUris ?? [])],
        grantTypes:
          r && data?.create === false
            ? [...(r.grantTypes ?? [])]
            : ['authorization_code', 'refresh_token'],
        scopes:
          r && data?.create === false ? [...(r.scopes ?? [])] : ['openid'],
        backchannelLogoutUri: r?.backchannelLogoutUri ?? '',
        customClaimsJson: r?.customClaimsJson ?? '',
        samlConfigJson: r?.samlConfigJson ?? '',
        status: r?.status ?? 'ON',
        remark: r?.remark ?? '',
      });
    }
  },
});

function validate(): boolean {
  if (!form.name.trim()) {
    message.error($t('page.application.requiredName'));
    return false;
  }
  if (form.redirectUris.filter((u) => u.trim()).length === 0) {
    message.error($t('page.application.requiredRedirect'));
    return false;
  }
  if (form.grantTypes.length === 0) {
    message.error($t('page.application.requiredGrantTypes'));
    return false;
  }
  const cc = form.customClaimsJson.trim();
  if (cc) {
    try {
      const parsed = JSON.parse(cc);
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw new Error('not an object');
      }
    } catch {
      message.error($t('page.application.invalidClaimsJson'));
      return false;
    }
  }
  if (isSamlApp.value) {
    // SAML SP 配置：spEntityId 与 acsUrl 必填，格式校验
    const sc = form.samlConfigJson.trim();
    if (!sc) {
      message.error($t('page.application.samlRequired'));
      return false;
    }
    try {
      const parsed = JSON.parse(sc);
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw new Error('not an object');
      }
      if (!parsed.spEntityId || !parsed.acsUrl) {
        throw new Error('missing fields');
      }
    } catch {
      message.error($t('page.application.samlInvalid'));
      return false;
    }
  }
  return true;
}

async function handleSave() {
  if (!validate()) return;

  const data: Application = {
    name: form.name.trim(),
    description: form.description,
    redirectUris: form.redirectUris.filter((u) => u.trim()),
    grantTypes: form.grantTypes,
    scopes: form.scopes,
    backchannelLogoutUri: form.backchannelLogoutUri,
    customClaimsJson: form.customClaimsJson.trim() || undefined,
    samlConfigJson: isSamlApp.value
      ? form.samlConfigJson.trim() || undefined
      : undefined,
    status: form.status,
    remark: form.remark,
  };

  try {
    if (createMode.value) {
      const resp = await createApplication({ data });
      notification.success({ message: $t('page.application.createSuccess') });
      drawerApi.close();
      if (resp.clientSecret) {
        // 明文交给父级的 SecretOnceModal 展示（本组件随抽屉卸载）
        emit('secretIssued', resp.clientSecret);
      }
    } else if (editingId.value) {
      // clientId 契约上签发后不可改：不进 updateMask
      await updateApplication({
        id: editingId.value,
        data,
        updateMask: makeUpdateMask([
          'name',
          'description',
          'redirectUris',
          'grantTypes',
          'scopes',
          'backchannelLogoutUri',
          'customClaimsJson',
          'samlConfigJson',
          'status',
          'remark',
        ]),
      });
      notification.success({ message: $t('page.application.updateSuccess') });
      drawerApi.close();
    }
  } catch (error: any) {
    console.error('[application] save failed', error);
    message.error(error?.message || $t('page.application.saveFailed'));
  }
}
</script>

<template>
  <Drawer :title="title" class="w-[560px]">
    <div class="flex flex-col gap-2 p-2">
      <a-form layout="vertical">
        <a-form-item :label="$t('page.application.name')" required>
          <a-input
            v-model:value="form.name"
            :maxlength="100"
            :placeholder="$t('ui.placeholder.input')"
          />
        </a-form-item>

        <a-form-item
          v-if="!createMode"
          :label="$t('page.application.clientId')"
        >
          <code
            class="border-border bg-background-deep block select-all rounded border px-2 py-1 font-mono text-xs"
          >
            {{ editingRow?.clientId || '-' }}
          </code>
          <div class="text-muted-foreground mt-1 text-xs">
            {{ $t('page.application.clientIdImmutable') }}
          </div>
        </a-form-item>

        <a-form-item
          :help="$t('page.application.redirectUrisHint')"
          :label="$t('page.application.redirectUris')"
          required
        >
          <a-select
            v-model:value="form.redirectUris"
            :open="false"
            mode="tags"
            :token-separators="[',', ' ', '\n']"
          />
        </a-form-item>

        <a-form-item
          :help="$t('page.application.grantTypesHint')"
          :label="$t('page.application.grantTypes')"
          required
        >
          <!-- OAuth grant type 是协议字面量：值/已选 Tag 保持原样（与 Discovery、
               token 请求报文、规范文档对齐），中文说明只在下拉项右侧辅助理解 -->
          <a-select
            v-model:value="form.grantTypes"
            mode="multiple"
            :options="
              APPLICATION_GRANT_TYPES.map((v) => ({ label: v, value: v }))
            "
            :placeholder="$t('ui.placeholder.select')"
          >
            <template #option="{ value }">
              <div class="flex items-baseline justify-between gap-3">
                <span class="font-mono text-xs">{{ value }}</span>
                <span class="text-muted-foreground text-xs">
                  {{ grantTypeDesc(value) }}
                </span>
              </div>
            </template>
          </a-select>
        </a-form-item>

        <a-form-item
          :help="$t('page.application.scopesHint')"
          :label="$t('page.application.scopes')"
        >
          <a-select
            v-model:value="form.scopes"
            mode="tags"
            :options="APPLICATION_SCOPES.map((v) => ({ label: v, value: v }))"
            :placeholder="$t('ui.placeholder.select')"
          >
            <template #option="{ value }">
              <div class="flex items-baseline justify-between gap-3">
                <span class="font-mono text-xs">{{ value }}</span>
                <span class="text-muted-foreground text-xs">
                  {{ scopeDesc(value) }}
                </span>
              </div>
            </template>
          </a-select>
        </a-form-item>

        <a-form-item
          :help="$t('page.application.backchannelLogoutUriHint')"
          :label="$t('page.application.backchannelLogoutUri')"
        >
          <a-input
            v-model:value="form.backchannelLogoutUri"
            :placeholder="$t('ui.placeholder.input')"
          />
        </a-form-item>

        <a-form-item
          :help="$t('page.application.customClaimsHint')"
          :label="$t('page.application.customClaims')"
        >
          <a-textarea
            v-model:value="form.customClaimsJson"
            :placeholder="customClaimsPlaceholder"
            :rows="3"
          />
        </a-form-item>

        <!-- SAML SP 配置：授权类型勾选 saml 标记时出现（本系统作为 IdP 对该 SP 签发断言） -->
        <a-form-item
          v-if="isSamlApp"
          :help="$t('page.application.samlHint')"
          :label="$t('page.application.samlConfig')"
        >
          <a-textarea
            v-model:value="form.samlConfigJson"
            :placeholder="samlConfigPlaceholder"
            :rows="4"
          />
          <div
            v-if="!createMode && issuerBase.trim()"
            class="text-muted-foreground mt-1 text-xs"
          >
            IdP 元数据:
            <code class="font-mono">
              {{ issuerBase.trim().replace(/\/+$/, '') }}/saml/v2/metadata
            </code>
          </div>
        </a-form-item>

        <a-form-item :label="$t('ui.table.status')">
          <a-switch
            checked-children="ON"
            un-checked-children="OFF"
            :checked="form.status === 'ON'"
            @change="(v: any) => (form.status = v ? 'ON' : 'OFF')"
          />
        </a-form-item>

        <a-form-item :label="$t('page.application.remark')">
          <a-textarea v-model:value="form.remark" :rows="2" />
        </a-form-item>
      </a-form>

      <!-- 集成信息（编辑态）：按部署 Issuer 推导 OIDC 端点，复制进对端系统配置 -->
      <a-card v-if="!createMode" class="border-border mt-2" size="small">
        <template #title>
          {{ $t('page.application.integration.title') }}
        </template>
        <div class="flex flex-col gap-2">
          <a-form layout="vertical" class="mb-1">
            <a-form-item
              :help="$t('page.application.integration.issuerHint')"
              :label="$t('page.application.integration.issuer')"
            >
              <a-input
                :value="issuerBase"
                :placeholder="
                  $t('page.application.integration.issuerPlaceholder')
                "
                @change="(e: any) => onIssuerInput(e.target.value)"
              />
            </a-form-item>
          </a-form>
          <div
            v-for="ep in issuerEndpoints"
            :key="ep.key"
            class="border-border bg-background-deep flex items-center gap-2 rounded border px-2 py-1.5"
          >
            <span class="text-muted-foreground w-24 shrink-0 text-xs">
              {{ $t(`page.application.integration.${ep.key}`) }}
            </span>
            <code class="min-w-0 flex-1 truncate font-mono text-xs">
              {{ ep.url }}
            </code>
            <a-button size="small" type="text" @click="copyText(ep.url)">
              {{ $t('page.application.secretCopy') }}
            </a-button>
          </div>
        </div>
      </a-card>
    </div>
  </Drawer>
</template>
