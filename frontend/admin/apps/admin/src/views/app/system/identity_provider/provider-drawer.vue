<script lang="ts" setup>
import type { IdentityProvider } from '#/generated/api/admin/service/v1';

import { computed, reactive, watch } from 'vue';

import {
  Button,
  Drawer,
  Form,
  FormItem,
  Input,
  InputNumber,
  Select,
  Switch,
  Textarea,
} from 'ant-design-vue';

import { $t } from '#/locales';

const props = defineProps<{
  editing: IdentityProvider | null;
  open: boolean;
}>();

const emit = defineEmits<{
  submitted: [
    payload: {
      config: string;
      displayName: string;
      emailDomains: string[];
      emailDomainsText: string;
      enabled: boolean;
      iconUrl: string;
      name: string;
      sortOrder: number;
      type: string;
    },
  ];
  'update:open': [value: boolean];
}>();

/** 常见身份源预设：一键填 name/display_name/类型/端点配置/字段映射。 */
const providerPresets = [
  {
    key: 'github',
    label: 'GitHub',
    type: 'oauth2',
    displayName: 'GitHub',
    config: {
      authorizeUrl: 'https://github.com/login/oauth/authorize',
      tokenUrl: 'https://github.com/login/oauth/access_token',
      userInfoUrl: 'https://api.github.com/user',
      clientId: '',
      clientSecret: '',
      scopes: ['read:user', 'user:email'],
      idField: 'id',
      emailField: 'email',
      nameField: 'login',
      avatarField: 'avatar_url',
    },
  },
  {
    key: 'google',
    label: 'Google',
    type: 'oidc',
    displayName: 'Google',
    config: {
      issuer: 'https://accounts.google.com',
      clientId: '',
      clientSecret: '',
      scopes: ['openid', 'profile', 'email'],
    },
  },
  {
    key: 'gitee',
    label: 'Gitee',
    type: 'oauth2',
    displayName: 'Gitee',
    config: {
      authorizeUrl: 'https://gitee.com/oauth/authorize',
      tokenUrl: 'https://gitee.com/oauth/token',
      userInfoUrl: 'https://gitee.com/api/v5/user',
      clientId: '',
      clientSecret: '',
      scopes: ['user_info'],
      idField: 'id',
      emailField: 'email',
      nameField: 'login',
      avatarField: 'avatar_url',
    },
  },
  {
    key: 'casdoor',
    label: 'Casdoor',
    type: 'oidc',
    displayName: 'Casdoor',
    config: {
      issuer: 'https://your-casdoor.example.com',
      clientId: '',
      clientSecret: '',
      scopes: ['openid', 'profile', 'email'],
    },
  },
  {
    key: 'keycloak',
    label: 'Keycloak',
    type: 'oidc',
    displayName: 'Keycloak',
    config: {
      issuer: 'https://keycloak.example.com/realms/your-realm',
      clientId: '',
      clientSecret: '',
      scopes: ['openid', 'profile', 'email'],
    },
  },
  {
    key: 'entra',
    label: 'Microsoft Entra ID',
    type: 'oidc',
    displayName: 'Microsoft Entra ID',
    config: {
      issuer: 'https://login.microsoftonline.com/<tenant-id>/v2.0',
      clientId: '',
      clientSecret: '',
      scopes: ['openid', 'profile', 'email'],
    },
  },
];

/** OIDC / OAuth2 配置模板（按类型切换提示）。 */
const configTemplates: Record<string, string> = {
  oauth2: JSON.stringify(
    {
      authorizeUrl: 'https://github.com/login/oauth/authorize',
      tokenUrl: 'https://github.com/login/oauth/access_token',
      userInfoUrl: 'https://api.github.com/user',
      clientId: '',
      clientSecret: '',
      scopes: ['read:user', 'user:email'],
      idField: 'id',
      emailField: 'email',
      nameField: 'login',
      avatarField: 'avatar_url',
    },
    null,
    2,
  ),
  oidc: JSON.stringify(
    {
      issuer: 'https://accounts.google.com',
      clientId: '',
      clientSecret: '',
      scopes: ['openid', 'profile', 'email'],
    },
    null,
    2,
  ),
  ldap: JSON.stringify(
    {
      connector: 'ldap',
      url: 'ldap://127.0.0.1:1389',
      bind_dn: 'cn=svc,dc=example,dc=com',
      bind_password: 'secret',
      base_dn: 'dc=example,dc=com',
      user_filter: '(objectClass=person)',
      group_filter: '(objectClass=groupOfNames)',
      start_tls: false,
      insecure_skip_verify: false,
      timeout_seconds: 10,
    },
    null,
    2,
  ),
  saml: JSON.stringify(
    {
      metadataUrl: 'https://idp.example.com/metadata',
      entityId: 'https://sp.example.com/metadata',
      acsUrl: 'http://localhost:5600/admin/v1/federation/callback/{name}',
      nameIdFormat: 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress',
      emailAttribute: 'email',
      nameAttribute: 'displayName',
    },
    null,
    2,
  ),
};

const formState = reactive({
  config: '',
  displayName: '',
  emailDomainsText: '',
  enabled: true,
  iconUrl: '',
  name: '',
  sortOrder: 0,
  type: 'oauth2',
});

/** 预设选择：填充类型/展示名/端点配置（clientId/secret 留空待填）。 */
function onPresetChange(key: string) {
  const preset = providerPresets.find((it) => it.key === key);
  if (!preset || isEdit.value) return;
  formState.type = preset.type;
  formState.displayName = preset.displayName;
  formState.config = JSON.stringify(preset.config, null, 2);
}

/** 文本框 → 数组（逗号/空白分隔） */
function parseDomains(text: string): string[] {
  return text
    .split(/[\s,，;；]+/)
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
}

const isEdit = computed(() => Boolean(props.editing?.id));

watch(
  () => props.open,
  (open) => {
    if (!open) return;
    const e = props.editing;
    formState.name = e?.name ?? '';
    formState.type = e?.type ?? 'oauth2';
    formState.displayName = e?.displayName ?? '';
    formState.iconUrl = e?.iconUrl ?? '';
    formState.sortOrder = e?.sortOrder ?? 0;
    formState.enabled = e?.enabled ?? true;
    formState.emailDomainsText = (e?.emailDomains ?? []).join(', ');
    formState.config = e?.config ?? configTemplates[formState.type] ?? '';
  },
);

function onTypeChange() {
  if (!isEdit.value) {
    formState.config = configTemplates[formState.type] ?? '';
  }
}

function onClose() {
  emit('update:open', false);
}

function onOk() {
  emit('submitted', {
    ...formState,
    emailDomains: parseDomains(formState.emailDomainsText),
  });
}
</script>

<template>
  <Drawer
    :open="open"
    :title="
      isEdit
        ? $t('page.identityProvider.edit')
        : $t('page.identityProvider.create')
    "
    width="620"
    @close="onClose"
  >
    <Form layout="vertical">
      <FormItem :label="$t('page.identityProvider.nameHelp')" required>
        <Input
          v-model:value="formState.name"
          :disabled="isEdit"
          :placeholder="$t('page.identityProvider.namePlaceholder')"
        />
      </FormItem>
      <FormItem v-if="!isEdit" :label="$t('page.identityProvider.preset')">
        <Select
          :options="providerPresets.map((it) => ({ label: it.label, value: it.key }))"
          allow-clear
          :placeholder="$t('page.identityProvider.presetPlaceholder')"
          @change="(v: any) => onPresetChange(String(v))"
        />
      </FormItem>
      <FormItem :label="$t('page.identityProvider.type')" required>
        <Select
          v-model:value="formState.type"
          :disabled="isEdit"
          :options="[
            { label: $t('page.identityProvider.typeOauth2'), value: 'oauth2' },
            { label: $t('page.identityProvider.typeOidc'), value: 'oidc' },
            { label: $t('page.identityProvider.typeSaml'), value: 'saml' },
            { label: $t('page.identityProvider.typeLdap'), value: 'ldap' },
          ]"
          @change="onTypeChange"
        />
      </FormItem>
      <FormItem :label="$t('page.identityProvider.displayName')" required>
        <Input
          v-model:value="formState.displayName"
          :placeholder="$t('page.identityProvider.displayNamePlaceholder')"
        />
      </FormItem>
      <FormItem :label="$t('page.identityProvider.iconUrl')">
        <Input v-model:value="formState.iconUrl" placeholder="https://..." />
      </FormItem>
      <FormItem :label="$t('page.identityProvider.sortOrder')">
        <InputNumber v-model:value="formState.sortOrder" class="w-full" />
      </FormItem>
      <FormItem :label="$t('page.identityProvider.enabled')">
        <Switch v-model:checked="formState.enabled" />
      </FormItem>
      <FormItem
        :help="$t('page.identityProvider.emailDomainsHelp')"
        :label="$t('page.identityProvider.emailDomains')"
      >
        <Textarea
          v-model:value="formState.emailDomainsText"
          :auto-size="{ minRows: 1, maxRows: 4 }"
          :placeholder="$t('page.identityProvider.emailDomainsPlaceholder')"
        />
      </FormItem>
      <FormItem :label="$t('page.identityProvider.config')" required>
        <Textarea
          v-model:value="formState.config"
          :auto-size="{ maxRows: 20, minRows: 8 }"
          class="font-mono"
        />
      </FormItem>
    </Form>
    <template #footer>
      <Button @click="onClose">{{ $t('ui.button.cancel') }}</Button>
      <Button class="ml-2" type="primary" @click="onOk">
        {{ $t('ui.button.ok') }}
      </Button>
    </template>
  </Drawer>
</template>
