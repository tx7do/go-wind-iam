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

const props = defineProps<{
  editing: IdentityProvider | null;
  open: boolean;
}>();

const emit = defineEmits<{
  submitted: [
    payload: {
      config: string;
      displayName: string;
      enabled: boolean;
      iconUrl: string;
      name: string;
      sortOrder: number;
      type: string;
    },
  ];
  'update:open': [value: boolean];
}>();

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
  enabled: true,
  iconUrl: '',
  name: '',
  sortOrder: 0,
  type: 'oauth2',
});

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
  emit('submitted', { ...formState });
}
</script>

<template>
  <Drawer
    :open="open"
    :title="isEdit ? '编辑身份源' : '新建身份源'"
    width="620"
    @close="onClose"
  >
    <Form layout="vertical">
      <FormItem label="标识名（登录入口唯一标识，创建后不可改）" required>
        <Input
          v-model:value="formState.name"
          :disabled="isEdit"
          placeholder="如 github / keycloak"
        />
      </FormItem>
      <FormItem label="类型" required>
        <Select
          v-model:value="formState.type"
          :disabled="isEdit"
          :options="[
            { label: 'OAuth2（社交登录）', value: 'oauth2' },
            { label: 'OIDC', value: 'oidc' },
            { label: 'SAML 2.0', value: 'saml' },
            { label: 'LDAP / AD（目录同步）', value: 'ldap' },
          ]"
          @change="onTypeChange"
        />
      </FormItem>
      <FormItem label="展示名" required>
        <Input v-model:value="formState.displayName" placeholder="如 GitHub" />
      </FormItem>
      <FormItem label="图标 URL">
        <Input v-model:value="formState.iconUrl" placeholder="https://..." />
      </FormItem>
      <FormItem label="排序">
        <InputNumber v-model:value="formState.sortOrder" class="w-full" />
      </FormItem>
      <FormItem label="启用">
        <Switch v-model:checked="formState.enabled" />
      </FormItem>
      <FormItem label="类型配置（JSON）" required>
        <Textarea
          v-model:value="formState.config"
          :auto-size="{ maxRows: 20, minRows: 8 }"
          class="font-mono"
        />
      </FormItem>
    </Form>
    <template #footer>
      <Button @click="onClose">取消</Button>
      <Button class="ml-2" type="primary" @click="onOk">确定</Button>
    </template>
  </Drawer>
</template>
