<script lang="ts" setup>
/**
 * 创建 API 令牌抽屉：名称 + scope 集合（API path 模式，逗号/换行分隔，
 * 支持精确 path、/前缀/* 与 *）+ 可选过期时间。明文只在创建响应里返回一次。
 */
import { computed, ref } from 'vue';

import { useVbenDrawer } from '@vben/common-ui';
import { $t } from '@vben/locales';

import { Input, notification } from 'ant-design-vue';

import { useVbenForm } from '#/adapter/form';
import { useCreateApiToken } from '#/api';

const emit = defineEmits<{
  created: [payload: { name: string; token: string }];
}>();

const { mutateAsync: createToken } = useCreateApiToken();

const createdResult = ref<{ name: string; token: string } | undefined>();

async function copyToken() {
  if (!createdResult.value) return;
  try {
    await navigator.clipboard.writeText(createdResult.value.token);
    notification.success({ message: $t('page.apiToken.copied') });
  } catch {
    notification.error({ message: $t('page.apiToken.copyFailed') });
  }
}

const getTitle = computed(() => $t('page.apiToken.create'));

const [BaseForm, baseFormApi] = useVbenForm({
  showDefaultActions: false,
  commonConfig: {
    componentProps: {
      class: 'w-full',
    },
  },
  schema: [
    {
      component: 'Input',
      fieldName: 'name',
      label: $t('page.apiToken.name'),
      rules: 'required',
      componentProps: {
        placeholder: $t('page.apiToken.namePlaceholder'),
        maxlength: 128,
        allowClear: true,
      },
    },
    {
      component: 'Textarea',
      fieldName: 'scopesText',
      label: $t('page.apiToken.scopes'),
      rules: 'required',
      componentProps: {
        placeholder: $t('page.apiToken.scopesPlaceholder'),
        autosize: { minRows: 4 },
      },
    },
    {
      component: 'DatePicker',
      fieldName: 'expiresAt',
      label: $t('page.apiToken.expiresAt'),
      componentProps: {
        class: 'w-full',
        showTime: true,
        valueFormat: 'YYYY-MM-DDTHH:mm:ssZ',
        placeholder: $t('page.apiToken.expiresAtPlaceholder'),
      },
    },
  ],
});

const [Drawer, drawerApi] = useVbenDrawer({
  onCancel() {
    drawerApi.close();
  },

  async onConfirm() {
    if (createdResult.value) {
      // 明文展示态：确认=关闭
      drawerApi.close();
      return;
    }
    const validate = await baseFormApi.validate();
    if (!validate.valid) {
      return;
    }
    setLoading(true);
    const values = await baseFormApi.getValues();
    const scopes = String(values.scopesText || '')
      .split(/[\n,;]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    try {
      const resp = await createToken({
        expiresAt: (values.expiresAt as string) || undefined,
        name: String(values.name || '').trim(),
        scopes,
      });
      createdResult.value = {
        name: String(values.name || ''),
        token: resp?.token ?? '',
      };
      notification.success({ message: $t('ui.notification.create_success') });
      emit('created', createdResult.value);
      // 停留在抽屉：切换到明文展示态（一次性可见 + 复制），由用户主动关闭
      drawerApi.setState({ showConfirmButton: false });
    } catch {
      notification.error({ message: $t('ui.notification.create_failed') });
    } finally {
      setLoading(false);
    }
  },

  async onOpenChange(isOpen: boolean) {
    if (isOpen) {
      createdResult.value = undefined;
      drawerApi.setState({ showConfirmButton: true });
      await baseFormApi.resetForm();
      await baseFormApi.setValues({});
    }
  },
});

function setLoading(loading: boolean) {
  drawerApi.setState({ confirmLoading: loading });
}
</script>

<template>
  <Drawer :title="getTitle">
    <div v-if="createdResult" class="flex flex-col gap-3 py-2">
      <p class="text-destructive text-sm">
        {{ $t('page.apiToken.plaintextWarning', { name: createdResult.name }) }}
      </p>
      <Input.TextArea :value="createdResult.token" :rows="3" readonly />
      <div class="flex justify-end gap-2">
        <a-button type="primary" @click="copyToken">
          {{ $t('page.apiToken.copy') }}
        </a-button>
      </div>
      <p class="text-muted-foreground text-xs">
        {{ $t('page.apiToken.plaintextUsage') }}
      </p>
    </div>
    <BaseForm v-else />
  </Drawer>
</template>
