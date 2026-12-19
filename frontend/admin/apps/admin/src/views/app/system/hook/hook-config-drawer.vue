<script lang="ts" setup>
import { computed, ref } from 'vue';

import { useVbenDrawer } from '@vben/common-ui';
import { $t } from '@vben/locales';

import { notification } from 'ant-design-vue';

import { useVbenForm } from '#/adapter/form';
import { createHookConfig, type HookConfig, updateHookConfig } from '#/api';
import { useFormCloseGuard } from '#/composables/use-form-close-guard';

const data = ref<{ create?: boolean; row?: HookConfig }>();

const getTitle = computed(() =>
  data.value?.create
    ? $t('ui.modal.create', { moduleName: $t('page.hook.configModuleName') })
    : $t('ui.modal.update', {
        moduleName: $t('page.hook.configModuleName'),
      }),
);

// 事件类型下拉（与 pkg/hook 的 AllEventTypes 对齐）
const eventOptions = [
  'user.created',
  'user.updated',
  'user.deleted',
  'login.succeeded',
  'login.failed',
  'logout',
  'role.assigned',
  'role.unassigned',
  'dynamic_group.reconciled',
  'elevation.requested',
  'elevation.approved',
  'elevation.revoked',
  'elevation.expired',
].map((e) => ({ label: e, value: e }));

const [BaseForm, baseFormApi] = useVbenForm({
  showDefaultActions: false,
  commonConfig: {
    componentProps: { class: 'w-full' },
  },
  schema: [
    {
      component: 'Input',
      fieldName: 'name',
      label: $t('page.hook.configName'),
      componentProps: {
        placeholder: $t('page.hook.configNamePlaceholder'),
        allowClear: true,
        disabled: false,
      },
      rules: 'required',
    },
    {
      component: 'Select',
      fieldName: 'event',
      label: $t('page.hook.eventType'),
      componentProps: {
        options: eventOptions,
        placeholder: $t('page.hook.eventTypePlaceholder'),
        allowClear: true,
      },
    },
    {
      component: 'Input',
      fieldName: 'url',
      label: $t('page.hook.configUrl'),
      componentProps: {
        placeholder: $t('page.hook.configUrlPlaceholder'),
        allowClear: true,
      },
      rules: 'required',
    },
    {
      component: 'Input',
      fieldName: 'secret',
      label: $t('page.hook.configSecret'),
      componentProps: {
        placeholder: $t('page.hook.configSecretPlaceholder'),
        allowClear: true,
      },
    },
    {
      component: 'InputNumber',
      fieldName: 'timeoutMs',
      label: $t('page.hook.configTimeout'),
      componentProps: { min: 0, precision: 0, class: 'w-full' },
    },
  ],
});

const closeGuard = useFormCloseGuard(baseFormApi);

const [Drawer, drawerApi] = useVbenDrawer({
  onBeforeClose: () => closeGuard.onBeforeClose(),
  onCancel() {
    drawerApi.close();
  },

  async onConfirm() {
    const validate = await baseFormApi.validate();
    if (!validate.valid) {
      return;
    }

    setLoading(true);
    const values = await baseFormApi.getValues();
    const cfg: HookConfig = {
      name: values.name,
      event: values.event ?? '',
      url: values.url,
      secret: values.secret ?? '',
      headers: {},
      timeoutMs: values.timeoutMs ?? 0,
    };

    try {
      await (data.value?.create
        ? createHookConfig(cfg)
        : updateHookConfig(data.value?.row?.name ?? String(cfg.name), cfg));
      notification.success({
        message: data.value?.create
          ? $t('ui.notification.create_success')
          : $t('ui.notification.update_success'),
      });
      closeGuard.markClean();
    } catch {
      notification.error({
        message: data.value?.create
          ? $t('ui.notification.create_failed')
          : $t('ui.notification.update_failed'),
      });
    } finally {
      drawerApi.close();
      setLoading(false);
    }
  },

  async onOpenChange(isOpen: boolean) {
    if (isOpen) {
      data.value = drawerApi.getData<{ create?: boolean; row?: HookConfig }>();
      await (data.value?.row
        ? baseFormApi.setValues({
            name: data.value.row.name,
            event: data.value.row.event ?? undefined,
            url: data.value.row.url,
            secret: data.value.row.secret ?? '',
            timeoutMs: data.value.row.timeoutMs ?? 0,
          })
        : baseFormApi.setValues({
            name: '',
            event: undefined,
            url: '',
            secret: '',
            timeoutMs: 0,
          }));
      await closeGuard.syncBaseline();
      setLoading(false);
    }
  },
});

function setLoading(loading: boolean) {
  drawerApi.setState({ confirmLoading: loading });
}
</script>

<template>
  <Drawer :title="getTitle">
    <BaseForm />
  </Drawer>
</template>
