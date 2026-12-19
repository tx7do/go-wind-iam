<script lang="ts" setup>
import { computed, ref } from 'vue';

import { useVbenDrawer } from '@vben/common-ui';
import { $t } from '@vben/locales';

import { notification } from 'ant-design-vue';

import { useVbenForm } from '#/adapter/form';
import { useCreatePermissionPolicy, useUpdatePermissionPolicy } from '#/api';
import { useFormCloseGuard } from '#/composables/use-form-close-guard';

const { mutateAsync: createPolicy } = useCreatePermissionPolicy();
const { mutateAsync: updatePolicy } = useUpdatePermissionPolicy();

const data = ref();

const getTitle = computed(() =>
  data.value?.create
    ? $t('ui.modal.create', {
        moduleName: $t('page.permissionPolicy.moduleName'),
      })
    : $t('ui.modal.update', {
        moduleName: $t('page.permissionPolicy.moduleName'),
      }),
);

const [BaseForm, baseFormApi] = useVbenForm({
  showDefaultActions: false,
  commonConfig: {
    componentProps: { class: 'w-full' },
  },
  schema: [
    {
      component: 'InputNumber',
      fieldName: 'permissionId',
      label: $t('page.permissionPolicy.permissionId'),
      componentProps: { min: 0, precision: 0, class: 'w-full' },
      rules: 'required',
    },
    {
      component: 'Select',
      fieldName: 'policyEngine',
      label: $t('page.permissionPolicy.policyEngine'),
      componentProps: {
        options: [
          { label: 'CASBIN', value: 'CASBIN' },
          { label: 'OPA', value: 'OPA' },
          { label: 'CEL', value: 'CEL' },
          { label: 'SQL', value: 'SQL' },
        ],
        placeholder: $t('ui.placeholder.select'),
      },
      rules: 'required',
    },
    {
      component: 'Textarea',
      fieldName: 'definition',
      label: $t('page.permissionPolicy.definition'),
      componentProps: {
        placeholder: $t('page.permissionPolicy.definitionPlaceholder'),
        rows: 6,
      },
      rules: 'required',
    },
    {
      component: 'InputNumber',
      fieldName: 'evalOrder',
      label: $t('page.permissionPolicy.evalOrder'),
      componentProps: { min: 0, precision: 0, class: 'w-full' },
    },
    {
      component: 'InputNumber',
      fieldName: 'cacheTtl',
      label: $t('page.permissionPolicy.cacheTtl'),
      componentProps: { min: 0, precision: 0, class: 'w-full' },
    },
    {
      component: 'Select',
      fieldName: 'status',
      label: $t('page.permissionPolicy.status'),
      componentProps: {
        options: [
          { label: $t('page.permissionPolicy.on'), value: 'ON' },
          { label: $t('page.permissionPolicy.off'), value: 'OFF' },
        ],
        placeholder: $t('ui.placeholder.select'),
      },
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

    try {
      await (data.value?.create
        ? createPolicy(values)
        : updatePolicy({ id: data.value.row.id, values }));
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
      data.value = drawerApi.getData<Record<string, any>>();
      if (data.value.row !== undefined) {
        await baseFormApi.setValues(data.value.row);
      }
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
