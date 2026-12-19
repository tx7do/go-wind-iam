<script lang="ts" setup>
import { computed, ref } from 'vue';

import { useVbenDrawer } from '@vben/common-ui';
import { $t } from '@vben/locales';

import { notification } from 'ant-design-vue';

import { useVbenForm } from '#/adapter/form';
import { useCreatePrivilegeElevation } from '#/api';
import { useFormCloseGuard } from '#/composables/use-form-close-guard';

const { mutateAsync: createElevation } = useCreatePrivilegeElevation();

const data = ref();

const getTitle = computed(() =>
  $t('ui.modal.create', {
    moduleName: $t('page.privilegeElevation.moduleName'),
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
      fieldName: 'userId',
      label: $t('page.privilegeElevation.userId'),
      componentProps: { min: 0, precision: 0, class: 'w-full' },
      rules: 'required',
    },
    {
      component: 'InputNumber',
      fieldName: 'roleId',
      label: $t('page.privilegeElevation.roleId'),
      componentProps: { min: 0, precision: 0, class: 'w-full' },
      rules: 'required',
    },
    {
      component: 'InputNumber',
      fieldName: 'durationMinutes',
      label: $t('page.privilegeElevation.durationMinutes'),
      componentProps: { min: 1, max: 1440, precision: 0, class: 'w-full' },
    },
    {
      component: 'Textarea',
      fieldName: 'reason',
      label: $t('page.privilegeElevation.reason'),
      componentProps: { placeholder: $t('ui.placeholder.input'), rows: 2 },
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
      await createElevation({
        data: {
          userId: String(values.userId),
          roleId: String(values.roleId),
          durationMinutes: values.durationMinutes,
          reason: values.reason,
        } as any,
      });
      notification.success({ message: $t('ui.notification.create_success') });
      closeGuard.markClean();
    } catch {
      notification.error({ message: $t('ui.notification.create_failed') });
    } finally {
      drawerApi.close();
      setLoading(false);
    }
  },

  async onOpenChange(isOpen: boolean) {
    if (isOpen) {
      data.value = drawerApi.getData<Record<string, any>>();
      await baseFormApi.resetForm();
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
