<script lang="ts" setup>
import { computed, ref } from 'vue';

import { useVbenDrawer } from '@vben/common-ui';
import { $t } from '@vben/locales';

import { notification } from 'ant-design-vue';

import { useVbenForm } from '#/adapter/form';
import { useCreateRelationTuple, useUpdateRelationTuple } from '#/api';
import { useFormCloseGuard } from '#/composables/use-form-close-guard';

const { mutateAsync: createTuple } = useCreateRelationTuple();
const { mutateAsync: updateTuple } = useUpdateRelationTuple();

const data = ref();

const getTitle = computed(() =>
  data.value?.create
    ? $t('ui.modal.create', { moduleName: $t('page.relationTuple.moduleName') })
    : $t('ui.modal.update', {
        moduleName: $t('page.relationTuple.moduleName'),
      }),
);

const [BaseForm, baseFormApi] = useVbenForm({
  showDefaultActions: false,
  commonConfig: {
    componentProps: { class: 'w-full' },
  },
  schema: [
    {
      component: 'Input',
      fieldName: 'user',
      label: $t('page.relationTuple.user'),
      componentProps: {
        placeholder: $t('page.relationTuple.userPlaceholder'),
        allowClear: true,
      },
      rules: 'required',
    },
    {
      component: 'Input',
      fieldName: 'relation',
      label: $t('page.relationTuple.relation'),
      componentProps: {
        placeholder: $t('page.relationTuple.relationPlaceholder'),
        allowClear: true,
      },
      rules: 'required',
    },
    {
      component: 'Input',
      fieldName: 'object',
      label: $t('page.relationTuple.object'),
      componentProps: {
        placeholder: $t('page.relationTuple.objectPlaceholder'),
        allowClear: true,
      },
      rules: 'required',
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
        ? createTuple(values)
        : updateTuple({ id: data.value.row.id, values }));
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
