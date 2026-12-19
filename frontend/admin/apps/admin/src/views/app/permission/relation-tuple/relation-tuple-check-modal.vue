<script lang="ts" setup>
import { ref } from 'vue';

import { useVbenDrawer } from '@vben/common-ui';
import { $t } from '@vben/locales';

import { notification } from 'ant-design-vue';

import { useVbenForm } from '#/adapter/form';
import { useCheckRelationTuple } from '#/api';

const { mutateAsync: checkTuple } = useCheckRelationTuple();

const result = ref<boolean | null>(null);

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

const [Drawer, drawerApi] = useVbenDrawer({
  onCancel() {
    drawerApi.close();
  },
  async onConfirm() {
    const validate = await baseFormApi.validate();
    if (!validate.valid) {
      return;
    }
    const values = await baseFormApi.getValues();
    try {
      const resp = await checkTuple({
        user: values.user,
        relation: values.relation,
        object: values.object,
      });
      result.value = resp.allowed ?? false;
    } catch {
      notification.error({ message: $t('page.relationTuple.checkFailed') });
    }
  },
  onOpenChange(isOpen: boolean) {
    if (isOpen) {
      result.value = null;
      baseFormApi.resetForm();
    }
  },
});
</script>

<template>
  <Drawer :title="$t('page.relationTuple.check')">
    <BaseForm />
    <div v-if="result !== null" class="mt-4 text-base">
      {{
        $t('page.relationTuple.checkResult', {
          allowed: result ? 'true' : 'false',
        })
      }}
    </div>
  </Drawer>
</template>
