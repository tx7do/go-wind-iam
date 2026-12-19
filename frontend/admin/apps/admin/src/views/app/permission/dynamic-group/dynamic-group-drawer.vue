<script lang="ts" setup>
import { computed, ref } from 'vue';

import { useVbenDrawer } from '@vben/common-ui';
import { $t } from '@vben/locales';

import { notification } from 'ant-design-vue';

import { useVbenForm } from '#/adapter/form';
import {
  useCreateDynamicGroup,
  usePreviewDynamicGroup,
  useUpdateDynamicGroup,
} from '#/api';
import { useFormCloseGuard } from '#/composables/use-form-close-guard';

const { mutateAsync: createDynamicGroup } = useCreateDynamicGroup();
const { mutateAsync: updateDynamicGroup } = useUpdateDynamicGroup();
const { mutateAsync: previewDynamicGroup } = usePreviewDynamicGroup();

const data = ref();
const previewCount = ref<null | number>(null);
const previewUserIds = ref<string[]>([]);

const getTitle = computed(() =>
  data.value?.create
    ? $t('ui.modal.create', { moduleName: $t('page.dynamicGroup.moduleName') })
    : $t('ui.modal.update', { moduleName: $t('page.dynamicGroup.moduleName') }),
);

const [BaseForm, baseFormApi] = useVbenForm({
  showDefaultActions: false,
  commonConfig: {
    componentProps: { class: 'w-full' },
  },
  schema: [
    {
      component: 'Input',
      fieldName: 'name',
      label: $t('page.dynamicGroup.name'),
      componentProps: {
        placeholder: $t('ui.placeholder.input'),
        allowClear: true,
      },
      rules: 'required',
    },
    {
      component: 'Input',
      fieldName: 'code',
      label: $t('page.dynamicGroup.code'),
      componentProps: {
        placeholder: $t('ui.placeholder.input'),
        allowClear: true,
      },
      rules: 'required',
    },
    {
      component: 'InputNumber',
      fieldName: 'roleId',
      label: $t('page.dynamicGroup.roleId'),
      componentProps: { min: 0, precision: 0, class: 'w-full' },
      rules: 'required',
    },
    {
      component: 'Textarea',
      fieldName: 'rule',
      label: $t('page.dynamicGroup.rule'),
      componentProps: {
        // JSON 语法示例不走 i18n：vue-i18n 会把 {..} 当插值占位符编译报错
        placeholder:
          '{"match":"all","conditions":[{"field":"department","op":"eq","value":"eng"}]}',
        rows: 4,
      },
      rules: 'required',
    },
    {
      component: 'Select',
      fieldName: 'status',
      label: $t('page.dynamicGroup.status'),
      componentProps: {
        options: [
          { label: $t('page.dynamicGroup.enabled'), value: 'ENABLED' },
          { label: $t('page.dynamicGroup.disabled'), value: 'DISABLED' },
        ],
        placeholder: $t('ui.placeholder.select'),
      },
    },
    {
      component: 'Textarea',
      fieldName: 'description',
      label: $t('page.dynamicGroup.description'),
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
      await (data.value?.create
        ? createDynamicGroup(values)
        : updateDynamicGroup({ id: data.value.row.id, values }));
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
      previewCount.value = null;
      previewUserIds.value = [];
      if (data.value.row !== undefined) {
        await baseFormApi.setValues(data.value.row);
      }
      await closeGuard.syncBaseline();
      setLoading(false);
    }
  },
});

async function handlePreview() {
  const values = await baseFormApi.getValues();
  if (!values.rule) {
    return;
  }
  try {
    const resp = await previewDynamicGroup({ rule: values.rule });
    previewCount.value = resp.total ?? 0;
    previewUserIds.value = resp.userIds ?? [];
  } catch {
    notification.error({ message: $t('page.dynamicGroup.previewFailed') });
  }
}

function setLoading(loading: boolean) {
  drawerApi.setState({ confirmLoading: loading });
}
</script>

<template>
  <Drawer :title="getTitle">
    <BaseForm />
    <div class="mt-4">
      <a-button @click="handlePreview">
        {{ $t('page.dynamicGroup.preview') }}
      </a-button>
      <div v-if="previewCount !== null" class="mt-2 text-sm">
        {{ $t('page.dynamicGroup.previewResult', { count: previewCount }) }}
        <span v-if="previewUserIds.length > 0" class="ml-2 text-gray-500">
          ({{ previewUserIds.slice(0, 10).join(', ')
          }}{{ previewUserIds.length > 10 ? '…' : '' }})
        </span>
      </div>
    </div>
  </Drawer>
</template>
