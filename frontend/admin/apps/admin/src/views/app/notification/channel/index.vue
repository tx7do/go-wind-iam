<script lang="ts" setup>
import type { VxeGridProps } from '#/adapter/vxe-table';
import type { notification_channelservicev1_NotificationChannel as NotificationChannel } from '#/api';
import type { TableAction } from '#/components/TableActions.vue';

import { h, reactive, ref } from 'vue';

import { Page } from '@vben/common-ui';
import { LucideFilePenLine, LucideSend, LucideTrash2 } from '@vben/icons';
import { $t } from '@vben/locales';

import { message, notification } from 'ant-design-vue';

import { useVbenVxeGrid } from '#/adapter/vxe-table';
import {
  apiClient,
  PaginationQuery,
  useCreateNotificationChannel,
  useDeleteNotificationChannel,
  useSendTest,
  useUpdateNotificationChannel,
} from '#/api';
import TableActions from '#/components/TableActions.vue';
import TableAddButton from '#/components/TableAddButton.vue';

/**
 * 通知渠道管理（平台级配置）：EMAIL（SMTP）/ WEBHOOK / SMS（阿里云、腾讯云）。
 *
 * 三处密钥（SMTP 密码、Webhook 签名密钥、短信访问密钥 Secret）是请求级字段
 * （与 data 平级，不在 data 里）：读 DTO 只回三个布尔 hasPassword/hasWebhookSecret/
 * hasSmsAccessSecret，留空表示不改已存值。渠道启停走 updateMask=enabled 单独更新。
 */

const CHANNEL_UPDATE_MASK =
  'name,type,smtpHost,smtpPort,smtpUsername,smtpFrom,smtpFromName,smtpTls,webhookUrl,webhookSignStyle,webhookPayloadTemplate,smsProvider,smsAccessKeyId,smsSignName,smsTemplateCode,smsAppId,smsRegion,enabled,remark';

type ChannelType = 'EMAIL' | 'SMS' | 'WEBHOOK';

const { mutateAsync: createChannel } = useCreateNotificationChannel();
const { mutateAsync: updateChannel } = useUpdateNotificationChannel();
const { mutateAsync: deleteChannel } = useDeleteNotificationChannel();
const { mutateAsync: sendTest } = useSendTest();

const typeOptions = [
  { value: 'EMAIL', label: $t('page.notificationChannel.typeEmail') },
  { value: 'WEBHOOK', label: $t('page.notificationChannel.typeWebhook') },
  { value: 'SMS', label: $t('page.notificationChannel.typeSms') },
];

const tlsOptions = [
  { value: 'NONE', label: $t('page.notificationChannel.tlsNone') },
  { value: 'START_TLS', label: $t('page.notificationChannel.tlsStartTls') },
  { value: 'SSL', label: $t('page.notificationChannel.tlsSsl') },
];

const signStyleOptions = [
  { value: 'CUSTOM', label: $t('page.notificationChannel.signStyleCustom') },
  { value: 'NONE', label: $t('page.notificationChannel.signStyleNone') },
  {
    value: 'DINGTALK',
    label: $t('page.notificationChannel.signStyleDingtalk'),
  },
  { value: 'FEISHU', label: $t('page.notificationChannel.signStyleFeishu') },
  { value: 'WECOM', label: $t('page.notificationChannel.signStyleWecom') },
];

const smsProviderOptions = [
  { value: 'ALIYUN', label: $t('page.notificationChannel.providerAliyun') },
  { value: 'TENCENT', label: $t('page.notificationChannel.providerTencent') },
];

function typeLabel(type?: string) {
  return typeOptions.find((o) => o.value === type)?.label ?? type ?? '-';
}
function typeColor(type?: string) {
  switch (type) {
    case 'EMAIL': {
      return 'blue';
    }
    case 'SMS': {
      return 'green';
    }
    case 'WEBHOOK': {
      return 'purple';
    }
    default: {
      return 'default';
    }
  }
}

const formOptions = {
  showCollapseButton: false,
  submitOnEnter: true,
  schema: [
    {
      component: 'Input',
      fieldName: 'name',
      label: $t('page.notificationChannel.name'),
      componentProps: {
        placeholder: $t('ui.placeholder.input'),
        allowClear: true,
      },
    },
    {
      component: 'Select',
      fieldName: 'type',
      label: $t('page.notificationChannel.type'),
      componentProps: {
        options: typeOptions,
        placeholder: $t('ui.placeholder.select'),
        allowClear: true,
      },
    },
  ],
};

const gridOptions: VxeGridProps<NotificationChannel> = {
  toolbarConfig: {
    custom: true,
    refresh: true,
    zoom: true,
  },
  height: 'auto',
  pagerConfig: {},
  rowConfig: { isHover: true, keyField: 'id' },
  stripe: true,
  proxyConfig: {
    ajax: {
      query: async ({ page }, formValues) => {
        const values = (formValues ?? {}) as Record<string, any>;
        return await apiClient.notificationChannelService.ListNotificationChannel(
          new PaginationQuery({
            paging: { page: page.currentPage, pageSize: page.pageSize },
            formValues: {
              name: values.name,
              type: values.type,
            },
          }).toRawParams(),
        );
      },
    },
  },
  columns: [
    {
      title: $t('page.notificationChannel.name'),
      field: 'name',
      minWidth: 160,
    },
    {
      title: $t('page.notificationChannel.type'),
      field: 'type',
      slots: { default: 'type' },
      width: 140,
    },
    {
      title: $t('page.notificationChannel.enabled'),
      field: 'enabled',
      slots: { default: 'enabled' },
      width: 110,
    },
    {
      title: $t('page.notificationChannel.remark'),
      field: 'remark',
      minWidth: 160,
      showOverflow: 'tooltip',
    },
    {
      title: $t('ui.table.action'),
      field: 'action',
      fixed: 'right',
      slots: { default: 'action' },
      // 编辑/测试发送（4 字）/删除 三钮并排，230 起放得下
      width: 230,
    },
  ],
};

const [Grid, gridApi] = useVbenVxeGrid({ gridOptions, formOptions });

// ============ 创建/编辑 ============
const editOpen = ref(false);
const editMode = ref<'create' | 'edit'>('create');
const editSaving = ref(false);
const editingId = ref<string>();
const editingRow = ref<NotificationChannel>();

const form = reactive({
  name: '',
  type: 'EMAIL' as ChannelType,
  enabled: true,
  remark: '',
  // EMAIL
  smtpHost: '',
  smtpPort: 587 as number | undefined,
  smtpUsername: '',
  password: '',
  smtpFrom: '',
  smtpFromName: '',
  smtpTls: 'START_TLS' as 'NONE' | 'SSL' | 'START_TLS',
  // WEBHOOK
  webhookUrl: '',
  webhookSignStyle: 'CUSTOM' as
    | 'CUSTOM'
    | 'DINGTALK'
    | 'FEISHU'
    | 'NONE'
    | 'WECOM',
  webhookSecret: '',
  webhookPayloadTemplate: '',
  // SMS
  smsProvider: 'ALIYUN' as 'ALIYUN' | 'TENCENT',
  smsAccessKeyId: '',
  smsAccessSecret: '',
  smsSignName: '',
  smsTemplateCode: '',
  smsAppId: '',
  smsRegion: '',
});

function resetForm() {
  Object.assign(form, {
    name: '',
    type: 'EMAIL' as ChannelType,
    enabled: true,
    remark: '',
    smtpHost: '',
    smtpPort: 587,
    smtpUsername: '',
    password: '',
    smtpFrom: '',
    smtpFromName: '',
    smtpTls: 'START_TLS',
    webhookUrl: '',
    webhookSignStyle: 'CUSTOM',
    webhookSecret: '',
    webhookPayloadTemplate: '',
    smsProvider: 'ALIYUN',
    smsAccessKeyId: '',
    smsAccessSecret: '',
    smsSignName: '',
    smsTemplateCode: '',
    smsAppId: '',
    smsRegion: '',
  });
  editingRow.value = undefined;
}

function openCreate() {
  editMode.value = 'create';
  editingId.value = undefined;
  resetForm();
  editOpen.value = true;
}

function openEdit(row: NotificationChannel) {
  editMode.value = 'edit';
  editingId.value = row.id;
  editingRow.value = row;
  resetForm();
  editingRow.value = row;
  Object.assign(form, {
    name: row.name ?? '',
    type: (row.type ?? 'EMAIL') as ChannelType,
    enabled: !!row.enabled,
    remark: row.remark ?? '',
    smtpHost: row.smtpHost ?? '',
    smtpPort: row.smtpPort ?? 587,
    smtpUsername: row.smtpUsername ?? '',
    password: '',
    smtpFrom: row.smtpFrom ?? '',
    smtpFromName: row.smtpFromName ?? '',
    smtpTls: (row.smtpTls ?? 'START_TLS') as typeof form.smtpTls,
    webhookUrl: row.webhookUrl ?? '',
    webhookSignStyle: (row.webhookSignStyle ??
      'CUSTOM') as typeof form.webhookSignStyle,
    webhookSecret: '',
    webhookPayloadTemplate: row.webhookPayloadTemplate ?? '',
    smsProvider: (row.smsProvider ?? 'ALIYUN') as typeof form.smsProvider,
    smsAccessKeyId: row.smsAccessKeyId ?? '',
    smsAccessSecret: '',
    smsSignName: row.smsSignName ?? '',
    smsTemplateCode: row.smsTemplateCode ?? '',
    smsAppId: row.smsAppId ?? '',
    smsRegion: row.smsRegion ?? '',
  });
  editOpen.value = true;
}

function buildChannelData(): NotificationChannel {
  const base: NotificationChannel = {
    name: form.name,
    type: form.type,
    enabled: form.enabled,
    remark: form.remark,
  };
  if (form.type === 'EMAIL') {
    return {
      ...base,
      smtpHost: form.smtpHost,
      smtpPort: form.smtpPort,
      smtpUsername: form.smtpUsername,
      smtpFrom: form.smtpFrom,
      smtpFromName: form.smtpFromName,
      smtpTls: form.smtpTls,
    };
  }
  if (form.type === 'WEBHOOK') {
    return {
      ...base,
      webhookUrl: form.webhookUrl,
      webhookSignStyle: form.webhookSignStyle,
      webhookPayloadTemplate: form.webhookPayloadTemplate,
    };
  }
  return {
    ...base,
    smsProvider: form.smsProvider,
    smsAccessKeyId: form.smsAccessKeyId,
    smsSignName: form.smsSignName,
    smsTemplateCode: form.smsTemplateCode,
    smsAppId: form.smsAppId,
    smsRegion: form.smsRegion,
  };
}

function validateForm(): boolean {
  if (!form.name) {
    message.error($t('page.notificationChannel.requiredName'));
    return false;
  }
  switch (form.type) {
    case 'EMAIL': {
      if (editMode.value === 'create' && !form.password) {
        message.error($t('page.notificationChannel.requiredPassword'));
        return false;
      }

      break;
    }
    case 'SMS': {
      if (!form.smsAccessKeyId) {
        message.error($t('page.notificationChannel.requiredSmsAccessKeyId'));
        return false;
      }
      if (editMode.value === 'create' && !form.smsAccessSecret) {
        message.error($t('page.notificationChannel.requiredSmsAccessSecret'));
        return false;
      }
      if (!form.smsSignName) {
        message.error($t('page.notificationChannel.requiredSmsSignName'));
        return false;
      }
      if (!form.smsTemplateCode) {
        message.error($t('page.notificationChannel.requiredSmsTemplateCode'));
        return false;
      }

      break;
    }
    case 'WEBHOOK': {
      if (!form.webhookUrl) {
        message.error($t('page.notificationChannel.requiredWebhookUrl'));
        return false;
      }

      break;
    }
    // No default
  }
  return true;
}

async function handleSave() {
  if (!validateForm()) return;

  editSaving.value = true;
  try {
    const data = buildChannelData();
    const password = form.password || undefined;
    const webhookSecret = form.webhookSecret || undefined;
    const smsAccessSecret = form.smsAccessSecret || undefined;
    if (editMode.value === 'create') {
      await createChannel({ data, password, webhookSecret, smsAccessSecret });
      message.success($t('page.notificationChannel.createSuccess'));
    } else if (editingId.value) {
      await updateChannel({
        id: editingId.value,
        data,
        password,
        webhookSecret,
        smsAccessSecret,
        updateMask: CHANNEL_UPDATE_MASK,
      });
      message.success($t('page.notificationChannel.updateSuccess'));
    }
    editOpen.value = false;
    await gridApi.reload();
  } catch (error: any) {
    console.error('[notification-channel] save failed', error);
    message.error(error?.message || $t('page.notificationChannel.saveFailed'));
  } finally {
    editSaving.value = false;
  }
}

// ============ 删除 / 启停 / 测试发送 ============
async function handleDelete(row: NotificationChannel) {
  if (!row.id) return;
  try {
    await deleteChannel({ id: row.id });
    notification.success({ message: $t('ui.notification.delete_success') });
    await gridApi.reload();
  } catch (error: any) {
    console.error('[notification-channel] delete failed', error);
    notification.error({
      message: error?.message || $t('ui.notification.delete_failed'),
    });
  }
}

async function handleToggleEnabled(row: NotificationChannel) {
  if (!row.id) return;
  try {
    await updateChannel({
      id: row.id,
      data: { name: row.name, type: row.type, enabled: !row.enabled },
      updateMask: 'enabled',
    });
    notification.success({ message: $t('ui.notification.update_success') });
    await gridApi.reload();
  } catch (error: any) {
    console.error('[notification-channel] toggle enabled failed', error);
    notification.error({
      message: error?.message || $t('ui.notification.update_failed'),
    });
  }
}

const testOpen = ref(false);
const testSaving = ref(false);
const testTarget = ref<NotificationChannel>();
const testRecipient = ref('');

function openTestSend(row: NotificationChannel) {
  testTarget.value = row;
  testRecipient.value = '';
  testOpen.value = true;
}

/* 操作列描述符：编辑 + 测试发送（仅 EMAIL/SMS）+ 删除，三钮全行内。
   测试发送只对有"收件目标"的渠道有意义：EMAIL 测 SMTP 握手发信、SMS 发一条真验证码。
   WEBHOOK 的"当场试一次"在路由规则页（那里测的是事件 → 渠道 → 台账整条链）。 */
function buildRowActions(row: NotificationChannel): TableAction[] {
  return [
    {
      key: 'edit',
      label: $t('common.edit'),
      icon: h(LucideFilePenLine),
      onClick: openEdit,
    },
    {
      key: 'test-send',
      label: $t('page.notificationChannel.testSend'),
      icon: h(LucideSend),
      hidden: !(row.type === 'EMAIL' || row.type === 'SMS'),
      onClick: openTestSend,
    },
    {
      key: 'delete',
      label: $t('common.delete'),
      icon: h(LucideTrash2),
      danger: true,
      confirm: { title: $t('page.notificationChannel.deleteConfirm') },
      onClick: handleDelete,
    },
  ];
}

async function handleTestSend() {
  if (!testTarget.value?.id) return;
  if (!testRecipient.value) {
    message.error(
      testTarget.value.type === 'SMS'
        ? $t('page.notificationChannel.requiredRecipientPhone')
        : $t('page.notificationChannel.requiredRecipient'),
    );
    return;
  }
  if (
    testTarget.value.type === 'SMS' &&
    !/^\+?\d[\d\s-]{4,19}$/.test(testRecipient.value)
  ) {
    message.error($t('page.notificationChannel.invalidPhone'));
    return;
  }
  testSaving.value = true;
  try {
    await sendTest({ id: testTarget.value.id, recipient: testRecipient.value });
    notification.success({
      message: $t('page.notificationChannel.testSendSuccess'),
    });
    testOpen.value = false;
  } catch (error: any) {
    console.error('[notification-channel] test send failed', error);
    notification.error({
      message: error?.message || $t('page.notificationChannel.testSendFailed'),
    });
  } finally {
    testSaving.value = false;
  }
}
</script>

<template>
  <Page auto-content-height>
    <Grid :table-title="$t('page.notificationChannel.moduleName')">
      <template #toolbar-tools>
        <TableAddButton @click="openCreate" />
      </template>
      <template #type="{ row }">
        <a-tag v-if="row.type" :color="typeColor(row.type)">
          {{ typeLabel(row.type) }}
        </a-tag>
        <template v-else>-</template>
      </template>
      <template #enabled="{ row }">
        <a-switch
          :checked="!!row.enabled"
          checked-children="ON"
          un-checked-children="OFF"
          @change="handleToggleEnabled(row)"
        />
      </template>
      <template #action="{ row }">
        <TableActions :row="row" :actions="buildRowActions(row)" />
      </template>
    </Grid>

    <!-- 创建/编辑 -->
    <a-drawer
      v-model:open="editOpen"
      :title="
        editMode === 'create'
          ? $t('page.notificationChannel.create')
          : $t('page.notificationChannel.edit')
      "
      destroy-on-close
      :width="600"
    >
      <a-form layout="vertical" class="pt-2">
        <a-form-item :label="$t('page.notificationChannel.name')" required>
          <a-input
            v-model:value="form.name"
            :maxlength="100"
            :placeholder="$t('ui.placeholder.input')"
          />
        </a-form-item>
        <a-form-item :label="$t('page.notificationChannel.type')" required>
          <a-select
            v-model:value="form.type"
            :options="typeOptions"
            :placeholder="$t('ui.placeholder.select')"
          />
        </a-form-item>

        <!-- EMAIL -->
        <template v-if="form.type === 'EMAIL'">
          <a-form-item :label="$t('page.notificationChannel.smtpHost')">
            <a-input
              v-model:value="form.smtpHost"
              placeholder="smtp.example.com"
            />
          </a-form-item>
          <a-form-item :label="$t('page.notificationChannel.smtpPort')">
            <a-input-number
              v-model:value="form.smtpPort"
              :max="65535"
              :min="1"
              class="w-full"
            />
          </a-form-item>
          <a-form-item :label="$t('page.notificationChannel.smtpUsername')">
            <a-input v-model:value="form.smtpUsername" />
          </a-form-item>
          <a-form-item
            :help="
              editMode === 'edit' && editingRow?.hasPassword
                ? $t('page.notificationChannel.passwordKeepHint')
                : undefined
            "
            :label="$t('page.notificationChannel.password')"
            :required="editMode === 'create'"
          >
            <a-input-password
              v-model:value="form.password"
              :placeholder="$t('page.notificationChannel.passwordPlaceholder')"
            />
          </a-form-item>
          <a-form-item :label="$t('page.notificationChannel.smtpFrom')">
            <a-input
              v-model:value="form.smtpFrom"
              placeholder="noreply@example.com"
            />
          </a-form-item>
          <a-form-item :label="$t('page.notificationChannel.smtpFromName')">
            <a-input v-model:value="form.smtpFromName" />
          </a-form-item>
          <a-form-item :label="$t('page.notificationChannel.smtpTls')">
            <a-select v-model:value="form.smtpTls" :options="tlsOptions" />
          </a-form-item>
        </template>

        <!-- WEBHOOK -->
        <template v-if="form.type === 'WEBHOOK'">
          <a-form-item
            :help="$t('page.notificationChannel.webhookUrlHint')"
            :label="$t('page.notificationChannel.webhookUrl')"
            required
          >
            <a-input
              v-model:value="form.webhookUrl"
              placeholder="https://example.com/hook"
            />
          </a-form-item>
          <a-form-item
            :help="$t('page.notificationChannel.webhookSignStyleHint')"
            :label="$t('page.notificationChannel.webhookSignStyle')"
          >
            <a-select
              v-model:value="form.webhookSignStyle"
              :options="signStyleOptions"
            />
          </a-form-item>
          <a-form-item
            :help="
              editMode === 'edit' && editingRow?.hasWebhookSecret
                ? $t('page.notificationChannel.webhookSecretKeepHint')
                : $t('page.notificationChannel.webhookSecretHint')
            "
            :label="$t('page.notificationChannel.webhookSecret')"
          >
            <a-input-password
              v-model:value="form.webhookSecret"
              :placeholder="
                $t('page.notificationChannel.webhookSecretPlaceholder')
              "
            />
          </a-form-item>
          <a-form-item
            :help="$t('page.notificationChannel.webhookPayloadTemplateHint')"
            :label="$t('page.notificationChannel.webhookPayloadTemplate')"
          >
            <a-textarea v-model:value="form.webhookPayloadTemplate" :rows="4" />
          </a-form-item>
        </template>

        <!-- SMS -->
        <template v-if="form.type === 'SMS'">
          <a-form-item
            :help="$t('page.notificationChannel.smsProviderHint')"
            :label="$t('page.notificationChannel.smsProvider')"
            required
          >
            <a-select
              v-model:value="form.smsProvider"
              :options="smsProviderOptions"
            />
          </a-form-item>
          <a-form-item
            :label="$t('page.notificationChannel.smsAccessKeyId')"
            required
          >
            <a-input v-model:value="form.smsAccessKeyId" />
          </a-form-item>
          <a-form-item
            :help="
              editMode === 'edit' && editingRow?.hasSmsAccessSecret
                ? $t('page.notificationChannel.smsAccessSecretKeepHint')
                : $t('page.notificationChannel.smsAccessSecretHint')
            "
            :label="$t('page.notificationChannel.smsAccessSecret')"
            :required="editMode === 'create'"
          >
            <a-input-password
              v-model:value="form.smsAccessSecret"
              :placeholder="
                $t('page.notificationChannel.smsAccessSecretPlaceholder')
              "
            />
          </a-form-item>
          <a-form-item
            :help="$t('page.notificationChannel.smsSignNameHint')"
            :label="$t('page.notificationChannel.smsSignName')"
            required
          >
            <a-input v-model:value="form.smsSignName" />
          </a-form-item>
          <a-form-item
            :help="$t('page.notificationChannel.smsTemplateCodeHint')"
            :label="$t('page.notificationChannel.smsTemplateCode')"
            required
          >
            <a-input
              v-model:value="form.smsTemplateCode"
              :placeholder="
                $t('page.notificationChannel.smsTemplateCodePlaceholder')
              "
            />
          </a-form-item>
          <a-form-item
            :help="$t('page.notificationChannel.smsAppIdHint')"
            :label="$t('page.notificationChannel.smsAppId')"
          >
            <a-input v-model:value="form.smsAppId" />
          </a-form-item>
          <a-form-item
            :help="$t('page.notificationChannel.smsRegionHint')"
            :label="$t('page.notificationChannel.smsRegion')"
          >
            <a-input v-model:value="form.smsRegion" />
          </a-form-item>
        </template>

        <a-form-item :label="$t('page.notificationChannel.enabled')">
          <a-switch v-model:checked="form.enabled" />
        </a-form-item>
        <a-form-item :label="$t('page.notificationChannel.remark')">
          <a-textarea v-model:value="form.remark" :rows="2" />
        </a-form-item>
      </a-form>
      <template #footer>
        <a-space style="display: flex; justify-content: flex-end">
          <a-button @click="editOpen = false">
            {{ $t('ui.button.cancel') }}
          </a-button>
          <a-button type="primary" :loading="editSaving" @click="handleSave">
            {{ $t('ui.button.ok') }}
          </a-button>
        </a-space>
      </template>
    </a-drawer>

    <!-- 测试发送 -->
    <a-modal
      v-model:open="testOpen"
      :confirm-loading="testSaving"
      :title="
        testTarget?.type === 'SMS'
          ? $t('page.notificationChannel.testSendTitleSms', {
              name: testTarget?.name ?? '',
            })
          : $t('page.notificationChannel.testSendTitle', {
              name: testTarget?.name ?? '',
            })
      "
      destroy-on-close
      @ok="handleTestSend"
    >
      <a-form layout="vertical" class="pt-2">
        <a-form-item
          :label="
            testTarget?.type === 'SMS'
              ? $t('page.notificationChannel.testRecipientPhone')
              : $t('page.notificationChannel.testRecipient')
          "
          required
        >
          <a-input
            v-model:value="testRecipient"
            :placeholder="
              testTarget?.type === 'SMS'
                ? $t('page.notificationChannel.testRecipientPhone')
                : $t('page.notificationChannel.testRecipient')
            "
          />
        </a-form-item>
      </a-form>
    </a-modal>
  </Page>
</template>
