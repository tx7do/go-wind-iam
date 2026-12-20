<script lang="ts" setup>
import type { identityservicev1_User as User } from '#/generated/api/admin/service/v1';

import { computed, ref } from 'vue';

import { Page } from '@vben/common-ui';
import { $t } from '@vben/locales';

import {
  Avatar,
  Button,
  Col,
  notification,
  Row,
  Spin,
  Tag,
  Upload,
} from 'ant-design-vue';

import { useVbenForm } from '#/adapter/form';
import {
  deleteMyAvatar,
  genderList,
  getMe,
  updateUser,
  uploadAvatarBase64,
} from '#/api';

const data = ref<null | User>();
const loading = ref(false);
const saving = ref(false);
const avatarSaving = ref(false);
const uploading = ref(false);

/** 当前用户展示名（头像空态用首字母） */
const displayName = computed(
  () =>
    data.value?.nickname || data.value?.realname || data.value?.username || 'U',
);
const avatarInitial = computed(() =>
  displayName.value.slice(0, 1).toUpperCase(),
);
const hasAvatar = computed(() => Boolean(data.value?.avatar));

/** 联系方式是否已验证：有值即视为已绑定（验证码链路仅对邮箱生效） */
const emailBound = computed(() => Boolean(data.value?.email));
const mobileBound = computed(() => Boolean(data.value?.mobile));

/** 自定义属性（管理员维护，本人只读展示）：解析 JSON object 文本为键值对 */
const extraAttrsEntries = computed<[string, unknown][]>(() => {
  const raw = (data.value as any)?.extraAttributes;
  if (!raw) return [];
  try {
    const parsed = JSON.parse(String(raw));
    if (
      typeof parsed === 'object' &&
      parsed !== null &&
      !Array.isArray(parsed)
    ) {
      return Object.entries(parsed);
    }
  } catch {
    // 非法数据不渲染明细
  }
  return [];
});

const [BaseForm, baseFormApi] = useVbenForm({
  showDefaultActions: false,
  commonConfig: {
    componentProps: {
      class: 'w-full',
    },
  },
  schema: [
    {
      fieldName: 'nickname',
      component: 'Input',
      label: $t('page.user.table.nickname'),
    },
    {
      fieldName: 'realname',
      component: 'Input',
      label: $t('page.user.table.realname'),
    },
    {
      fieldName: 'email',
      component: 'Input',
      label: $t('page.user.table.email'),
    },
    {
      fieldName: 'mobile',
      component: 'Input',
      label: $t('page.user.table.mobile'),
    },
    {
      fieldName: 'telephone',
      component: 'Input',
      label: $t('page.user.table.telephone'),
    },
    {
      fieldName: 'gender',
      component: 'Select',
      label: $t('page.user.table.gender'),
      componentProps: {
        filterOption: (input: string, option: any) =>
          option.label.toLowerCase().includes(input.toLowerCase()),
        allowClear: true,
        showSearch: true,
        options: genderList,
        placeholder: $t('ui.placeholder.select'),
      },
    },
    {
      fieldName: 'region',
      component: 'Input',
      label: $t('page.user.table.region'),
    },
    {
      fieldName: 'address',
      component: 'Input',
      label: $t('page.user.table.address'),
    },
    {
      fieldName: 'description',
      component: 'Textarea',
      label: $t('page.user.table.description'),
    },
  ],
});

async function handleSubmit() {
  // 校验输入的数据
  const validate = await baseFormApi.validate();
  if (!validate.valid) {
    return;
  }

  saving.value = true;

  // 获取表单数据
  const values = await baseFormApi.getValues();

  try {
    await updateUser(values);

    notification.success({
      message: $t('ui.notification.update_success'),
    });

    // 重新拉取一次，拿到后端回写的真实字段（如脱敏后的手机号/邮箱）
    await reload();
  } catch {
    notification.error({
      message: $t('ui.notification.update_failed'),
    });
  } finally {
    saving.value = false;
  }
}

/** 文件转 Base64（去掉 data: 前缀，仅保留 payload） */
function toBase64(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.addEventListener('load', () => {
      const result = String(reader.result ?? '');
      const idx = result.indexOf(',');
      resolve(idx === -1 ? result : result.slice(idx + 1));
    });
    reader.addEventListener('error', () => reject(new Error('读取文件失败')));
    reader.readAsDataURL(file);
  });
}

/** 选择头像图片后校验并上传（限制 2MB 以内、常见图片格式） */
async function onAvatarSelected(file: File) {
  const isImage = /^image\/(?:jpeg|png|gif|webp)$/i.test(file.type);
  if (!isImage) {
    notification.warning({
      message: '仅支持 JPG / PNG / GIF / WebP 格式的图片',
    });
    return false;
  }
  if (file.size > 2 * 1024 * 1024) {
    notification.warning({ message: '图片大小不能超过 2MB' });
    return false;
  }

  uploading.value = true;
  try {
    const base64 = await toBase64(file);
    const resp = await uploadAvatarBase64(base64);
    if (data.value) {
      data.value = { ...data.value, avatar: resp?.url || data.value.avatar };
    }
    notification.success({ message: $t('ui.notification.update_success') });
  } catch {
    notification.error({ message: $t('ui.notification.update_failed') });
  } finally {
    uploading.value = false;
  }
  return false;
}

/** 清空头像 */
async function onAvatarRemoved() {
  avatarSaving.value = true;
  try {
    await deleteMyAvatar();
    if (data.value) {
      data.value = { ...data.value, avatar: '' };
    }
    notification.success({ message: $t('ui.notification.delete_success') });
  } catch {
    notification.error({ message: $t('ui.notification.delete_failed') });
  } finally {
    avatarSaving.value = false;
  }
}

/**
 * 重新加载用户信息
 */
async function reload() {
  loading.value = true;
  try {
    data.value = await getMe();
    await baseFormApi.setValues(data.value || {});
  } finally {
    loading.value = false;
  }
}

reload();
</script>

<template>
  <Page
    :title="$t('page.user.profile.tab.basicSettings')"
    :body-style="{ padding: 0 }"
    class="edge-card"
    style="margin: 0"
  >
    <Spin :spinning="loading">
      <Row :gutter="24">
        <Col :span="14">
          <BaseForm />
        </Col>
        <Col :span="10">
          <div class="change-avatar">
            <div class="mb-2">{{ $t('page.user.table.avatar') }}</div>
            <div class="flex items-center gap-4">
              <Avatar
                v-if="hasAvatar"
                :size="96"
                :src="data?.avatar"
                :alt="displayName"
              />
              <Avatar v-else :size="96" class="avatar-fallback">
                {{ avatarInitial }}
              </Avatar>

              <div class="flex flex-col gap-2">
                <Upload
                  accept="image/jpeg,image/png,image/gif,image/webp"
                  :before-upload="onAvatarSelected"
                  :file-list="[]"
                  :show-upload-list="false"
                >
                  <Button :loading="uploading">
                    {{ $t('page.user.button.uploadAvatar') }}
                  </Button>
                </Upload>
                <Button
                  v-if="hasAvatar"
                  :loading="avatarSaving"
                  danger
                  @click="onAvatarRemoved"
                >
                  {{ $t('page.user.button.deleteAvatar') }}
                </Button>
                <span class="text-muted-foreground text-xs">
                  支持 JPG / PNG / GIF / WebP，2MB 以内
                </span>
              </div>
            </div>

            <div class="contact-status mt-6">
              <div class="mb-2 font-medium">联系方式</div>
              <div class="flex flex-wrap items-center gap-2 text-sm">
                <span class="text-muted-foreground w-16">邮箱</span>
                <span class="max-w-52 truncate">
                  {{ data?.email || '未绑定' }}
                </span>
                <Tag :color="emailBound ? 'success' : 'default'">
                  {{ emailBound ? '已绑定' : '未绑定' }}
                </Tag>
              </div>
              <div class="mt-2 flex flex-wrap items-center gap-2 text-sm">
                <span class="text-muted-foreground w-16">手机号</span>
                <span class="max-w-52 truncate">
                  {{ data?.mobile || '未绑定' }}
                </span>
                <Tag :color="mobileBound ? 'success' : 'default'">
                  {{ mobileBound ? '已绑定' : '未绑定' }}
                </Tag>
              </div>
              <div class="text-muted-foreground mt-2 text-xs">
                可在「账号绑定」中修改邮箱（需验证码确认）
              </div>
            </div>

            <div
              v-if="extraAttrsEntries.length > 0"
              class="contact-status mt-6"
            >
              <div class="mb-2 font-medium">
                {{ $t('page.user.table.extraAttributes') }}
              </div>
              <div
                v-for="[key, value] in extraAttrsEntries"
                :key="key"
                class="mt-1 flex flex-wrap items-baseline gap-2 text-sm"
              >
                <span class="text-muted-foreground">{{ key }}</span>
                <span class="min-w-0 break-all">
                  {{
                    typeof value === 'object'
                      ? JSON.stringify(value)
                      : String(value)
                  }}
                </span>
              </div>
            </div>
          </div>
        </Col>
      </Row>
      <a-button type="primary" :loading="saving" @click="handleSubmit">
        {{ $t('page.user.button.updateUserInfo') }}
      </a-button>
    </Spin>
  </Page>
</template>

<style lang="less" scoped>
.change-avatar {
  img {
    display: block;
    margin-bottom: 15px;
    border-radius: 50%;
  }
}

.avatar-fallback {
  font-size: 32px;
  background: rgb(22 93 255 / 10%);
  color: rgb(22 93 255);
}

.edge-card {
  .ant-card-body {
    padding: 0 !important;
  }
}
</style>
