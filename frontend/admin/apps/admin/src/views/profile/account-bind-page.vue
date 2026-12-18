<script lang="ts" setup>
import type { UserIdentity } from '#/generated/api/admin/service/v1';

import { onMounted, ref } from 'vue';

import { Page } from '@vben/common-ui';
import { IconifyIcon } from '@vben/icons';

import { Button, List, message, Popconfirm, Spin, Tag } from 'ant-design-vue';

import { listMyIdentitiesApi, unlinkMyIdentityApi } from '#/api/composables';

defineOptions({ name: 'AccountBindPage' });
const ListItem = List.Item;
const ListItemMeta = List.Item.Meta;

const loading = ref(false);
const identities = ref<UserIdentity[]>([]);

/** 加载我的外部身份绑定（联邦登录建立的账号链接）。 */
async function loadIdentities() {
  loading.value = true;
  try {
    identities.value = await listMyIdentitiesApi();
  } finally {
    loading.value = false;
  }
}

/** 解除一条外部身份绑定；解绑后该身份源登录会按邮箱重新匹配或新建账号。 */
async function onUnlink(id: string) {
  await unlinkMyIdentityApi(id);
  message.success('已解除绑定');
  await loadIdentities();
}

onMounted(loadIdentities);
</script>

<template>
  <Page title="外部身份绑定">
    <Spin :spinning="loading">
      <List :data-source="identities">
        <template #renderItem="{ item }">
          <ListItem>
            <ListItemMeta>
              <template #avatar>
                <IconifyIcon class="avatar" icon="ri:link-m" color="#1677ff" />
              </template>
              <template #title>
                {{ item.displayName || item.username || item.externalId }}
                <Tag v-if="item.email" class="ml-2">{{ item.email }}</Tag>
              </template>
              <template #description>
                <div>
                  外部标识：{{ item.externalId }} · 身份源 ID：{{
                    item.providerId
                  }}
                </div>
                <div v-if="item.linkedAt">绑定时间：{{ item.linkedAt }}</div>
              </template>
            </ListItemMeta>
            <Popconfirm
              title="确定解除该外部身份绑定吗？"
              @confirm="onUnlink(item.id ?? '')"
            >
              <Button danger size="small" type="link">解绑</Button>
            </Popconfirm>
          </ListItem>
        </template>
      </List>
      <div
        v-if="!loading && identities.length === 0"
        class="text-muted-foreground py-6 text-center"
      >
        暂无外部身份绑定，可通过登录页的身份源按钮登录自动绑定
      </div>
    </Spin>
  </Page>
</template>

<style lang="less" scoped>
.avatar {
  font-size: 36px !important;
}
</style>
