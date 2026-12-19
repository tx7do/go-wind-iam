<script lang="ts" setup>
import type { permissionservicev1_Role as Role } from '#/generated/api/admin/service/v1';

import { computed, onMounted, ref } from 'vue';

import { Page, useVbenDrawer } from '@vben/common-ui';
import { LucideRefreshCw } from '@vben/icons';

import {
  Button,
  Card,
  notification,
  Select,
  Space,
  Tag,
  Tree,
} from 'ant-design-vue';

import { fetchListRoles, useUpdateRole } from '#/api';
import { $t } from '#/locales';

import RoleDrawer from './role-drawer.vue';

/**
 * 角色树管理（P20 补强）：父子角色层级可视化 + 挂靠调整。
 *
 * 后端已支持 parent_id 父子继承（权限集沿父链展开,带防环校验）；
 * 本页把层级画出来,并允许把角色挂到/挪出某个父角色（改 parentId,
 * 后端做同租户 + 权限集包含 + 防环三重校验,失败会拒绝）。
 */
const loading = ref(false);
const roles = ref<Role[]>([]);
const treeData = ref<
  Array<{ children: any[]; key: string; role: Role; title: string }>
>([]);

const [Drawer, drawerApi] = useVbenDrawer({ connectedComponent: RoleDrawer });

const { mutateAsync: updateRole } = useUpdateRole();

// parent 缺失/指向不存在角色的节点（脏数据标记）
const orphanIds = computed(() => {
  const ids = new Set(roles.value.map((r) => String(r.id)));
  const out = new Set<string>();
  for (const r of roles.value) {
    const pid = r.parentId;
    if (pid && pid !== '0' && !ids.has(pid)) {
      out.add(String(r.id));
    }
  }
  return out;
});

function buildTree() {
  const byId = new Map<string, any>();
  for (const r of roles.value) {
    byId.set(String(r.id), {
      key: String(r.id),
      role: r,
      title: r.name ?? r.code ?? String(r.id),
      children: [],
    });
  }
  const roots: any[] = [];
  for (const r of roles.value) {
    const pid = r.parentId ?? '';
    const parent = byId.get(pid);
    if (parent && pid !== String(r.id)) {
      parent.children.push(byId.get(String(r.id)));
    } else {
      roots.push(byId.get(String(r.id)));
    }
  }
  treeData.value = roots;
}

async function load() {
  loading.value = true;
  try {
    const resp = await fetchListRoles(
      new (await import('#/transport/rest')).PaginationQuery({
        paging: { page: 1, pageSize: 500 },
      }),
    );
    roles.value = (resp.items ?? []) as Role[];
    buildTree();
  } catch {
    notification.error({ message: $t('page.roleTree.loadFailed') });
  } finally {
    loading.value = false;
  }
}

// ── 挂靠调整 ──
const editOpen = ref(false);
const editRole = ref<null | Role>(null);
const editParent = ref<string | undefined>(undefined);
const saving = ref(false);

const parentOptions = computed(() =>
  roles.value
    .filter((r) => String(r.id) !== String(editRole.value?.id))
    .map((r) => ({
      label: `${r.name ?? ''} (${r.code ?? ''})`,
      value: String(r.id),
    })),
);

function openEdit(r: Role) {
  editRole.value = r;
  editParent.value = r.parentId && r.parentId !== '0' ? r.parentId : undefined;
  editOpen.value = true;
}

async function saveParent() {
  if (!editRole.value) return;
  saving.value = true;
  try {
    await updateRole({
      id: Number(editRole.value.id),
      values: {
        id: String(editRole.value.id),
        parentId: editParent.value ?? '0',
      },
    });
    notification.success({ message: $t('page.roleTree.moveSuccess') });
    editOpen.value = false;
    await load();
  } catch {
    notification.error({ message: $t('page.roleTree.moveFailed') });
  } finally {
    saving.value = false;
  }
}

function handleEditRole() {
  if (!editRole.value) return;
  drawerApi.setData({ create: false, row: { ...editRole.value } });
  drawerApi.open();
}

onMounted(load);
</script>

<template>
  <Page auto-content-height>
    <Card
      :bordered="false"
      :loading="loading"
      :title="$t('page.roleTree.moduleName')"
    >
      <template #extra>
        <Space>
          <Button @click="load">
            <LucideRefreshCw class="mr-1" />
            {{ $t('page.roleTree.refresh') }}
          </Button>
        </Space>
      </template>

      <p class="text-muted-foreground mb-3 text-sm">
        {{ $t('page.roleTree.tip') }}
      </p>

      <Tree
        v-if="treeData.length > 0"
        :tree-data="treeData"
        block-node
        default-expand-all
      >
        <template #title="{ dataRef }">
          <span class="inline-flex items-center gap-2">
            <span>{{ dataRef.role?.name ?? dataRef.role?.code }}</span>
            <Tag v-if="dataRef.role?.code" color="default">
              {{ dataRef.role.code }}
            </Tag>
            <Tag v-if="orphanIds.has(String(dataRef.key))" color="orange">
              {{ $t('page.roleTree.orphan') }}
            </Tag>
            <span class="ml-2 flex gap-1">
              <a-button
                size="small"
                type="link"
                @click.stop="openEdit(dataRef.role)"
              >
                {{ $t('page.roleTree.move') }}
              </a-button>
              <a-button
                size="small"
                type="link"
                @click.stop="
                  drawerApi.setData({
                    create: false,
                    row: { ...dataRef.role },
                  });
                  drawerApi.open();
                "
              >
                {{ $t('ui.button.edit') }}
              </a-button>
            </span>
          </span>
        </template>
      </Tree>

      <a-empty v-else-if="!loading" :description="$t('page.roleTree.empty')" />
    </Card>

    <a-modal
      v-model:open="editOpen"
      :confirm-loading="saving"
      :ok-text="$t('ui.button.save')"
      :title="$t('page.roleTree.moveTitle', { name: editRole?.name ?? '' })"
      @ok="saveParent"
    >
      <div class="flex flex-col gap-3 py-2">
        <Select
          v-model:value="editParent"
          :allow-clear="true"
          :options="parentOptions"
          :placeholder="$t('page.roleTree.parentPlaceholder')"
        />
        <p class="text-muted-foreground text-sm">
          {{ $t('page.roleTree.moveTip') }}
        </p>
        <Button block @click="handleEditRole">
          {{ $t('page.roleTree.openRoleEdit') }}
        </Button>
      </div>
    </a-modal>

    <Drawer />
  </Page>
</template>
