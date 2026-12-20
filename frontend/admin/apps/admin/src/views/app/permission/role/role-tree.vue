<script lang="ts" setup>
import type { TreeProps } from 'ant-design-vue';

import type { permissionservicev1_Role as Role } from '#/generated/api/admin/service/v1';

import { computed, onMounted, ref, watch } from 'vue';

import { ColPage, useVbenDrawer } from '@vben/common-ui';
import {
  LucideEllipsisVertical,
  LucideFilePenLine,
  LucideRefreshCw,
} from '@vben/icons';
import { VbenDropdownMenu, VbenIconButton } from '@vben-core/shadcn-ui';

import {
  Button,
  Card,
  Descriptions,
  notification,
  Select,
  Tag,
} from 'ant-design-vue';

import { fetchListRoles, useUpdateRole } from '#/api';
import { TreeActionEnum } from '#/constants/tree';
import { $t } from '#/locales';

import RoleDrawer from './role-drawer.vue';

/**
 * 角色树管理（家族左栏树面板形态，对齐 org-list 的交互约定）：
 * 左栏 = 角色层级树（搜索过滤 + 高亮命中 + 展开/收起/取消选中工具栏 +
 * 孤儿节点标记）；右栏 = 选中角色的详情与挂靠调整。
 * 后端已支持 parent_id 父子继承（权限集沿父链展开 + 防环校验）。
 */
const loading = ref(false);
const roles = ref<Role[]>([]);
const treeData = ref<TreeProps['treeData']>([]);
const expandedKeys = ref<(number | string)[]>([]);
const autoExpandParent = ref<boolean>(true);
const searchValue = ref<string>('');
const selectedKeys = ref<(number | string)[]>([]);

const [Drawer, drawerApi] = useVbenDrawer({ connectedComponent: RoleDrawer });

const { mutateAsync: updateRole } = useUpdateRole();

// 孤儿节点：parent 指向的角色不存在（脏数据标记）
const orphanIds = computed(() => {
  const ids = new Set(roles.value.map((r) => String(r.id)));
  const out = new Set<string>();
  for (const r of roles.value) {
    const pid = r.parentId ?? '';
    if (pid && pid !== '0' && !ids.has(pid)) out.add(String(r.id));
  }
  return out;
});

function nodeTitle(r: Role): string {
  return r.name ? `${r.name} (${r.code ?? ''})` : (r.code ?? String(r.id));
}

function buildTree() {
  const byId = new Map<string, any>();
  for (const r of roles.value) {
    byId.set(String(r.id), {
      key: String(r.id),
      role: r,
      title: nodeTitle(r),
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
    const { PaginationQuery } = await import('#/transport/rest');
    const resp = await fetchListRoles(
      new PaginationQuery({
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

// ── 家族树工具栏（TreeActionEnum，与 org-list 同款交互）──

const toolbarList = [
  {
    value: TreeActionEnum.EXPAND_ALL,
    label: $t('ui.tree.expand_all'),
    handler: handleMenuExpandAll,
  },
  {
    value: TreeActionEnum.COLLAPSE_ALL,
    label: $t('ui.tree.collapse_all'),
    handler: handleMenuCollapseAll,
  },
  {
    value: TreeActionEnum.UNSELECT_ALL,
    label: $t('ui.tree.unselect_all'),
    handler: handleMenuUnselected,
  },
];

function handleMenuExpandAll(_data: any) {
  const keys: (number | string)[] = [];
  const traverse = (nodes: any[] | undefined) => {
    if (!nodes || nodes.length === 0) return;
    for (const node of nodes) {
      if (node.children && node.children.length > 0) {
        if (node.key !== undefined && node.key !== null) keys.push(node.key);
        traverse(node.children);
      }
    }
  };
  traverse(treeData.value as any[]);
  expandedKeys.value = keys;
  autoExpandParent.value = true;
}

function handleMenuCollapseAll(_data: any) {
  expandedKeys.value = [];
  autoExpandParent.value = false;
}

function handleMenuUnselected(_data: any) {
  selectedKeys.value = [];
}

function handleExpandNode(keys: (number | string)[]) {
  expandedKeys.value = keys;
  autoExpandParent.value = true;
}

function handleSelectNode(keys: (number | string)[]) {
  selectedKeys.value = keys;
}

// 搜索：命中节点的祖先链全部展开（org-list 同款收集逻辑）
watch(searchValue, (val) => {
  const q = String(val ?? '')
    .trim()
    .toLowerCase();
  if (!q) {
    expandedKeys.value = [];
    autoExpandParent.value = false;
    return;
  }
  const parentKeys = new Set<number | string>();
  const collect = (
    nodes: any[] | undefined,
    parents: (number | string)[] = [],
  ) => {
    if (!nodes || nodes.length === 0) return;
    for (const node of nodes) {
      const title = String(node.title ?? '').toLowerCase();
      const key = node.key as number | string;
      if (title.includes(q)) {
        parents.forEach((p) => parentKeys.add(p));
      }
      collect(node.children, [...parents, key]);
    }
  };
  collect(treeData.value as any[]);
  expandedKeys.value = [...parentKeys];
  autoExpandParent.value = true;
});

// ── 选中角色详情与挂靠调整 ──

const selectedRole = computed<null | Role>(() => {
  const key = selectedKeys.value[0];
  if (key === undefined) return null;
  return roles.value.find((r) => String(r.id) === String(key)) ?? null;
});

const editParent = ref<string | undefined>(undefined);
const saving = ref(false);

const parentOptions = computed(() =>
  roles.value
    .filter((r) => String(r.id) !== String(selectedRole.value?.id))
    .map((r) => ({
      label: `${r.name ?? ''} (${r.code ?? ''})`,
      value: String(r.id),
    })),
);

function openReparent() {
  editParent.value =
    selectedRole.value?.parentId && selectedRole.value.parentId !== '0'
      ? selectedRole.value.parentId
      : undefined;
}

async function saveParent() {
  if (!selectedRole.value) return;
  saving.value = true;
  try {
    await updateRole({
      id: Number(selectedRole.value.id),
      values: {
        id: String(selectedRole.value.id),
        parentId: editParent.value ?? '0',
      },
    });
    notification.success({ message: $t('page.roleTree.moveSuccess') });
    await load();
    // 重挂靠后回显选中节点
    selectedKeys.value = [String(selectedRole.value.id)];
  } catch {
    notification.error({ message: $t('page.roleTree.moveFailed') });
  } finally {
    saving.value = false;
  }
}

function handleEditRole() {
  if (!selectedRole.value) return;
  drawerApi.setData({ create: false, row: { ...selectedRole.value } });
  drawerApi.open();
}

onMounted(load);
</script>

<template>
  <ColPage
    auto-content-height
    :left-collapsed-width="0"
    :left-collapsible="false"
    :left-max-width="40"
    :left-min-width="20"
    :left-width="30"
    :right-width="70"
    resizable
    split-handle
    split-line
  >
    <template #left>
      <div class="dept-container m-3 mb-0 h-full">
        <a-card class="card-flat">
          <a-space direction="vertical" class="space-full">
            <a-space-compact block class="input-row">
              <div class="input-label">
                {{ $t('page.roleTree.moduleName') }}
              </div>
              <a-input-search
                allow-clear
                class="search-input"
                size="middle"
                v-model:value="searchValue"
                :placeholder="$t('ui.input-search.placeholder')"
              />
              <VbenDropdownMenu
                :modal="false"
                :menus="toolbarList"
                class="dropdown-right"
              >
                <VbenIconButton>
                  <LucideEllipsisVertical />
                </VbenIconButton>
              </VbenDropdownMenu>
            </a-space-compact>
          </a-space>
        </a-card>

        <a-tree
          :auto-expand-parent="autoExpandParent"
          :block-node="true"
          :expanded-keys="expandedKeys"
          :selected-keys="selectedKeys"
          :tree-data="treeData"
          class="h-full w-full"
          @expand="handleExpandNode"
          @select="handleSelectNode"
        >
          <template #title="{ dataRef }">
            <span
              v-if="
                searchValue && nodeTitle(dataRef.role).indexOf(searchValue) > -1
              "
            >
              {{
                nodeTitle(dataRef.role).substring(
                  0,
                  nodeTitle(dataRef.role).indexOf(searchValue),
                )
              }}
              <span style="color: #f50">{{ searchValue }}</span>
              {{
                nodeTitle(dataRef.role).substring(
                  nodeTitle(dataRef.role).indexOf(searchValue) +
                    searchValue.length,
                )
              }}
            </span>
            <span v-else>{{ nodeTitle(dataRef.role) }}</span>
            <Tag v-if="orphanIds.has(String(dataRef.key))" color="orange">
              {{ $t('page.roleTree.orphan') }}
            </Tag>
          </template>
        </a-tree>
      </div>
    </template>

    <div class="m-3 flex flex-col gap-3">
      <Card :loading="loading" :title="$t('page.roleTree.moduleName')">
        <template #extra>
          <Button @click="load">
            <LucideRefreshCw class="mr-1" />
            {{ $t('page.roleTree.refresh') }}
          </Button>
        </template>
        <p class="text-muted-foreground text-sm">
          {{ $t('page.roleTree.tip') }}
        </p>
      </Card>

      <Card
        v-if="selectedRole"
        :title="
          $t('page.roleTree.selected', {
            name: selectedRole.name ?? selectedRole.code,
          })
        "
      >
        <Descriptions :column="2" size="small">
          <Descriptions.Item :label="$t('page.roleTree.colCode')">
            {{ selectedRole.code }}
          </Descriptions.Item>
          <Descriptions.Item :label="$t('page.roleTree.colParent')">
            {{
              roles.find((r) => String(r.id) === String(selectedRole?.parentId))
                ?.name ?? $t('page.roleTree.topLevel')
            }}
            <Tag
              v-if="orphanIds.has(String(selectedRole.id))"
              class="ml-1"
              color="orange"
            >
              {{ $t('page.roleTree.orphan') }}
            </Tag>
          </Descriptions.Item>
          <Descriptions.Item :label="$t('page.roleTree.colStatus')">
            <Tag :color="selectedRole.status === 'ON' ? 'green' : 'red'">
              {{
                selectedRole.status === 'ON'
                  ? $t('page.dynamicGroup.enabled')
                  : $t('page.roleTree.disabled')
              }}
            </Tag>
          </Descriptions.Item>
          <Descriptions.Item :label="$t('page.roleTree.colDesc')">
            {{ selectedRole.description ?? '-' }}
          </Descriptions.Item>
        </Descriptions>

        <div class="mt-3 flex items-center gap-2">
          <Select
            v-model:value="editParent"
            :allow-clear="true"
            :options="parentOptions"
            :placeholder="$t('page.roleTree.parentPlaceholder')"
            style="min-width: 240px"
            @focus="openReparent"
          />
          <Button :loading="saving" type="primary" @click="saveParent">
            {{ $t('ui.button.save') }}
          </Button>
          <Button @click="handleEditRole">
            <LucideFilePenLine class="mr-1" />
            {{ $t('ui.button.edit') }}
          </Button>
        </div>
        <p class="text-muted-foreground mt-2 text-sm">
          {{ $t('page.roleTree.moveTip') }}
        </p>
      </Card>

      <Card v-else :title="$t('page.roleTree.pickHint')">
        <a-empty :description="$t('page.roleTree.pickEmpty')" />
      </Card>
      <Drawer />
    </div>
  </ColPage>
</template>

<style lang="less" scoped>
.dept-container {
  display: flex;
  flex-direction: column;
  height: 100%;
  overflow: hidden;
  min-height: 0;
}

.input-row {
  display: flex;
  align-items: center;
  width: 100%;
  gap: 8px;
  padding: 6px 8px;
  box-sizing: border-box;
}

.input-label {
  font-weight: 500;
  white-space: nowrap;
  text-align: left;
}

.search-input {
  flex: 1 1 0;
  min-width: 0;
  width: 100%;
}

.dropdown-right {
  flex: 0 0 auto;
  margin-left: 8px;
}

.card-flat {
  display: flex;
  flex-direction: column;
  width: 100%;
  flex: 0 0 auto;
  box-sizing: border-box;
  border: 1px solid rgba(0, 0, 0, 0.06);
  border-radius: 8px;
  box-shadow: 0 1px 2px rgba(0, 0, 0, 0.04);
  overflow: hidden;
  padding: 8px;
}

.card-flat :deep(.ant-card-body) {
  padding: 0;
  display: flex;
  flex-direction: column;
  justify-content: center;
  align-items: stretch;
  width: 100%;
  box-sizing: border-box;
}

.space-full {
  flex: 0 1 auto;
  min-width: 0;
  width: 100%;
}

.dept-container > :deep(.ant-tree) {
  flex: 1 1 auto;
  min-height: 0;
  width: 100%;
}
</style>
