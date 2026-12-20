<script lang="ts" setup>
import type { VxeGridProps } from '#/adapter/vxe-table';
import type { identityservicev1_User as User } from '#/generated/api/admin/service/v1';

import { computed, onMounted, ref } from 'vue';

import { $t } from '@vben/locales';

import {
  Alert,
  Button,
  Descriptions,
  message,
  Modal,
  Select,
  Space,
  Tag,
  Upload,
} from 'ant-design-vue';

import { useVbenVxeGrid } from '#/adapter/vxe-table';
import { batchCreateUsersApi, fetchListRoles, PaginationQuery } from '#/api';
import { useUserViewStore } from '#/views/app/opm/user/user-view.state';

const props = defineProps<{
  open: boolean;
}>();

const emit = defineEmits<{
  (e: 'success'): void;
  (e: 'update:open', value: boolean): void;
}>();

const userViewStore = useUserViewStore();

// ── 模板表头 ──
const TEMPLATE_HEADERS = [
  'username',
  'password',
  'nickname',
  'realname',
  'email',
  'mobile',
  'gender',
  'description',
];
const TEMPLATE_CONTENT = `${TEMPLATE_HEADERS.join(',')}\nzhangsan,Passw0rd!123,张三,张三,zhangsan@example.com,13800000000,MALE,示例用户\n`;

const parseErrors = ref<string[]>([]);
const rows = ref<Record<string, string>[]>([]);
const roleIds = ref<number[]>([]);
const roleOptions = ref<{ label: string; value: number }[]>([]);
const submitting = ref(false);
const result = ref<{
  created: number;
  failed: number;
  total: number;
} | null>(null);

// CSV 预览：本地数据走 proxy 形状做客户端分页（每页 5 行，与原行为一致）
const previewGridOptions: VxeGridProps<Record<string, string>> = {
  toolbarConfig: {
    custom: false,
    export: false,
    import: false,
    refresh: false,
    zoom: false,
  },
  pagerConfig: { pageSize: 5 },
  rowConfig: { isHover: true },
  stripe: true,
  proxyConfig: {
    ajax: {
      query: async ({ page }) => {
        const all = rows.value;
        const start = (page.currentPage - 1) * page.pageSize;
        return {
          items: all.slice(start, start + page.pageSize),
          total: all.length,
        };
      },
    },
  },
  columns: [
    { title: '用户名', field: 'username' },
    { title: '密码', field: 'password' },
    { title: '昵称', field: 'nickname' },
    { title: '姓名', field: 'realname' },
    { title: '邮箱', field: 'email' },
    { title: '手机号', field: 'mobile' },
    { title: '性别', field: 'gender' },
    { title: '备注', field: 'description' },
  ],
};

const [PreviewGrid, previewGridApi] = useVbenVxeGrid({
  gridOptions: previewGridOptions,
});

const rolePlaceholder = computed(() => $t('page.user.form.role') || '角色');

/** 下载 CSV 模板（带 BOM，Excel 直接打开不乱码）。 */
function downloadTemplate() {
  const blob = new Blob([`\uFEFF${TEMPLATE_CONTENT}`], {
    type: 'text/csv;charset=utf-8',
  });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = 'user-import-template.csv';
  a.click();
  URL.revokeObjectURL(url);
}

/** 简单 CSV 解析：支持双引号包裹与逗号转义，忽略空行。 */
function parseCsv(text: string): Record<string, string>[] {
  const lines = text
    .replace(/^\uFEFF/, '')
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.length > 0);
  if (lines.length === 0) return [];

  const parseLine = (line: string): string[] => {
    const out: string[] = [];
    let cur = '';
    let quoted = false;
    for (let i = 0; i < line.length; i++) {
      const ch = line[i];
      if (quoted) {
        if (ch === '"') {
          if (line[i + 1] === '"') {
            cur += '"';
            i++;
          } else {
            quoted = false;
          }
        } else {
          cur += ch;
        }
      } else if (ch === '"') {
        quoted = true;
      } else if (ch === ',') {
        out.push(cur.trim());
        cur = '';
      } else {
        cur += ch;
      }
    }
    out.push(cur.trim());
    return out;
  };

  const header = parseLine(lines[0]!).map((h) => h.toLowerCase());
  const data: Record<string, string>[] = [];
  for (let i = 1; i < lines.length; i++) {
    const cells = parseLine(lines[i]!);
    const row: Record<string, string> = {};
    header.forEach((h, idx) => {
      row[h] = (cells[idx] ?? '').trim();
    });
    data.push(row);
  }
  return data;
}

/** 读取文件并解析为行数据。 */
function readFile(file: File) {
  parseErrors.value = [];
  rows.value = [];
  result.value = null;

  const reader = new FileReader();
  reader.addEventListener('load', () => {
    const parsed = parseCsv(String(reader.result ?? ''));
    if (parsed.length === 0) {
      parseErrors.value = ['文件为空，未解析到数据行'];
      return;
    }
    const errors: string[] = [];
    parsed.forEach((row, idx) => {
      const lineNo = idx + 2;
      if (!row.username) errors.push(`第 ${lineNo} 行：缺少 username`);
      if (!row.password) errors.push(`第 ${lineNo} 行：缺少 password`);
    });
    parseErrors.value = errors;
    rows.value = parsed;
    // 重新解析后回第一页刷新预览
    void previewGridApi.query();
  });
  reader.readAsText(file, 'utf8');
}

/** 加载可选角色（当前租户下启用中的角色）。 */
async function loadRoles() {
  try {
    const res = await fetchListRoles(
      new PaginationQuery({
        paging: { page: 1, pageSize: 500 },
        formValues: {
          status: 'ON',
          tenant_id: userViewStore.currentTenantId ?? 0,
          type__not: 'TEMPLATE',
        },
      }),
    );
    roleOptions.value = (res.items ?? []).map((r: any) => ({
      label: r.name,
      value: Number(r.id),
    }));
  } catch {
    roleOptions.value = [];
  }
}

/** 提交批量创建。 */
async function handleSubmit() {
  if (rows.value.length === 0) {
    message.warning('请先选择 CSV 文件');
    return;
  }
  if (roleIds.value.length === 0) {
    message.warning('请选择至少一个角色');
    return;
  }
  if (parseErrors.value.length > 0) {
    message.warning('请先修正解析错误');
    return;
  }

  submitting.value = true;
  try {
    const items = rows.value.map((row) => ({
      username: row.username,
      password: row.password,
      nickname: row.nickname || undefined,
      realname: row.realname || undefined,
      email: row.email || undefined,
      mobile: row.mobile || undefined,
      gender: (row.gender as User['gender']) || undefined,
      description: row.description || undefined,
      roleIds: roleIds.value,
    }));
    const resp = await batchCreateUsersApi({
      items: items as unknown as User[],
    });
    const created = resp.createdIds?.length ?? 0;
    result.value = {
      created,
      failed: items.length - created,
      total: items.length,
    };
    if (created > 0) {
      message.success(`成功导入 ${created} 个用户`);
      emit('success');
    }
  } finally {
    submitting.value = false;
  }
}

onMounted(loadRoles);

function close() {
  emit('update:open', false);
}
</script>

<template>
  <Modal
    :confirm-loading="submitting"
    :mask-closable="false"
    :open="props.open"
    :title="$t('page.user.button.import')"
    :width="860"
    @cancel="close"
    @ok="handleSubmit"
  >
    <Space direction="vertical" class="w-full" :size="12">
      <Alert message="导入说明" show-icon type="info">
        <template #description>
          <div>
            1. 下载模板并按列填写（username、password 必填，其余可选）； 2.
            每行一个用户，留空的列会保持为空； 3.
            所有导入用户统一分配下方所选角色。
          </div>
        </template>
      </Alert>

      <Space>
        <Button @click="downloadTemplate">下载 CSV 模板</Button>
        <Upload
          accept=".csv,text/csv"
          :before-upload="() => false"
          :file-list="[]"
          :multiple="false"
          @change="(info: any) => info.file && readFile(info.file as File)"
        >
          <Button>选择 CSV 文件</Button>
        </Upload>
        <span v-if="rows.length > 0" class="text-gray-500">
          已解析 {{ rows.length }} 行
        </span>
      </Space>

      <div class="flex items-center gap-2">
        <span class="shrink-0">分配角色：</span>
        <Select
          v-model:value="roleIds"
          :options="roleOptions"
          :placeholder="rolePlaceholder"
          mode="multiple"
          allow-clear
          class="w-full"
          option-filter-prop="label"
          show-search
        />
      </div>

      <Alert
        v-if="parseErrors.length > 0"
        :message="`发现 ${parseErrors.length} 处问题`"
        show-icon
        type="warning"
      >
        <template #description>
          <div v-for="(err, i) in parseErrors.slice(0, 5)" :key="i">
            {{ err }}
          </div>
        </template>
      </Alert>

      <PreviewGrid v-if="rows.length > 0" class="w-full" />

      <Descriptions v-if="result" bordered :column="3" size="small">
        <Descriptions.Item label="总行数">{{ result.total }}</Descriptions.Item>
        <Descriptions.Item label="成功">
          <Tag color="success">{{ result.created }}</Tag>
        </Descriptions.Item>
        <Descriptions.Item label="失败">
          <Tag :color="result.failed > 0 ? 'error' : 'default'">
            {{ result.failed }}
          </Tag>
        </Descriptions.Item>
      </Descriptions>
    </Space>
  </Modal>
</template>
