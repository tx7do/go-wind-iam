<script lang="ts" setup>
import { computed } from 'vue';

import { $t } from '#/locales';

defineOptions({ name: 'AuditDataDiff' });

/**
 * 操作审计 before/after 字段级 diff 视图：
 * 两侧 JSON 解析为扁平对象后按 key 并集逐行对比——
 * 新增(绿) / 删除(红) / 变更(旧值划线→新值) / 不变(灰)。
 * 一侧缺失或非 JSON 对象时整段回退为原文展示。
 */
const props = defineProps<{
  after?: string;
  before?: string;
}>();

interface DiffRow {
  key: string;
  kind: 'added' | 'changed' | 'removed' | 'same';
  newV: string;
  oldV: string;
}

function flatten(
  value: unknown,
  prefix = '',
  out: Record<string, string> = {},
) {
  if (value !== null && typeof value === 'object' && !Array.isArray(value)) {
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      flatten(v, prefix ? `${prefix}.${k}` : k, out);
    }
  } else {
    out[prefix || '(root)'] =
      typeof value === 'string' ? value : JSON.stringify(value);
  }
  return out;
}

const rows = computed<DiffRow[]>(() => {
  const parse = (raw?: string): null | Record<string, string> => {
    if (!raw) return null;
    try {
      const parsed = JSON.parse(raw);
      if (parsed === null || typeof parsed !== 'object') return null;
      return flatten(parsed);
    } catch {
      return null;
    }
  };
  const before = parse(props.before);
  const after = parse(props.after);
  if (!before || !after) return [];

  const keys = [
    ...new Set([...Object.keys(after), ...Object.keys(before)]),
  ].sort();
  return keys.map((key) => {
    const oldV = before[key];
    const newV = after[key];
    let kind: DiffRow['kind'] = 'same';
    if (oldV === undefined) {
      kind = 'added';
    } else if (newV === undefined) {
      kind = 'removed';
    } else if (oldV !== newV) {
      kind = 'changed';
    }
    return { key, kind, newV: newV ?? '-', oldV: oldV ?? '-' };
  });
});

const fallback = computed(() => rows.value.length === 0);

const KIND_STYLE: Record<DiffRow['kind'], { color: string; label: string }> = {
  added: { color: 'green', label: 'page.diff.added' },
  changed: { color: 'blue', label: 'page.diff.changed' },
  removed: { color: 'red', label: 'page.diff.removed' },
  same: { color: 'default', label: 'page.diff.same' },
};
</script>

<template>
  <div v-if="fallback" class="flex flex-col gap-3">
    <div>
      <div class="text-muted-foreground mb-1 text-xs">
        {{ $t('page.operationAuditLog.beforeData') }}
      </div>
      <pre class="detail-pre">{{ before || '-' }}</pre>
    </div>
    <div>
      <div class="text-muted-foreground mb-1 text-xs">
        {{ $t('page.operationAuditLog.afterData') }}
      </div>
      <pre class="detail-pre">{{ after || '-' }}</pre>
    </div>
  </div>

  <div v-else class="overflow-x-auto">
    <table class="w-full text-left text-xs">
      <thead>
        <tr class="text-muted-foreground">
          <th class="w-10 pb-2 font-medium">%</th>
          <th class="w-52 pb-2 pr-3 font-medium">
            {{ $t('page.diff.field') }}
          </th>
          <th class="pb-2 pr-3 font-medium">{{ $t('page.diff.oldValue') }}</th>
          <th class="pb-2 font-medium">{{ $t('page.diff.newValue') }}</th>
        </tr>
      </thead>
      <tbody>
        <tr
          v-for="row in rows"
          :key="row.key"
          class="border-border border-t"
          :class="{
            'row-added': row.kind === 'added',
            'row-removed': row.kind === 'removed',
            'row-changed': row.kind === 'changed',
          }"
        >
          <td class="py-1.5 pr-2">
            <a-tag
              :bordered="false"
              :color="KIND_STYLE[row.kind].color"
              class="mr-0"
            >
              {{ $t(KIND_STYLE[row.kind].label) }}
            </a-tag>
          </td>
          <td class="py-1.5 pr-3 font-mono">{{ row.key }}</td>
          <td
            class="text-muted-foreground py-1.5 pr-3 font-mono"
            :class="{ 'line-through': row.kind === 'removed' }"
          >
            {{ row.oldV }}
          </td>
          <td
            class="py-1.5 font-mono"
            :class="{ 'text-success font-semibold': row.kind === 'added' }"
          >
            {{ row.newV }}
          </td>
        </tr>
      </tbody>
    </table>
  </div>
</template>

<style scoped>
.detail-pre {
  white-space: pre-wrap;
  word-break: break-all;
}

.row-added {
  background: hsl(var(--success) / 0.06);
}

.row-removed {
  background: hsl(var(--destructive) / 0.06);
}

.row-changed {
  background: hsl(var(--primary) / 0.05);
}
</style>
