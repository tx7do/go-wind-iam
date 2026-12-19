package schema

import (
	"entgo.io/ent"
	"entgo.io/ent/dialect/entsql"
	"entgo.io/ent/schema"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"

	"github.com/tx7do/go-crud/entgo/mixin"
)

// HookDelivery Hook/Action 派发记录表。
//
// 每次事件派发的**每个动作**落一行（一次派发 N 个动作 = N 行）：
// 事件类型 / 动作名 / 租户 / 触发者 / 主体 / 成败 / 错误 / 耗时。
// 与进程内环形缓冲（pkg/hook History，重启即清空）互补，这里是持久化事实，
// 供管理面「派发记录」按事件类型过滤、分页回溯。
type HookDelivery struct {
	ent.Schema
}

func (HookDelivery) Annotations() []schema.Annotation {
	return []schema.Annotation{
		entsql.Annotation{
			Table:     "sys_hook_deliveries",
			Charset:   "utf8mb4",
			Collation: "utf8mb4_bin",
		},
		entsql.WithComments(true),
		schema.Comment("Hook/Action 派发记录表"),
	}
}

func (HookDelivery) Fields() []ent.Field {
	return []ent.Field{
		field.String("event_type").
			Comment("事件类型（user_created 等）").
			MaxLen(64).
			Optional().
			Nillable(),

		field.String("action").
			Comment("动作名（注册的钩子动作）").
			MaxLen(64).
			Optional().
			Nillable(),

		field.Int64("actor_id").
			Comment("触发事件的用户（操作者/登录者）").
			Optional().
			Nillable(),

		field.Int64("subject_id").
			Comment("事件主体（被操作对象ID）").
			Optional().
			Nillable(),

		field.Bool("success").
			Comment("动作执行是否成功").
			Default(false).
			Optional().
			Nillable(),

		field.String("error").
			Comment("失败原因（成功为空）").
			MaxLen(512).
			Optional().
			Nillable(),

		field.Int64("duration_ms").
			Comment("执行耗时（毫秒）").
			Default(0).
			Optional().
			Nillable(),
	}
}

func (HookDelivery) Mixin() []ent.Mixin {
	return []ent.Mixin{
		mixin.AutoIncrementId64{},
		mixin.CreatedAt{},
		mixin.TenantID[int64]{},
	}
}

func (HookDelivery) Indexes() []ent.Index {
	return []ent.Index{
		// 多租户 + 时间（派发记录按时间倒序分页）
		index.Fields("tenant_id", "created_at").
			StorageKey("idx_hook_delivery_tenant_created_at"),

		// 事件类型 + 时间（按事件类型过滤回溯）
		index.Fields("event_type", "created_at").
			StorageKey("idx_hook_delivery_event_created_at"),

		// 动作 + 时间（定位某个动作的失败）
		index.Fields("action", "created_at").
			StorageKey("idx_hook_delivery_action_created_at"),
	}
}
