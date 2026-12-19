package schema

import (
	"entgo.io/ent"
	"entgo.io/ent/dialect/entsql"
	"entgo.io/ent/schema"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"

	"github.com/tx7do/go-crud/entgo/mixin"
)

// RiskEvent 自适应风控判定事件表。
//
// 每次登录风控判定命中（Level > None）落一行：等级、分值、命中信号、
// 是否降级为仅观察、放行/拒绝结论。供管理面「风控事件」列表回溯
// （阈值守观察模式跑灰度时，这里是误伤分析的原始数据）。
// 与登录审计（login_audit_log）互补：那边记「登录了没有」，这边记「为什么」。
type RiskEvent struct {
	ent.Schema
}

func (RiskEvent) Annotations() []schema.Annotation {
	return []schema.Annotation{
		entsql.Annotation{
			Table:     "sys_risk_events",
			Charset:   "utf8mb4",
			Collation: "utf8mb4_bin",
		},
		entsql.WithComments(true),
		schema.Comment("自适应风控判定事件表"),
	}
}

func (RiskEvent) Fields() []ent.Field {
	return []ent.Field{
		field.Int64("user_id").
			Comment("用户ID（预认证探测可为 0）").
			Optional().
			Nillable(),

		field.String("username").
			Comment("登录标识（用户名/邮箱/手机号）").
			MaxLen(191).
			Optional().
			Nillable(),

		field.String("ip").
			Comment("来源 IP").
			MaxLen(64).
			Optional().
			Nillable(),

		field.String("user_agent").
			Comment("客户端 UA（截断存储）").
			MaxLen(512).
			Optional().
			Nillable(),

		field.String("device_fingerprint").
			Comment("设备指纹（device_id，可空）").
			MaxLen(128).
			Optional().
			Nillable(),

		field.String("level").
			Comment("风险等级: none/low/medium/high").
			MaxLen(16).
			Optional().
			Nillable(),

		field.Int32("score").
			Comment("评分（社区版评分型评估器；企业版可为 0）").
			Default(0).
			Optional().
			Nillable(),

		field.String("reason").
			Comment("命中信号（failed_attempts,distinct_ips,...）").
			MaxLen(256).
			Optional().
			Nillable(),

		field.Bool("deny").
			Comment("本次登录被拒绝").
			Default(false).
			Optional().
			Nillable(),

		field.Bool("require_mfa").
			Comment("本次登录要求增强认证").
			Default(false).
			Optional().
			Nillable(),

		field.Bool("observe_only").
			Comment("仅观察模式降级（判定命中但放行）").
			Default(false).
			Optional().
			Nillable(),
	}
}

func (RiskEvent) Mixin() []ent.Mixin {
	return []ent.Mixin{
		mixin.AutoIncrementId64{},
		mixin.CreatedAt{},
		mixin.TenantID[int64]{},
	}
}

func (RiskEvent) Indexes() []ent.Index {
	return []ent.Index{
		// 多租户 + 时间（管理面按时间倒序分页）
		index.Fields("tenant_id", "created_at").
			StorageKey("idx_risk_event_tenant_created_at"),

		// 多租户 + 用户 + 时间（回溯某用户的风控历史）
		index.Fields("tenant_id", "user_id", "created_at").
			StorageKey("idx_risk_event_tenant_user_created_at"),

		// 多租户 + 等级 + 时间（只看高危/被拒）
		index.Fields("tenant_id", "level", "created_at").
			StorageKey("idx_risk_event_tenant_level_created_at"),
	}
}
