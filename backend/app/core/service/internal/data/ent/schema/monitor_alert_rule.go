package schema

import (
	"entgo.io/ent"
	"entgo.io/ent/dialect/entsql"
	"entgo.io/ent/schema"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"

	"github.com/tx7do/go-crud/entgo/mixin"
)

// MonitorAlertRule holds the schema definition for the MonitorAlertRule entity.
//
// 监控告警规则表：指标 + 比较器 + 阈值（+ 窗口/冷却）构成一条判定式，
// 由 asynq 周期任务「monitor_alert_scan」周期评估；越限且过了冷却期就发
// 站内信给接收人并盖 last_fired_at。与通知路由表一样属于平台级配置，
// 不挂租户谓词。
type MonitorAlertRule struct {
	ent.Schema
}

func (MonitorAlertRule) Annotations() []schema.Annotation {
	return []schema.Annotation{
		entsql.Annotation{
			Table:     "sys_monitor_alert_rules",
			Charset:   "utf8mb4",
			Collation: "utf8mb4_bin",
		},
		entsql.WithComments(true),
		schema.Comment("监控告警规则表（指标阈值判定 + 冷却去重）"),
	}
}

// Fields of the MonitorAlertRule.
func (MonitorAlertRule) Fields() []ent.Field {
	return []ent.Field{
		field.String("name").
			Comment("规则名").
			MaxLen(64).
			NotEmpty().
			Unique(),
		field.Enum("metric").
			Comment("监控指标").
			NamedValues(
				"MetricFailedLogins", "METRIC_FAILED_LOGINS",
				"MetricHighRiskEvents", "METRIC_HIGH_RISK_EVENTS",
				"MetricActiveSessions", "METRIC_ACTIVE_SESSIONS",
			).
			Default("METRIC_FAILED_LOGINS").
			Optional().
			Nillable(),
		field.Enum("comparator").
			Comment("比较器").
			NamedValues(
				"ComparatorGt", "COMPARATOR_GT",
				"ComparatorGte", "COMPARATOR_GTE",
				"ComparatorLt", "COMPARATOR_LT",
				"ComparatorLte", "COMPARATOR_LTE",
			).
			Default("COMPARATOR_GTE").
			Optional().
			Nillable(),
		field.Int32("threshold").
			Comment("阈值").
			Default(0),
		field.Int32("window_minutes").
			Comment("统计窗口（分钟；ACTIVE_SESSIONS 忽略）").
			Default(60),
		field.Enum("severity").
			Comment("告警严重级别").
			NamedValues(
				"SeverityInfo", "SEVERITY_INFO",
				"SeverityWarning", "SEVERITY_WARNING",
				"SeverityCritical", "SEVERITY_CRITICAL",
			).
			Default("SEVERITY_WARNING").
			Optional().
			Nillable(),
		field.Int32("cooldown_minutes").
			Comment("告警冷却（分钟）").
			Default(60),
		field.Time("last_fired_at").
			Comment("上次触发时间（冷却判断依据）").
			Optional().
			Nillable(),
		field.Int64("recipient_user_id").
			Comment("接收人用户 ID（0 = 平台管理员 admin）").
			Default(0),
	}
}

// Mixin of the MonitorAlertRule.
func (MonitorAlertRule) Mixin() []ent.Mixin {
	return []ent.Mixin{
		mixin.AutoIncrementId64{},
		mixin.TimeAt{},
		mixin.OperatorID64{},
		mixin.IsEnabled{},
		mixin.Remark{},
	}
}

// Indexes of the MonitorAlertRule.
func (MonitorAlertRule) Indexes() []ent.Index {
	return []ent.Index{
		index.Fields("metric", "is_enabled"),
	}
}
