package schema

import (
	"entgo.io/ent"
	"entgo.io/ent/dialect/entsql"
	"entgo.io/ent/schema"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"
	"github.com/tx7do/go-crud/entgo/mixin"
)

// DynamicGroup 动态组（基于用户属性规则自动维护成员）。
//
// 一条动态组由 `rule`（JSON：{"match":"all|any","conditions":[{"field","op","value"}]}）
// 描述成员条件；命中规则的用户以角色绑定（source = DYNAMIC）的形式获得该组成员身份。
type DynamicGroup struct {
	ent.Schema
}

func (DynamicGroup) Annotations() []schema.Annotation {
	return []schema.Annotation{
		entsql.Annotation{
			Table:     "sys_dynamic_groups",
			Charset:   "utf8mb4",
			Collation: "utf8mb4_bin",
		},
		entsql.WithComments(true),
		schema.Comment("动态组表"),
	}
}

// Fields of the DynamicGroup.
func (DynamicGroup) Fields() []ent.Field {
	return []ent.Field{
		field.String("name").
			Comment("动态组名称").
			MaxLen(128).
			Optional().
			Nillable(),

		field.String("code").
			Comment("动态组编码").
			MaxLen(128).
			Optional().
			Nillable(),

		field.String("description").
			Comment("描述").
			MaxLen(512).
			Optional().
			Nillable(),

		field.String("rule").
			Comment("成员规则（JSON）").
			MaxLen(4096).
			Optional().
			Nillable(),

		field.Int64("role_id").
			Comment("命中后自动绑定的角色ID").
			Optional().
			Nillable(),

		field.Enum("status").
			Comment("状态").
			NamedValues(
				"Disabled", "DISABLED",
				"Enabled", "ENABLED",
			).
			Default("ENABLED").
			Optional().
			Nillable(),

		field.Time("last_reconciled_at").
			Comment("上次重算时间").
			Optional().
			Nillable(),

		field.Int32("member_count").
			Comment("上次重算命中的成员数").
			Default(0).
			Optional().
			Nillable(),

		field.Int64("tenant_id").
			Comment("租户ID（0=平台级）").
			Optional().
			Nillable(),
	}
}

// Mixin of the DynamicGroup.
func (DynamicGroup) Mixin() []ent.Mixin {
	return []ent.Mixin{
		mixin.AutoIncrementId64{},
		mixin.TimeAt{},
		mixin.OperatorID64{},
	}
}

// Indexes of the DynamicGroup.
func (DynamicGroup) Indexes() []ent.Index {
	return []ent.Index{
		index.Fields("tenant_id", "code").
			Unique().
			StorageKey("idx_dynamic_group_tenant_code"),

		index.Fields("tenant_id", "status").
			StorageKey("idx_dynamic_group_tenant_status"),

		index.Fields("role_id").
			StorageKey("idx_dynamic_group_role"),
	}
}
