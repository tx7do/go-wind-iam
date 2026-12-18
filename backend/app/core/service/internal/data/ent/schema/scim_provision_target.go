package schema

import (
	"entgo.io/ent"
	"entgo.io/ent/dialect/entsql"
	"entgo.io/ent/schema"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"

	"github.com/tx7do/go-crud/entgo/mixin"
)

// ScimProvisionTarget SCIM 出向推送目标（Outbound Provisioning）。
//
// 一行 = 一个下游应用（CRM / HR / 内部系统等）的 SCIM 2.0 端点。
// 平台在用户/组变更时主动把变更推给下游（SCIM 客户端角色）。
// token 存密文（AES），避免明文落库。
type ScimProvisionTarget struct {
	ent.Schema
}

func (ScimProvisionTarget) Annotations() []schema.Annotation {
	return []schema.Annotation{
		entsql.Annotation{
			Table:     "sys_scim_provision_targets",
			Charset:   "utf8mb4",
			Collation: "utf8mb4_bin",
		},
		entsql.WithComments(true),
		schema.Comment("SCIM 出向推送目标表"),
	}
}

// Fields of the ScimProvisionTarget.
func (ScimProvisionTarget) Fields() []ent.Field {
	return []ent.Field{
		field.String("name").
			Comment("目标名称（如 crm-prod）").
			MaxLen(128).
			NotEmpty(),

		field.String("base_url").
			Comment("下游 SCIM 2.0 根地址（如 https://crm.example.com/scim/v2）").
			MaxLen(512).
			NotEmpty(),

		field.String("token").
			Comment("下游 SCIM Bearer Token（密文存储）").
			MaxLen(1024).
			Optional(),

		field.Bool("enabled").
			Comment("是否启用").
			Default(true),

		field.Time("last_synced_at").
			Comment("最近一次成功推送时间").
			Optional().
			Nillable(),

		field.String("last_error").
			Comment("最近一次推送错误信息").
			MaxLen(512).
			Optional(),

		// 推送范围：只推指定组织单元下的用户；为空表示全租户
		field.Int64("org_unit_id").
			Comment("推送范围：仅该组织单元下的用户（0=全租户）").
			Default(0),
	}
}

// Mixin of the ScimProvisionTarget.
func (ScimProvisionTarget) Mixin() []ent.Mixin {
	return []ent.Mixin{
		mixin.TimeAt{},
		mixin.AutoIncrementId64{},
		mixin.TenantID[int64]{},
	}
}

// Indexes of the ScimProvisionTarget.
func (ScimProvisionTarget) Indexes() []ent.Index {
	return []ent.Index{
		index.Fields("tenant_id", "name").Unique(),
		index.Fields("tenant_id", "enabled"),
	}
}
