package schema

import (
	"entgo.io/ent"
	"entgo.io/ent/dialect/entsql"
	"entgo.io/ent/schema"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"

	"github.com/tx7do/go-crud/entgo/mixin"
)

// ScimExternalID SCIM 外部标识映射。
//
// 一行 = 某个 SCIM 客户端（由 token 代表）中一条资源的 externalId 与平台资源的映射。
// SCIM 协议里 externalId 是「外部系统内的唯一 ID」，由客户端提供，平台需要据此
// 在增量同步时定位资源（而不是每次都用 userName 猜）。
//
// resource_type 区分 user / group：
//   - user  -> resource_id 指向 sys_users.id
//   - group -> resource_id 指向 sys_org_units.id
//
// (tenant_id, resource_type, external_id) 唯一：同一租户同一类型下 externalId 不能重复。
type ScimExternalID struct {
	ent.Schema
}

func (ScimExternalID) Annotations() []schema.Annotation {
	return []schema.Annotation{
		entsql.Annotation{
			Table:     "sys_scim_external_ids",
			Charset:   "utf8mb4",
			Collation: "utf8mb4_bin",
		},
		entsql.WithComments(true),
		schema.Comment("SCIM 外部标识映射表"),
	}
}

// Fields of the ScimExternalID.
func (ScimExternalID) Fields() []ent.Field {
	return []ent.Field{
		field.String("resource_type").
			Comment("资源类型：user / group").
			MaxLen(16).
			NotEmpty().
			Immutable(),

		field.Int64("resource_id").
			Comment("平台资源 ID（user -> sys_users.id，group -> sys_org_units.id）").
			Positive(),

		field.String("external_id").
			Comment("外部系统内的唯一标识（SCIM externalId）").
			MaxLen(255).
			NotEmpty(),
	}
}

// Mixin of the ScimExternalID.
func (ScimExternalID) Mixin() []ent.Mixin {
	return []ent.Mixin{
		mixin.TimeAt{},
		mixin.AutoIncrementId64{},
		mixin.TenantID[int64]{},
	}
}

// Indexes of the ScimExternalID.
func (ScimExternalID) Indexes() []ent.Index {
	return []ent.Index{
		index.Fields("tenant_id", "resource_type", "external_id").Unique(),
		index.Fields("tenant_id", "resource_type", "resource_id"),
	}
}
