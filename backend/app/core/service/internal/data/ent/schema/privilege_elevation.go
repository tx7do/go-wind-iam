package schema

import (
	"entgo.io/ent"
	"entgo.io/ent/dialect/entsql"
	"entgo.io/ent/schema"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"
	"github.com/tx7do/go-crud/entgo/mixin"
)

// PrivilegeElevation 特权激活申请（JIT / PIM 式）。
//
// 用户平时只有基础角色，需要时临时申请一个高权限角色，经审批（可选）后在
// 限定时间窗内生效，到期自动回收。生效期间以「带有效期的角色绑定」
// （sys_user_roles.source = JIT）落库，到期由 Expire 回收。
type PrivilegeElevation struct {
	ent.Schema
}

func (PrivilegeElevation) Annotations() []schema.Annotation {
	return []schema.Annotation{
		entsql.Annotation{
			Table:     "sys_privilege_elevations",
			Charset:   "utf8mb4",
			Collation: "utf8mb4_bin",
		},
		entsql.WithComments(true),
		schema.Comment("特权激活申请表"),
	}
}

// Fields of the PrivilegeElevation.
func (PrivilegeElevation) Fields() []ent.Field {
	return []ent.Field{
		field.Int64("tenant_id").
			Comment("租户ID").
			Optional().
			Nillable(),

		field.Int64("user_id").
			Comment("申请人用户ID").
			Optional().
			Nillable(),

		field.Int64("role_id").
			Comment("临时激活的角色ID").
			Optional().
			Nillable(),

		field.Enum("status").
			Comment("激活状态").
			NamedValues(
				"Pending", "PENDING",
				"Approved", "APPROVED",
				"Rejected", "REJECTED",
				"Revoked", "REVOKED",
				"Expired", "EXPIRED",
			).
			Default("PENDING").
			Optional().
			Nillable(),

		field.String("reason").
			Comment("申请理由").
			MaxLen(512).
			Optional().
			Nillable(),

		field.String("approve_comment").
			Comment("审批意见").
			MaxLen(512).
			Optional().
			Nillable(),

		field.Int64("approver_id").
			Comment("审批人用户ID").
			Optional().
			Nillable(),

		field.Time("approved_at").
			Comment("审批时间").
			Optional().
			Nillable(),

		field.Time("start_at").
			Comment("生效时间").
			Optional().
			Nillable(),

		field.Time("expires_at").
			Comment("到期时间").
			Optional().
			Nillable(),

		field.Int32("duration_minutes").
			Comment("申请的最长激活时长（分钟）").
			Default(60).
			Optional().
			Nillable(),

		field.Bool("require_approval").
			Comment("是否需要审批").
			Default(true).
			Optional().
			Nillable(),

		field.Time("notified_at").
			Comment("到期提醒发送时间（提醒只发一次；空=未提醒）").
			Optional().
			Nillable(),
	}
}

// Mixin of the PrivilegeElevation.
func (PrivilegeElevation) Mixin() []ent.Mixin {
	return []ent.Mixin{
		mixin.AutoIncrementId64{},
		mixin.TimeAt{},
		mixin.OperatorID64{},
	}
}

// Indexes of the PrivilegeElevation.
func (PrivilegeElevation) Indexes() []ent.Index {
	return []ent.Index{
		index.Fields("tenant_id", "user_id", "status").
			StorageKey("idx_elevation_tenant_user_status"),

		index.Fields("status", "expires_at").
			StorageKey("idx_elevation_status_expires"),

		index.Fields("role_id").
			StorageKey("idx_elevation_role"),
	}
}
