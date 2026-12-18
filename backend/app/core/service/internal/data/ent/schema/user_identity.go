package schema

import (
	"entgo.io/ent"
	"entgo.io/ent/dialect/entsql"
	"entgo.io/ent/schema"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"

	"github.com/tx7do/go-crud/entgo/mixin"
)

// UserIdentity 用户与外部身份源的绑定（账号链接）。
//
// 一行 = 某用户在某身份源下的一条外部身份。一人可绑定多个身份源。
// (provider_id, external_id) 全局唯一：同一外部账号只能绑一个平台用户，
// 否则联邦登录无法判定该登录到哪个账号。
// 首次联邦登录时按邮箱自动匹配已有用户（或由调用方要求确认），
// 匹配不到则自动建号并链接。
type UserIdentity struct {
	ent.Schema
}

func (UserIdentity) Annotations() []schema.Annotation {
	return []schema.Annotation{
		entsql.Annotation{
			Table:     "sys_user_identities",
			Charset:   "utf8mb4",
			Collation: "utf8mb4_bin",
		},
		entsql.WithComments(true),
		schema.Comment("用户外部身份绑定表（账号链接）"),
	}
}

// Fields of the UserIdentity.
func (UserIdentity) Fields() []ent.Field {
	return []ent.Field{
		field.Int64("user_id").
			Comment("关联平台用户 ID").
			Positive(),

		field.Int64("provider_id").
			Comment("关联身份源 ID").
			Positive(),

		// 外部身份在 IdP 内的稳定唯一标识：OIDC/OAuth2 用 sub 或 user id，
		// SAML 用 NameID。不能只用 email：邮箱可变，且未必在 IdP 内唯一。
		field.String("external_id").
			Comment("外部身份在 IdP 内的唯一标识（OIDC sub / SAML NameID）").
			MaxLen(255).
			NotEmpty(),

		field.String("email").
			Comment("外部身份邮箱（仅展示与自动匹配用）").
			MaxLen(320).
			Optional(),

		field.String("username").
			Comment("外部身份用户名（仅展示用）").
			MaxLen(128).
			Optional(),

		field.String("display_name").
			Comment("外部身份显示名（仅展示用）").
			MaxLen(128).
			Optional(),

		field.String("avatar").
			Comment("外部身份头像地址").
			MaxLen(512).
			Optional(),

		// 原始属性快照（JSON）：SAML attribute / OIDC claims，便于排查与后续映射。
		field.String("raw_claims").
			Comment("首次/最近登录时的原始属性快照（JSON）").
			MaxLen(8192).
			Optional(),

		field.Time("linked_at").
			Comment("绑定时间").
			Nillable().
			Optional(),

		field.Time("last_login_at").
			Comment("最近一次通过该身份登录的时间").
			Nillable().
			Optional(),
	}
}

// Mixin of the UserIdentity.
func (UserIdentity) Mixin() []ent.Mixin {
	return []ent.Mixin{
		mixin.TimeAt{},
		mixin.AutoIncrementId64{},
		mixin.TenantID[int64]{},
	}
}

// Indexes of the UserIdentity.
func (UserIdentity) Indexes() []ent.Index {
	return []ent.Index{
		// 同一外部身份只能绑一个平台用户
		index.Fields("tenant_id", "provider_id", "external_id").
			Unique().
			StorageKey("idx_sys_user_identity_ext"),

		// 用户详情页列出其绑定的身份源
		index.Fields("tenant_id", "user_id").
			StorageKey("idx_sys_user_identity_uid"),

		// 按邮箱查已绑定身份（联邦登录自动匹配）
		index.Fields("tenant_id", "email").
			StorageKey("idx_sys_user_identity_email"),
	}
}

// Policy 租户变更防护。
func (UserIdentity) Policy() ent.Policy {
	return &TenantMutationGuardPolicy{}
}
