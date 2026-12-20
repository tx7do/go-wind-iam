package schema

import (
	"entgo.io/ent"
	"entgo.io/ent/dialect/entsql"
	"entgo.io/ent/schema"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"

	"github.com/tx7do/go-crud/entgo/mixin"
)

// IdentityProvider 外部身份源（联邦登录 Provider）。
//
// 一个 Provider = 一个外部 IdP（OIDC / OAuth2 社交 / SAML 2.0）。
// config 存该类型专属的 JSON 配置（client_id/secret、authorize/token/userinfo 端点、
// SAML metadata、属性映射等），结构由 type 决定，读取时按 type 解析。
// 不把配置拆成列：三种类型的配置字段差异大，拆列会产生大量空列。
type IdentityProvider struct {
	ent.Schema
}

func (IdentityProvider) Annotations() []schema.Annotation {
	return []schema.Annotation{
		entsql.Annotation{
			Table:     "sys_identity_providers",
			Charset:   "utf8mb4",
			Collation: "utf8mb4_bin",
		},
		entsql.WithComments(true),
		schema.Comment("外部身份源（联邦登录）表"),
	}
}

// Fields of the IdentityProvider.
func (IdentityProvider) Fields() []ent.Field {
	return []ent.Field{
		field.String("name").
			Comment("身份源唯一标识（小写，如 github / corporate-oidc / corp-saml）").
			MaxLen(64).
			NotEmpty().
			Immutable(),

		field.String("type").
			Comment("身份源类型：oidc / oauth2 / saml").
			MaxLen(16).
			NotEmpty().
			Immutable(),

		field.String("display_name").
			Comment("登录页展示名（如「企业 SSO」「GitHub」）").
			MaxLen(128).
			Optional(),

		field.String("icon_url").
			Comment("登录页图标地址").
			MaxLen(512).
			Optional(),

		// 配置 JSON：结构随 type 变化，按 type 解析。
		field.String("config").
			Comment("类型专属配置（JSON）").
			MaxLen(8192).
			Optional(),

		field.JSON("email_domains", []string{}).
			Comment("邮箱域名→本身份源自动路由（Home Realm Discovery；如 corp.example.com）").
			Optional(),

		field.Bool("enabled").
			Comment("是否启用（未启用不在登录页展示）").
			Default(true),

		// 排序权重：登录页按此升序展示，值小的靠前。
		field.Int32("sort_order").
			Comment("登录页展示排序（升序）").
			Default(0),
	}
}

// Mixin of the IdentityProvider.
func (IdentityProvider) Mixin() []ent.Mixin {
	return []ent.Mixin{
		mixin.TimeAt{},
		mixin.AutoIncrementId64{},
		mixin.TenantID[int64]{},
	}
}

// Indexes of the IdentityProvider.
func (IdentityProvider) Indexes() []ent.Index {
	return []ent.Index{
		// 身份源 name 在租户内唯一（登录页按 name 发起）
		index.Fields("tenant_id", "name").
			Unique().
			StorageKey("idx_sys_identity_provider_name"),

		// 登录页列出启用的身份源
		index.Fields("tenant_id", "enabled").
			StorageKey("idx_sys_identity_provider_enabled"),
	}
}

// Policy 租户变更防护。
func (IdentityProvider) Policy() ent.Policy {
	return &TenantMutationGuardPolicy{}
}
