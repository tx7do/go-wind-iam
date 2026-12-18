package schema

import (
	"entgo.io/ent"
	"entgo.io/ent/dialect/entsql"
	"entgo.io/ent/schema"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"

	"github.com/tx7do/go-crud/entgo/mixin"
)

// ScimToken SCIM 2.0 目录同步客户端的访问令牌。
//
// 一行 = 一个 SCIM 客户端（Okta / Azure AD / Entra ID / 自建脚本）。
// 鉴权：HTTP 头 `Authorization: Bearer <token>`，按 token 哈希查找。
// token 明文仅在创建时返回一次，库内只存哈希（sha256 十六进制）。
// 一个 token 绑定一个租户：SCIM 写入的用户归属该租户。
type ScimToken struct {
	ent.Schema
}

func (ScimToken) Annotations() []schema.Annotation {
	return []schema.Annotation{
		entsql.Annotation{
			Table:     "sys_scim_tokens",
			Charset:   "utf8mb4",
			Collation: "utf8mb4_bin",
		},
		entsql.WithComments(true),
		schema.Comment("SCIM 目录同步访问令牌表"),
	}
}

// Fields of the ScimToken.
func (ScimToken) Fields() []ent.Field {
	return []ent.Field{
		field.String("name").
			Comment("客户端名称（如 okta-prod / azure-ad）").
			MaxLen(128).
			NotEmpty(),

		field.String("token_hash").
			Comment("令牌哈希（sha256 十六进制，明文仅创建时返回一次）").
			MaxLen(64).
			NotEmpty().
			Unique(),

		field.String("token_prefix").
			Comment("令牌前缀（仅展示与辨识用，如 scim_ab12）").
			MaxLen(16).
			Optional(),

		field.Bool("enabled").
			Comment("是否启用").
			Default(true),

		field.Time("last_used_at").
			Comment("最近一次使用时间").
			Optional().
			Nillable(),

		field.Time("expires_at").
			Comment("过期时间；为空表示不过期").
			Optional().
			Nillable(),
	}
}

// Mixin of the ScimToken.
func (ScimToken) Mixin() []ent.Mixin {
	return []ent.Mixin{
		mixin.TimeAt{},
		mixin.AutoIncrementId64{},
		mixin.TenantID[int64]{},
	}
}

// Indexes of the ScimToken.
func (ScimToken) Indexes() []ent.Index {
	return []ent.Index{
		index.Fields("tenant_id", "token_hash"),
		index.Fields("tenant_id", "enabled"),
	}
}
