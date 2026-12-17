package schema

import (
	"entgo.io/ent"
	"entgo.io/ent/dialect/entsql"
	"entgo.io/ent/schema"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"
	"github.com/tx7do/go-crud/entgo/mixin"
)

// Application holds the schema definition for the Application entity.
type Application struct {
	ent.Schema
}

func (Application) Annotations() []schema.Annotation {
	return []schema.Annotation{
		entsql.Annotation{
			Table:     "iam_applications",
			Charset:   "utf8mb4",
			Collation: "utf8mb4_bin",
		},
		entsql.WithComments(true),
		schema.Comment("接入应用（OIDC client 注册表）"),
	}
}

// Fields of the Application.
func (Application) Fields() []ent.Field {
	return []ent.Field{
		field.Int64("tenant_id").
			Comment("归属租户ID").
			Default(0).
			Nillable(),

		field.String("name").
			Comment("应用名称").
			NotEmpty(),

		field.String("client_id").
			Comment("客户端ID（OIDC client_id，签发后不可改）").
			NotEmpty(),

		field.String("client_secret_hash").
			Comment("客户端密钥哈希（sha256-constant-time 比对，不存明文）").
			Optional().
			Nillable(),

		// redirect_uris/grant_types/scopes 用 JSON 数组存（家族宽表+JSON 务实风格，
		// Casdoor 同款），量级为个位数，不值得拆表。
		field.JSON("redirect_uris", []string{}).
			Comment("授权回调地址白名单（精确匹配）"),

		field.JSON("grant_types", []string{}).
			Comment("授权类型白名单（authorization_code / refresh_token）"),

		field.JSON("scopes", []string{}).
			Comment("可申请的 scope 白名单（openid/profile/email）"),

		field.String("backchannel_logout_uri").
			Comment("Back-Channel Logout 通知地址（OIDC Back-Channel Logout 1.0；空=不通知）").
			Default("").
			Nillable(),

		field.String("logo_url").
			Comment("应用Logo地址").
			Optional().
			Nillable(),

		field.String("description").
			Comment("应用描述").
			Optional().
			Nillable(),

		field.String("status").
			Comment("状态（ON/OFF；string 与 DTO 直通，非管理枚举域）").
			Default("ON").
			Nillable(),
	}
}

// Mixin of the Application.
func (Application) Mixin() []ent.Mixin {
	return []ent.Mixin{
		mixin.AutoIncrementId64{},
		mixin.TimeAt{},
		mixin.OperatorID64{},
		mixin.Remark{},
	}
}

// Indexes of the Application.
func (Application) Indexes() []ent.Index {
	return []ent.Index{
		// client_id 是协议身份键，全局唯一
		index.Fields("client_id").
			Unique().
			StorageKey("uix_iam_application_client_id"),

		// 按租户过滤应用列表
		index.Fields("tenant_id").
			StorageKey("idx_iam_application_tenant_id"),
	}
}
