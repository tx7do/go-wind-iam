package schema

import (
	"entgo.io/ent"
	"entgo.io/ent/dialect/entsql"
	"entgo.io/ent/schema"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"
	"github.com/tx7do/go-crud/entgo/mixin"
)

// AuthorizationCode holds the schema definition for the AuthorizationCode entity.
type AuthorizationCode struct {
	ent.Schema
}

func (AuthorizationCode) Annotations() []schema.Annotation {
	return []schema.Annotation{
		entsql.Annotation{
			Table:     "iam_authorization_codes",
			Charset:   "utf8mb4",
			Collation: "utf8mb4_bin",
		},
		entsql.WithComments(true),
		schema.Comment("OAuth2 授权码（一次性，短生命周期，消费后置 used）"),
	}
}

// Fields of the AuthorizationCode.
func (AuthorizationCode) Fields() []ent.Field {
	return []ent.Field{
		field.String("code").
			Comment("授权码（签发后不可改，随机高熵）").
			NotEmpty(),

		field.String("client_id").
			Comment("客户端ID").
			NotEmpty(),

		field.Int64("user_id").
			Comment("授权用户ID"),

		field.String("redirect_uri").
			Comment("授权请求的回调地址（token 请求必须原样回传）").
			NotEmpty(),

		field.String("scope").
			Comment("授权的 scope（空格分隔）").
			Default("openid"),

		field.String("code_challenge").
			Comment("PKCE code_challenge").
			Optional().
			Nillable(),

		field.String("code_challenge_method").
			Comment("PKCE 变换方法（S256/plain）").
			Optional().
			Nillable(),

		field.String("nonce").
			Comment("OIDC nonce（透传进 id_token 抵御重放）").
			Optional().
			Nillable(),

		field.Time("expires_at").
			Comment("过期时间（签发 +10 分钟）"),

		field.Bool("used").
			Comment("是否已消费（一次性语义，重复消费触发吊销）").
			Default(false),
	}
}

// Mixin of the AuthorizationCode.
func (AuthorizationCode) Mixin() []ent.Mixin {
	return []ent.Mixin{
		mixin.AutoIncrementId64{},
		mixin.TimeAt{},
	}
}

// Indexes of the AuthorizationCode.
func (AuthorizationCode) Indexes() []ent.Index {
	return []ent.Index{
		// code 是协议身份键，全局唯一
		index.Fields("code").
			Unique().
			StorageKey("uix_iam_authorization_code_code"),

		// 按客户端清理过期码
		index.Fields("client_id", "expires_at").
			StorageKey("idx_iam_authorization_code_client_expires"),
	}
}
