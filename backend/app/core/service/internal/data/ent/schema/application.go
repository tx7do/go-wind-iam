package schema

import (
	"entgo.io/ent"
	"entgo.io/ent/dialect/entsql"
	"entgo.io/ent/schema"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"
	"github.com/tx7do/go-crud/entgo/mixin"
	recyclable "go-wind-iam/pkg/entgo/interceptor"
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

		field.String("frontchannel_logout_uri").
			Comment("Front-Channel Logout 地址（OIDC Front-Channel Logout 1.0；会话登出时经浏览器 iframe 通知；空=不通知）").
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

		field.Text("custom_claims_json").
			Comment("自定义 claims 注入(JSON object 文本;键值对并入该应用的 id_token/access_token,协议保留键不覆盖)").
			Optional().
			Nillable(),

		field.Text("saml_config_json").
			Comment("SAML SP 配置(JSON object 文本;spEntityId/acsUrl/nameIdFormat;本系统作为 SAML IdP 对该 SP 签发断言)").
			Optional().
			Nillable(),

		field.Text("registration_token_hash").
			Comment("动态客户端注册(RFC 7591/7592)的 registration_access_token sha256 hash;空=非动态注册").
			Optional().
			Nillable(),

	}
}

// Mixin of the Application.

// Interceptors 软删除查询过滤：deleted_at IS NULL（回收站可带 ctx 开关绕行，
// 见 pkg/entgo/interceptor.RecyclableInterceptor）。删除语义在仓储层软删
// （SetDeletedAt），ent 的 Delete() 仍作硬删（回收站「彻底删除」用）。
func (Application) Interceptors() []ent.Interceptor {
	return []ent.Interceptor{
		recyclable.RecyclableInterceptor(),
	}
}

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
		// client_id 是协议身份键，全局唯一（仅存活行——软删行不阻塞重建）
		index.Fields("client_id").
			Unique().
			StorageKey("uix_iam_application_client_id").
			Annotations(entsql.IndexWhere("deleted_at IS NULL")),

		// 按租户过滤应用列表
		index.Fields("tenant_id").
			StorageKey("idx_iam_application_tenant_id"),
	}
}
