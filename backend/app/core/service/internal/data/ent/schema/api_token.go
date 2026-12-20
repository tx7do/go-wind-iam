package schema

import (
	"entgo.io/ent"
	"entgo.io/ent/dialect/entsql"
	"entgo.io/ent/schema"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"

	"github.com/tx7do/go-crud/entgo/mixin"
)

// ApiToken holds the schema definition for the ApiToken entity.
// Scoped 管理 API 令牌：机器/脚本调用管理 API 用的一次性明文令牌（at_ 前缀，
// 库内只存 SHA-256 摘要），scope 列表圈定可访问的 API 权限码集合。
type ApiToken struct {
	ent.Schema
}

func (ApiToken) Annotations() []schema.Annotation {
	return []schema.Annotation{
		entsql.Annotation{
			Table:     "sys_api_tokens",
			Charset:   "utf8mb4",
			Collation: "utf8mb4_bin",
		},
		entsql.WithComments(true),
		schema.Comment("Scoped 管理 API 令牌表"),
	}
}

// Fields of the ApiToken.
func (ApiToken) Fields() []ent.Field {
	return []ent.Field{
		field.String("name").
			Comment("令牌名称（用途说明）").
			NotEmpty().
			MaxLen(128),

		// token 的 SHA-256 摘要（hex）。明文只在创建响应里返回一次。
		field.String("token_hash").
			Comment("令牌 SHA-256 摘要（hex；明文不落库）").
			NotEmpty().
			MaxLen(128),

		// token 明文前缀（at_ 后 8 位）展示用，便于在列表里辨认是哪枚。
		field.String("token_prefix").
			Comment("令牌明文前缀片段（辨认用，不含可推导明文的完整信息）").
			NotEmpty().
			MaxLen(16),

		// scope 集合（JSON 字符串数组）：取值为 sys_apis 权限码（如
		// sys:user:list），请求鉴权时按「请求 API 的权限码 ∈ scopes」判定。
		field.JSON("scopes", []string{}).
			Comment("授权 scope 集合（权限码数组）"),

		field.Enum("status").
			Comment("令牌状态").
			NamedValues(
				"Disabled", "DISABLED",
				"Enabled", "ENABLED",
			).
			Default("ENABLED").
			Nillable().
			Optional(),

		field.Time("expires_at").
			Comment("过期时间（空=永不过期）").
			Nillable().
			Optional(),

		field.Time("last_used_at").
			Comment("最近一次用于鉴权的时间").
			Nillable().
			Optional(),
	}
}

// Mixin of the ApiToken.
func (ApiToken) Mixin() []ent.Mixin {
	return []ent.Mixin{
		mixin.AutoIncrementId64{},
		mixin.TimeAt{},
		mixin.Remark{},
		mixin.TenantID[int64]{},
	}
}

// Indexes of the ApiToken.
func (ApiToken) Indexes() []ent.Index {
	return []ent.Index{
		index.Fields("tenant_id", "name").
			StorageKey("idx_sys_api_token_tenant_name"),

		// token_hash 全局唯一（摘要查鉴权主路径）
		index.Fields("token_hash").
			Unique().
			StorageKey("idx_sys_api_token_hash"),
	}
}

// Policy 追加租户变更防护（同 User：写侧注入 tenant_id 过滤）。
func (ApiToken) Policy() ent.Policy {
	return &TenantMutationGuardPolicy{}
}
