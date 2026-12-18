package schema

import (
	"entgo.io/ent"
	"entgo.io/ent/dialect/entsql"
	"entgo.io/ent/schema"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"

	"github.com/tx7do/go-crud/entgo/mixin"
)

// OAuthConsent 用户对某应用的授权同意记录（OIDC 授权码流）。
//
// 一行 = (用户, 客户端, 授权 scope 集合) 的一次同意。
// 授权端点据此判断是否需要弹出同意页：
//   - 无记录 → 必须同意；
//   - 有记录但 scope 超出记录范围（增量授权）→ 必须重新同意；
//   - prompt=consent → 强制重新同意（不论是否已有记录）；
//   - 撤销 = 删行，下次授权重新询问。
type OAuthConsent struct {
	ent.Schema
}

func (OAuthConsent) Annotations() []schema.Annotation {
	return []schema.Annotation{
		entsql.Annotation{
			Table:     "sys_oauth_consents",
			Charset:   "utf8mb4",
			Collation: "utf8mb4_bin",
		},
		entsql.WithComments(true),
		schema.Comment("OIDC 用户授权同意记录表"),
	}
}

// Fields of the OAuthConsent.
func (OAuthConsent) Fields() []ent.Field {
	return []ent.Field{
		field.Int64("user_id").
			Comment("关联主表的用户ID").
			Positive(),

		field.String("client_id").
			Comment("授权客户端 ID（application.client_id）").
			MaxLen(64).
			NotEmpty(),

		// 空格分隔的 scope 集合，与 RFC 6749 §3.3 的 scope 参数同构。
		field.String("scope").
			Comment("已同意的 scope（空格分隔）").
			MaxLen(512).
			Optional(),

		field.Time("granted_at").
			Comment("最近一次同意的时间").
			Nillable().
			Optional(),

		field.Time("revoked_at").
			Comment("撤销时间；为空表示仍有效").
			Nillable().
			Optional(),
	}
}

// Mixin of the OAuthConsent.
func (OAuthConsent) Mixin() []ent.Mixin {
	return []ent.Mixin{
		mixin.TimeAt{},
		mixin.AutoIncrementId64{},
		mixin.TenantID[int64]{},
	}
}

// Indexes of the OAuthConsent.
func (OAuthConsent) Indexes() []ent.Index {
	return []ent.Index{
		// 授权端点按 (用户, 客户端) 查同意记录
		index.Fields("tenant_id", "user_id", "client_id").
			Unique().
			StorageKey("idx_sys_oauth_consent_uid_cid"),

		// 用户自助列出「已授权应用」
		index.Fields("tenant_id", "user_id").
			StorageKey("idx_sys_oauth_consent_uid"),
	}
}

// Policy 租户变更防护：与其它用户态表同款，防跨租户篡改/删除。
func (OAuthConsent) Policy() ent.Policy {
	return &TenantMutationGuardPolicy{}
}
