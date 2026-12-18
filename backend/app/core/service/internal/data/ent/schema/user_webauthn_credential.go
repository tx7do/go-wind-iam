package schema

import (
	"entgo.io/ent"
	"entgo.io/ent/dialect/entsql"
	"entgo.io/ent/schema"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"

	"github.com/tx7do/go-crud/entgo/mixin"
)

// UserWebauthnCredential holds the schema definition for the UserWebauthnCredential entity.
//
// 与 sys_user_mfa_factors 分开建表：该表的唯一约束是 (tenant,user,method)，
// 一个用户只能有一行 WEBAUTHN，而 WebAuthn 天然是一人多凭据（多设备、多浏览器），
// 每张凭据都必须独立保存 credential_id、公钥与签名计数器。
type UserWebauthnCredential struct {
	ent.Schema
}

func (UserWebauthnCredential) Annotations() []schema.Annotation {
	return []schema.Annotation{
		entsql.Annotation{
			Table:     "sys_user_webauthn_credentials",
			Charset:   "utf8mb4",
			Collation: "utf8mb4_bin",
		},
		entsql.WithComments(true),
		schema.Comment("用户 WebAuthn/Passkey 凭据表"),
	}
}

// Fields of the UserWebauthnCredential.
func (UserWebauthnCredential) Fields() []ent.Field {
	return []ent.Field{
		field.Int64("user_id").
			Comment("关联主表的用户ID").
			Nillable().
			Optional(),

		// 凭据 ID 由认证器生成，base64url 无填充编码；全库唯一（跨用户也唯一）。
		field.String("credential_id").
			Comment("认证器生成的凭据 ID（base64url 无填充）").
			MaxLen(512).
			NotEmpty(),

		// COSE 公钥，注册时由认证器提供，断言验签用。
		field.Bytes("public_key").
			Comment("COSE 公钥（验签用）"),

		// 签名计数器：单调递增，用于发现凭据被克隆。
		field.Uint32("sign_count").
			Comment("签名计数器（防克隆检测）").
			Default(0),

		// 凭据支持的传输方式（usb/nfc/ble/internal/hybrid），登录时下发给浏览器。
		field.Strings("transports").
			Comment("传输方式（usb/nfc/ble/internal/hybrid）").
			Optional(),

		// 认证器型号标识，纯展示用。
		field.String("aaguid").
			Comment("认证器型号标识 AAGUID").
			MaxLen(64).
			Nillable().
			Optional(),

		// 凭据可发现性（resident key）：可发现凭据支持无用户名登录。
		field.Bool("backup_eligible").
			Comment("凭据是否可被备份（同步到其它设备）").
			Default(false),

		field.Bool("backup_state").
			Comment("凭据当前是否处于已备份状态").
			Default(false),

		field.String("display_name").
			Comment("设备/凭据展示名（用户自定义）").
			MaxLen(128).
			Nillable().
			Optional(),

		field.Time("last_used_at").
			Comment("最近一次用于验证的时间").
			Nillable().
			Optional(),
	}
}

// Mixin of the UserWebauthnCredential.
func (UserWebauthnCredential) Mixin() []ent.Mixin {
	return []ent.Mixin{
		mixin.TimeAt{},
		mixin.AutoIncrementId64{},
		mixin.TenantID[int64]{},
	}
}

// Indexes of the UserWebauthnCredential.
func (UserWebauthnCredential) Indexes() []ent.Index {
	return []ent.Index{
		// 按租户 + user_id 列出某用户的全部凭据
		index.Fields("tenant_id", "user_id").
			StorageKey("idx_sys_user_webauthn_tenant_user_id"),

		// 断言登录时只有 credential_id，必须能反查归属（因此不能只在
		// (tenant,user) 下唯一，要全局唯一）
		index.Fields("credential_id").
			Unique().
			StorageKey("idx_sys_user_webauthn_credential_id"),
	}
}

// Policy 与其它租户表一致：Update/Delete 注入 tenant_id 过滤。
func (UserWebauthnCredential) Policy() ent.Policy {
	return &TenantMutationGuardPolicy{}
}
