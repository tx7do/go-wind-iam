package schema

import (
	"entgo.io/ent"
	"entgo.io/ent/dialect/entsql"
	"entgo.io/ent/schema"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"

	"github.com/tx7do/go-crud/entgo/mixin"
)

// UserBackupCode 一次性备份码。
//
// 每行一个码：便于「用一废一」按行标记、便于统计剩余数量、便于按批次整体作废。
// 明文只在生成时返回一次，库内只存 HMAC 摘要；摘要带盐，防彩虹表。
type UserBackupCode struct {
	ent.Schema
}

func (UserBackupCode) Annotations() []schema.Annotation {
	return []schema.Annotation{
		entsql.Annotation{
			Table:     "sys_user_backup_codes",
			Charset:   "utf8mb4",
			Collation: "utf8mb4_bin",
		},
		entsql.WithComments(true),
		schema.Comment("用户 MFA 备份码表"),
	}
}

// Fields of the UserBackupCode.
func (UserBackupCode) Fields() []ent.Field {
	return []ent.Field{
		field.Int64("user_id").
			Comment("关联主表的用户ID").
			Nillable().
			Optional(),

		// 码的 HMAC-SHA256 摘要（十六进制）。备份码本身高熵，无需慢哈希。
		field.String("code_hash").
			Comment("备份码 HMAC 摘要（十六进制）").
			MaxLen(64).
			NotEmpty(),

		// 批次号：每次重新生成是一批，生成新批时整体作废旧批。
		field.String("batch_id").
			Comment("生成批次号，重新生成时作废旧批").
			MaxLen(36).
			NotEmpty(),

		field.Time("used_at").
			Comment("被使用的时间；为空表示未使用").
			Nillable().
			Optional(),
	}
}

// Mixin of the UserBackupCode.
func (UserBackupCode) Mixin() []ent.Mixin {
	return []ent.Mixin{
		mixin.TimeAt{},
		mixin.AutoIncrementId64{},
		mixin.TenantID[int64]{},
	}
}

// Indexes of the UserBackupCode.
func (UserBackupCode) Indexes() []ent.Index {
	return []ent.Index{
		// 列出某用户的全部备份码
		index.Fields("tenant_id", "user_id").
			StorageKey("idx_sys_user_backup_code_tenant_uid"),

		// 校验时按摘要定位：摘要已全局唯一，直接查即可
		index.Fields("code_hash").
			Unique().
			StorageKey("idx_sys_user_backup_code_hash"),
	}
}

// Policy 追加租户变更防护：与 UserMfaFactor 同款，防跨租户篡改/删除。
func (UserBackupCode) Policy() ent.Policy {
	return &TenantMutationGuardPolicy{}
}
