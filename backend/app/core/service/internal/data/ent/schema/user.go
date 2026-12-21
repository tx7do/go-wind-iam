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

// User holds the schema definition for the User entity.
type User struct {
	ent.Schema
}

func (User) Annotations() []schema.Annotation {
	return []schema.Annotation{
		entsql.Annotation{
			Table:     "sys_users",
			Charset:   "utf8mb4",
			Collation: "utf8mb4_bin",
		},
		entsql.WithComments(true),
		schema.Comment("用户表"),
	}
}

// Fields of the User.
func (User) Fields() []ent.Field {
	return []ent.Field{
		field.String("username").
			Comment("用户名").
			//Unique().
			NotEmpty().
			Immutable().
			Optional().
			Nillable(),

		field.String("nickname").
			Comment("昵称").
			Optional().
			Nillable(),

		field.String("realname").
			Comment("真实名字").
			Optional().
			Nillable(),

		field.String("email").
			Comment("电子邮箱").
			MaxLen(320).
			Optional().
			Nillable(),

		field.String("mobile").
			Comment("手机号码").
			Default("").
			MaxLen(255).
			Optional().
			Nillable(),

		field.String("telephone").
			Comment("座机号码").
			Default("").
			MaxLen(255).
			Optional().
			Nillable(),

		field.String("avatar").
			Comment("头像").
			Optional().
			Nillable(),

		field.String("address").
			Comment("地址").
			Default("").
			Optional().
			Nillable(),

		field.String("region").
			Comment("国家地区").
			Default("").
			Optional().
			Nillable(),

		field.String("description").
			Comment("个人说明").
			MaxLen(1023).
			Optional().
			Nillable(),

		field.Enum("gender").
			Comment("性别").
			NamedValues(
				"Secret", "SECRET",
				"Male", "MALE",
				"Female", "FEMALE",
			).
			Default("SECRET").
			Optional().
			Nillable(),

		field.Time("last_login_at").
			Comment("最后一次登录的时间").
			Optional().
			Nillable(),

		field.String("last_login_ip").
			Comment("最后一次登录的IP").
			Optional().
			Nillable(),

		field.Time("locked_until").
			Comment("锁定截止时间").
			Optional().
			Nillable(),

		field.Enum("status").
			Comment("状态").
			Optional().
			Nillable().
			Default("NORMAL").
			NamedValues(
				"Normal", "NORMAL",
				"Disabled", "DISABLED",
				"Pending", "PENDING",
				"Locked", "LOCKED",
				"Expired", "EXPIRED",
				"Closed", "CLOSED",
			),

		field.Text("extra_attributes").
			Comment("用户自定义属性(JSON object 文本;管理台+API 可读写)").
			Optional().
			Nillable(),

		// 强制改密标志：管理员重置/创建(初始密码)后置 true,登录响应透出引导;
		// 用户本人完成改密后清除。与 mfa_enrollment_required 同款引导语义。
		field.Bool("must_change_password").
			Comment("强制改密标志(管理员重置/初始密码后置 true,本人改密清除)").
			Default(false),
	}
}

// Mixin of the User.

// Interceptors 软删除查询过滤：deleted_at IS NULL（回收站可带 ctx 开关绕行，
// 见 pkg/entgo/interceptor.RecyclableInterceptor）。删除语义在仓储层软删
// （SetDeletedAt），ent 的 Delete() 仍作硬删（回收站「彻底删除」用）。
func (User) Interceptors() []ent.Interceptor {
	return []ent.Interceptor{
		recyclable.RecyclableInterceptor(),
	}
}

func (User) Mixin() []ent.Mixin {
	return []ent.Mixin{
		mixin.AutoIncrementId64{},
		mixin.OperatorID64{},
		mixin.TimeAt{},
		mixin.Remark{},
		mixin.TenantID[int64]{},
	}
}

// Indexes of the User.
func (User) Indexes() []ent.Index {
	return []ent.Index{
		// 在租户范围内保证 username 唯一
		index.Fields("tenant_id", "username").Unique().StorageKey("idx_sys_user_tenant_username").
			Annotations(entsql.IndexWhere("deleted_at IS NULL")),

		// 在租户范围内保证 email 唯一（email 可为空，DB 上允许多个 NULL）
		index.Fields("tenant_id", "email").Unique().StorageKey("idx_sys_user_tenant_email").
			Annotations(entsql.IndexWhere("deleted_at IS NULL")),

		// 按租户 + 手机号，用于按手机号查询（非唯一，号码可能为空/默认值）
		index.Fields("tenant_id", "mobile").StorageKey("idx_sys_user_tenant_mobile"),

		// 按租户 + 最近登录时间，用于按时间范围检索最近登录用户
		index.Fields("tenant_id", "last_login_at").StorageKey("idx_sys_user_tenant_last_login_at"),

		// 按租户 + 最后登录 IP，用于来源溯源
		index.Fields("tenant_id", "last_login_ip").StorageKey("idx_sys_user_tenant_last_login_ip"),

		// 按租户 + 操作者，用于审计与变更追溯
		index.Fields("tenant_id", "created_by").StorageKey("idx_sys_user_tenant_created_by"),

		// 按租户 + 创建时间，用于租户范围的时间区间查询与分页
		index.Fields("tenant_id", "created_at").StorageKey("idx_sys_user_tenant_created_at"),
	}
}

// Policy 追加租户变更防护：go-crud TenantPrivacy 只覆盖 Query/Create，
// 本规则为 Update/UpdateOne/Delete/DeleteOne 注入 tenant_id 过滤，
// 防止知道 ID 的跨租户篡改与删除（平台/系统上下文放行）。
func (User) Policy() ent.Policy {
	return &TenantMutationGuardPolicy{}
}
