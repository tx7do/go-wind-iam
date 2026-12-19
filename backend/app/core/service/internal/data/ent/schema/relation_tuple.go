package schema

import (
	"entgo.io/ent"
	"entgo.io/ent/dialect/entsql"
	"entgo.io/ent/schema"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"
	"github.com/tx7do/go-crud/entgo/mixin"
)

// RelationTuple 关系元组表（ReBAC / Zanzibar 子集）。
//
// 一条元组形如 `document:readme#viewer@user:42`：object、relation、user 三列。
// 授权判定沿关系图做可达性检查（直接命中 / userset 组展开 / parent 继承）。
type RelationTuple struct {
	ent.Schema
}

func (RelationTuple) Annotations() []schema.Annotation {
	return []schema.Annotation{
		entsql.Annotation{
			Table:     "sys_relation_tuples",
			Charset:   "utf8mb4",
			Collation: "utf8mb4_bin",
		},
		entsql.WithComments(true),
		schema.Comment("关系元组表（ReBAC）"),
	}
}

// Fields of the RelationTuple.
func (RelationTuple) Fields() []ent.Field {
	return []ent.Field{
		field.String("object").
			Comment("对象（如 document:readme）").
			MaxLen(255).
			NotEmpty(),

		field.String("relation").
			Comment("关系（如 viewer/owner/parent/member）").
			MaxLen(64).
			NotEmpty(),

		field.String("user").
			Comment("主体（如 user:42 / group:eng#member）").
			MaxLen(255).
			NotEmpty(),

		field.Int64("tenant_id").
			Comment("租户ID（0=平台级）").
			Optional().
			Nillable(),
	}
}

// Mixin of the RelationTuple.
func (RelationTuple) Mixin() []ent.Mixin {
	return []ent.Mixin{
		mixin.AutoIncrementId64{},
		mixin.TimeAt{},
		mixin.OperatorID64{},
		mixin.SwitchStatus{},
	}
}

// Indexes of the RelationTuple.
func (RelationTuple) Indexes() []ent.Index {
	return []ent.Index{
		// 对象 + 关系 查找用户集合（Check 主路径）
		index.Fields("object", "relation").
			StorageKey("idx_relation_tuple_obj_rel"),

		// 用户 + 关系 查找其可访问对象（反向查询 / 列表过滤）
		index.Fields("user", "relation").
			StorageKey("idx_relation_tuple_user_rel"),

		// 唯一性：同一条元组不重复
		index.Fields("object", "relation", "user").
			Unique().
			StorageKey("idx_relation_tuple_unique"),

		index.Fields("tenant_id").
			StorageKey("idx_relation_tuple_tenant"),
	}
}
