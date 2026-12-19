package data

import (
	"context"
	"testing"

	"entgo.io/ent/dialect"
	entsql "entgo.io/ent/dialect/sql"
	"github.com/go-kratos/kratos/v2/log"
	_ "github.com/mattn/go-sqlite3"
	"github.com/stretchr/testify/require"
	"github.com/tx7do/go-crud/entgo"
	entCrud "github.com/tx7do/go-crud/entgo"
	"github.com/tx7do/kratos-bootstrap/bootstrap"

	conf "github.com/tx7do/kratos-bootstrap/api/gen/go/conf/v1"

	permissionV1 "go-wind-iam/api/gen/go/permission/service/v1"
	"go-wind-iam/app/core/service/internal/data/ent"
	"go-wind-iam/app/core/service/internal/data/ent/enttest"
)

func tuple(obj, rel, user string) *permissionV1.RelationTuple {
	return &permissionV1.RelationTuple{Object: &obj, Relation: &rel, User: &user}
}

func TestCheckTuples_Direct(t *testing.T) {
	tuples := []*permissionV1.RelationTuple{
		tuple("document:readme", "viewer", "user:42"),
	}
	require.True(t, checkTuples(tuples, "document:readme", "viewer", "user:42"))
	require.False(t, checkTuples(tuples, "document:readme", "viewer", "user:43"))
	require.False(t, checkTuples(tuples, "document:readme", "owner", "user:42"))
	require.False(t, checkTuples(tuples, "document:other", "viewer", "user:42"))
}

func TestCheckTuples_Userset(t *testing.T) {
	tuples := []*permissionV1.RelationTuple{
		tuple("document:readme", "viewer", "group:eng#member"),
		tuple("group:eng", "member", "user:42"),
	}
	require.True(t, checkTuples(tuples, "document:readme", "viewer", "user:42"))
	require.False(t, checkTuples(tuples, "document:readme", "viewer", "user:43"))
}

func TestCheckTuples_Parent(t *testing.T) {
	tuples := []*permissionV1.RelationTuple{
		tuple("document:readme", "parent", "folder:docs"),
		tuple("folder:docs", "viewer", "user:42"),
	}
	require.True(t, checkTuples(tuples, "document:readme", "viewer", "user:42"))
	require.False(t, checkTuples(tuples, "document:readme", "viewer", "user:43"))
}

func TestCheckTuples_ParentChain(t *testing.T) {
	tuples := []*permissionV1.RelationTuple{
		tuple("document:readme", "parent", "folder:docs"),
		tuple("folder:docs", "parent", "folder:root"),
		tuple("folder:root", "viewer", "user:7"),
	}
	require.True(t, checkTuples(tuples, "document:readme", "viewer", "user:7"))
}

func TestCheckTuples_CycleSafe(t *testing.T) {
	tuples := []*permissionV1.RelationTuple{
		tuple("folder:a", "parent", "folder:b"),
		tuple("folder:b", "parent", "folder:a"),
	}
	require.False(t, checkTuples(tuples, "folder:a", "viewer", "user:1"))
}

func TestIndexHash(t *testing.T) {
	require.Equal(t, 9, indexHash("group:eng#member"))
	require.Equal(t, -1, indexHash("user:42"))
}

// newRelationTupleRepoForTest 内存 SQLite 起一个可用仓储。
func newRelationTupleRepoForTest(t *testing.T) (*RelationTupleRepo, *entCrud.EntClient[*ent.Client]) {
	t.Helper()
	client := enttest.Open(t, dialect.SQLite, "file:relation_tuple_repo_test?mode=memory&cache=shared&_fk=1")
	t.Cleanup(func() { _ = client.Close() })

	drv := entsql.OpenDB(dialect.SQLite, nil)
	entClient := entgo.NewEntClient[*ent.Client](client, drv)
	bctx := bootstrap.NewContextWithParam(context.Background(), nil, &conf.Bootstrap{}, log.DefaultLogger)
	return NewRelationTupleRepo(bctx, entClient), entClient
}

// TestRelationTupleRepo_BulkWrite 导入去重幂等：首次全写,重复全跳过。
func TestRelationTupleRepo_BulkWrite(t *testing.T) {
	repo, _ := newRelationTupleRepoForTest(t)
	ctx := context.Background()

	items := []*permissionV1.RelationTuple{
		tuple("document:readme", "viewer", "user:42"),
		tuple("document:readme", "viewer", "user:43"),
	}
	written, skipped, err := repo.BulkWrite(ctx, items)
	require.NoError(t, err)
	require.Equal(t, int32(2), written)
	require.Equal(t, int32(0), skipped)

	// 重复导入：全部跳过。
	written, skipped, err = repo.BulkWrite(ctx, items)
	require.NoError(t, err)
	require.Equal(t, int32(0), written)
	require.Equal(t, int32(2), skipped)

	// 缺字段的行计入 skipped。
	_, skipped, err = repo.BulkWrite(ctx, []*permissionV1.RelationTuple{
		tuple("", "viewer", "user:42"),
	})
	require.NoError(t, err)
	require.Equal(t, int32(1), skipped)
}

// TestRelationTupleRepo_ListUsersForObject 反向查询:直接主体 + 组展开 + parent 继承。
func TestRelationTupleRepo_ListUsersForObject(t *testing.T) {
	repo, _ := newRelationTupleRepoForTest(t)
	ctx := context.Background()

	_, _, err := repo.BulkWrite(ctx, []*permissionV1.RelationTuple{
		tuple("document:readme", "viewer", "user:1"),
		// 组授权 + 组成员
		tuple("document:readme", "viewer", "group:eng#member"),
		tuple("group:eng", "member", "user:2"),
		tuple("group:eng", "member", "user:3"),
		// 父子继承：父目录的 viewer 对子文档同样有效
		tuple("document:readme", "parent", "folder:docs"),
		tuple("folder:docs", "viewer", "user:4"),
	})
	require.NoError(t, err)

	users, err := repo.ListUsersForObject(ctx, "document:readme", "viewer")
	require.NoError(t, err)
	require.ElementsMatch(t, []string{"user:1", "user:2", "user:3", "user:4"}, users)

	// 无关关系不受影响
	users, err = repo.ListUsersForObject(ctx, "document:readme", "owner")
	require.NoError(t, err)
	require.Empty(t, users)
}
