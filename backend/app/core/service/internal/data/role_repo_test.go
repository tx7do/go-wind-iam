package data

import (
	"context"
	"fmt"
	"testing"

	"entgo.io/ent/dialect"
	entsql "entgo.io/ent/dialect/sql"
	"github.com/go-kratos/kratos/v2/log"
	_ "github.com/mattn/go-sqlite3"
	"github.com/stretchr/testify/require"
	"github.com/tx7do/go-crud/entgo"
	"github.com/tx7do/kratos-bootstrap/bootstrap"

	conf "github.com/tx7do/kratos-bootstrap/api/gen/go/conf/v1"

	permissionV1 "go-wind-iam/api/gen/go/permission/service/v1"
	"go-wind-iam/app/core/service/internal/data/ent"
	"go-wind-iam/app/core/service/internal/data/ent/enttest"
	"go-wind-iam/app/core/service/internal/data/ent/role"
	appViewer "go-wind-iam/pkg/entgo/viewer"
)

// newRoleRepoForTest 用内存 SQLite 建一个最小可用的 RoleRepo（带真实 ent 客户端）。
func newRoleRepoForTest(t *testing.T) (*RoleRepo, *ent.Client) {
	t.Helper()
	client := enttest.Open(t, dialect.SQLite, "file:role_repo_test?mode=memory&cache=shared&_fk=1")
	t.Cleanup(func() { _ = client.Close() })

	drv := entsql.OpenDB(dialect.SQLite, nil)
	entClient := entgo.NewEntClient[*ent.Client](client, drv)
	_ = bootstrap.NewContextWithParam(context.Background(), nil, &conf.Bootstrap{}, log.DefaultLogger)

	return &RoleRepo{
		entClient:          entClient,
		log:                log.NewHelper(log.DefaultLogger),
		rolePermissionRepo: &RolePermissionRepo{entClient: entClient, log: log.NewHelper(log.DefaultLogger)},
	}, client
}

// seedRole 插入一个角色，返回其 ID。
func seedRole(t *testing.T, client *ent.Client, id int64, parentID int64) {
	t.Helper()
	create := client.Role.Create().
		SetID(id).
		SetCode(fmt.Sprintf("role-%d", id)).
		SetName(fmt.Sprintf("role-%d", id)).
		SetTenantID(1)
	if parentID > 0 {
		create = create.SetParentID(parentID)
	}
	_, err := create.Save(appViewer.NewSystemViewerContext(context.Background()))
	require.NoError(t, err)
}

// TestExpandRoleIDs 沿 parent_id 展开角色链（自身 + 祖先），并防环。
func TestExpandRoleIDs(t *testing.T) {
	ctx := appViewer.NewSystemViewerContext(context.Background())
	repo, client := newRoleRepoForTest(t)

	seedRole(t, client, 10, 0)  // 根
	seedRole(t, client, 20, 10) // 子
	seedRole(t, client, 30, 20) // 孙
	seedRole(t, client, 40, 0)  // 另一根

	// 从孙角色展开：30 → 20 → 10
	ids, err := repo.ExpandRoleIDs(ctx, []int64{30})
	require.NoError(t, err)
	require.ElementsMatch(t, []int64{30, 20, 10}, ids)

	// 多起点：结果去重
	ids, err = repo.ExpandRoleIDs(ctx, []int64{20, 40})
	require.NoError(t, err)
	require.ElementsMatch(t, []int64{20, 10, 40}, ids)

	// 空输入
	ids, err = repo.ExpandRoleIDs(ctx, nil)
	require.NoError(t, err)
	require.Empty(t, ids)

	// 不存在的角色：仅返回自身
	ids, err = repo.ExpandRoleIDs(ctx, []int64{999})
	require.NoError(t, err)
	require.Equal(t, []int64{999}, ids)
}

// TestExpandRoleIDs_Cycle 脏数据成环时安全终止（不死循环）。
func TestExpandRoleIDs_Cycle(t *testing.T) {
	ctx := appViewer.NewSystemViewerContext(context.Background())
	repo, client := newRoleRepoForTest(t)

	seedRole(t, client, 100, 101)
	seedRole(t, client, 101, 100)

	ids, err := repo.ExpandRoleIDs(ctx, []int64{100})
	require.NoError(t, err)
	require.ElementsMatch(t, []int64{100, 101}, ids)
}

// TestListPermissionIDsByRoleIDs_WithInheritance 子角色的权限包含父角色的权限。
func TestListPermissionIDsByRoleIDs_WithInheritance(t *testing.T) {
	ctx := appViewer.NewSystemViewerContext(context.Background())
	repo, client := newRoleRepoForTest(t)

	seedRole(t, client, 1, 0)
	seedRole(t, client, 2, 1)

	_, err := client.RolePermission.Create().
		SetRoleID(1).SetPermissionID(100).SetTenantID(1).Save(ctx)
	require.NoError(t, err)
	_, err = client.RolePermission.Create().
		SetRoleID(2).SetPermissionID(200).SetTenantID(1).Save(ctx)
	require.NoError(t, err)

	// 子角色 2：直连 200 + 继承自父 100
	ids, err := repo.ListPermissionIDsByRoleIDs(ctx, []int64{2})
	require.NoError(t, err)
	require.ElementsMatch(t, []int64{200, 100}, ids)

	// 根角色 1：只有 100
	ids, err = repo.ListPermissionIDsByRoleIDs(ctx, []int64{1})
	require.NoError(t, err)
	require.ElementsMatch(t, []int64{100}, ids)
}

// TestExpandRoleIDs_NoParent 根角色展开只含自身。
func TestExpandRoleIDs_NoParent(t *testing.T) {
	ctx := appViewer.NewSystemViewerContext(context.Background())
	repo, client := newRoleRepoForTest(t)
	seedRole(t, client, 5, 0)

	ids, err := repo.ExpandRoleIDs(ctx, []int64{5})
	require.NoError(t, err)
	require.Equal(t, []int64{5}, ids)
}

var _ = role.FieldID
var _ = permissionV1.Role{}
