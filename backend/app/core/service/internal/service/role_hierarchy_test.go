package service

import (
	"context"
	"fmt"
	"testing"

	_ "github.com/mattn/go-sqlite3"

	"entgo.io/ent/dialect"
	entsql "entgo.io/ent/dialect/sql"
	"github.com/go-kratos/kratos/v2/log"
	"github.com/stretchr/testify/require"
	"github.com/tx7do/go-crud/entgo"

	permissionV1 "go-wind-iam/api/gen/go/permission/service/v1"
	"go-wind-iam/app/core/service/internal/data"
	"go-wind-iam/app/core/service/internal/data/ent"
	"go-wind-iam/app/core/service/internal/data/ent/enttest"
	appViewer "go-wind-iam/pkg/entgo/viewer"
)

// newRoleSvcForHierarchy 用内存 SQLite 建真实 RoleRepo + RoleService，
// 角色数据直接写 ent（父子层级校验走真实查询路径）。
func newRoleSvcForHierarchy(t *testing.T) (*RoleService, *ent.Client) {
	t.Helper()
	client := enttest.Open(t, dialect.SQLite, "file:role_hierarchy_test?mode=memory&cache=shared&_fk=1")
	t.Cleanup(func() { _ = client.Close() })

	entClient := entgo.NewEntClient[*ent.Client](client, entsql.OpenDB(dialect.SQLite, nil))
	svc := &RoleService{
		roleRepo: data.NewRoleRepoForTest(entClient, log.NewHelper(log.DefaultLogger)),
		log:      log.NewHelper(log.DefaultLogger),
	}
	return svc, client
}

// seedRole 插入一个角色（id/parent/tenant/权限集）。
func seedRole(t *testing.T, client *ent.Client, id, parentID, tenantID int64, perms ...int64) {
	t.Helper()
	ctx := appViewer.NewSystemViewerContext(context.Background())
	create := client.Role.Create().
		SetID(id).
		SetCode(fmt.Sprintf("role-%d", id)).
		SetName(fmt.Sprintf("role-%d", id)).
		SetTenantID(tenantID)
	if parentID > 0 {
		create = create.SetParentID(parentID)
	}
	_, err := create.Save(ctx)
	require.NoError(t, err)
	for _, p := range perms {
		_, err = client.RolePermission.Create().
			SetRoleID(id).SetPermissionID(p).SetTenantID(tenantID).Save(ctx)
		require.NoError(t, err)
	}
}

// TestValidateParentBinding 父角色绑定三重约束：存在、同租户、权限集包含。
func TestValidateParentBinding(t *testing.T) {
	ctx := appViewer.NewSystemViewerContext(context.Background())
	svc, client := newRoleSvcForHierarchy(t)
	seedRole(t, client, 1, 0, 1, 100, 200)

	// 根角色放行
	require.NoError(t, svc.validateParentBinding(ctx, 2, 0, 1, []int64{999}))

	// 父角色不存在
	err := svc.validateParentBinding(ctx, 2, 9, 1, nil)
	require.Error(t, err)
	require.True(t, permissionV1.IsBadRequest(err))

	// 跨租户
	err = svc.validateParentBinding(ctx, 2, 1, 2, nil)
	require.Error(t, err)
	require.True(t, permissionV1.IsForbidden(err))

	// 子权限 ⊆ 父权限 → 通过
	require.NoError(t, svc.validateParentBinding(ctx, 2, 1, 1, []int64{100}))

	// 子权限超出父权限 → 拒绝
	err = svc.validateParentBinding(ctx, 2, 1, 1, []int64{100, 300})
	require.Error(t, err)
	require.True(t, permissionV1.IsForbidden(err))

	// 空权限集放行（创建时尚未绑权限）
	require.NoError(t, svc.validateParentBinding(ctx, 2, 1, 1, nil))
}

// TestEnsureNoRoleCycle 沿父链上溯检测环。
func TestEnsureNoRoleCycle(t *testing.T) {
	ctx := appViewer.NewSystemViewerContext(context.Background())
	svc, client := newRoleSvcForHierarchy(t)
	// 1 ← 2 ← 3（2 的父是 1，3 的父是 2）
	seedRole(t, client, 1, 0, 1)
	seedRole(t, client, 2, 1, 1)
	seedRole(t, client, 3, 2, 1)

	// 3 改挂到 1：1 的父链 1 → 0，不含 3 → 通过
	require.NoError(t, svc.ensureNoRoleCycle(ctx, 3, 1))

	// 1 改挂到 3：3 → 2 → 1，回到自身 → 成环
	err := svc.ensureNoRoleCycle(ctx, 1, 3)
	require.Error(t, err)
	require.True(t, permissionV1.IsForbidden(err))

	// 自身挂自身 → 成环
	err = svc.ensureNoRoleCycle(ctx, 2, 2)
	require.Error(t, err)

	// 父链断裂（父角色不存在）交给 validateParentBinding，不在此处报错
	require.NoError(t, svc.ensureNoRoleCycle(ctx, 5, 99))
}
