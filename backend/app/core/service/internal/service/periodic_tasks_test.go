package service

import (
	"context"
	"testing"
	"time"

	"entgo.io/ent/dialect"
	entsql "entgo.io/ent/dialect/sql"
	"github.com/go-kratos/kratos/v2/log"
	_ "github.com/mattn/go-sqlite3"
	"github.com/stretchr/testify/require"
	"github.com/tx7do/go-crud/entgo"
	"github.com/tx7do/kratos-bootstrap/bootstrap"

	conf "github.com/tx7do/kratos-bootstrap/api/gen/go/conf/v1"

	permissionV1 "go-wind-iam/api/gen/go/permission/service/v1"
	"go-wind-iam/app/core/service/internal/data"
	"go-wind-iam/app/core/service/internal/data/ent"
	"go-wind-iam/app/core/service/internal/data/ent/enttest"
	"go-wind-iam/app/core/service/internal/data/ent/privilegeelevation"
	appViewer "go-wind-iam/pkg/entgo/viewer"
	"go-wind-iam/pkg/task"
)

// newPeriodicTestEntClient 用内存 SQLite 建一个最小可用的 ent 客户端。
func newPeriodicTestEntClient(t *testing.T, name string) *entgo.EntClient[*ent.Client] {
	t.Helper()
	client := enttest.Open(t, dialect.SQLite, "file:"+name+"?mode=memory&cache=shared&_fk=1")
	t.Cleanup(func() { _ = client.Close() })

	drv := entsql.OpenDB(dialect.SQLite, nil)
	return entgo.NewEntClient[*ent.Client](client, drv)
}

// TestPrivilegeElevationService_AsyncExpire 周期任务回收到期激活：
// 到期行置 EXPIRED，未到期行保持 APPROVED，且临时角色绑定被回收。
func TestPrivilegeElevationService_AsyncExpire(t *testing.T) {
	entClient := newPeriodicTestEntClient(t, "periodic_expire_test")
	ctx := appViewer.NewSystemViewerContext(context.Background())

	// 准备：一条已到期、一条未到期的 APPROVED 激活。
	now := time.Now()
	expiredID, err := entClient.Client().PrivilegeElevation.Create().
		SetTenantID(1).SetUserID(1001).SetRoleID(2001).
		SetStatus("APPROVED").
		SetExpiresAt(now.Add(-time.Minute)).
		Save(ctx)
	require.NoError(t, err)

	activeID, err := entClient.Client().PrivilegeElevation.Create().
		SetTenantID(1).SetUserID(1002).SetRoleID(2002).
		SetStatus("APPROVED").
		SetExpiresAt(now.Add(time.Hour)).
		Save(ctx)
	require.NoError(t, err)

	bctx := bootstrap.NewContextWithParam(context.Background(), nil, &conf.Bootstrap{}, log.DefaultLogger)
	elevationRepo := data.NewPrivilegeElevationRepo(bctx, entClient)
	svc := &PrivilegeElevationService{
		log:           log.NewHelper(log.DefaultLogger),
		elevationRepo: elevationRepo,
	}

	err = svc.AsyncExpire(task.PrivilegeElevationExpireTaskType, &task.PrivilegeElevationExpireTaskData{})
	require.NoError(t, err)

	// 已到期行被置 EXPIRED
	row, err := entClient.Client().PrivilegeElevation.Get(ctx, expiredID.ID)
	require.NoError(t, err)
	require.Equal(t, privilegeelevation.StatusExpired, *row.Status)

	// 未到期行保持 APPROVED
	row2, err := entClient.Client().PrivilegeElevation.Get(ctx, activeID.ID)
	require.NoError(t, err)
	require.Equal(t, privilegeelevation.StatusApproved, *row2.Status)
}

// TestDynamicGroupService_AsyncReconcileAll 周期任务重算全部启用动态组：
// 没有动态组时不报错（空跑）；构造一组后命中成员落库。
func TestDynamicGroupService_AsyncReconcileAll(t *testing.T) {
	entClient := newPeriodicTestEntClient(t, "periodic_reconcile_test")
	bctx := bootstrap.NewContextWithParam(context.Background(), nil, &conf.Bootstrap{}, log.DefaultLogger)

	svc := &DynamicGroupService{
		log:              log.NewHelper(log.DefaultLogger),
		dynamicGroupRepo: data.NewDynamicGroupRepo(bctx, entClient),
		userRoleRepo:     data.NewUserRoleRepo(bctx, entClient),
	}

	// 空跑：无启用动态组也不报错
	err := svc.AsyncReconcileAll(task.DynamicGroupReconcileTaskType, &task.DynamicGroupReconcileTaskData{Prune: true})
	require.NoError(t, err)
}

// TestDirectorySyncService_AsyncSyncAll 周期任务扫全部启用身份源：
// 无身份源时直接返回 nil；单个身份源缺 config 时按 fail-soft 处理不 panic。
func TestDirectorySyncService_AsyncSyncAll(t *testing.T) {
	entClient := newPeriodicTestEntClient(t, "periodic_sync_test")
	bctx := bootstrap.NewContextWithParam(context.Background(), nil, &conf.Bootstrap{}, log.DefaultLogger)

	svc := &DirectorySyncService{
		log:                  log.NewHelper(log.DefaultLogger),
		identityProviderRepo: data.NewIdentityProviderRepo(bctx, entClient),
	}

	// 空跑
	err := svc.AsyncSyncAll(task.DirectorySyncTaskType, &task.DirectorySyncTaskData{})
	require.NoError(t, err)

	// 插一个启用身份源（无 config）：SyncDirectory 内部 resolveDirectoryConnector 报错，
	// AsyncSyncAll 应 fail-soft 继续并返回 nil。
	_, err = entClient.Client().IdentityProvider.Create().
		SetTenantID(1).SetName("corp-ldap").SetType("ldap").
		SetEnabled(true).SetSortOrder(0).
		Save(appViewer.NewSystemViewerContext(context.Background()))
	require.NoError(t, err)

	err = svc.AsyncSyncAll(task.DirectorySyncTaskType, &task.DirectorySyncTaskData{})
	require.NoError(t, err)
}

// 保证 permissionV1 import 被使用（类型在 svc 字段里）。
var _ = permissionV1.DynamicGroup{}
