package service

import (
	"context"
	"testing"

	_ "github.com/mattn/go-sqlite3"

	"entgo.io/ent/dialect"
	entsql "entgo.io/ent/dialect/sql"
	"github.com/go-kratos/kratos/v2/log"
	"github.com/stretchr/testify/require"
	"github.com/tx7do/go-crud/entgo"

	"go-wind-iam/app/core/service/internal/data"
	"go-wind-iam/app/core/service/internal/data/ent"
	"go-wind-iam/app/core/service/internal/data/ent/enttest"
	"go-wind-iam/app/core/service/internal/data/ent/menu"
	"go-wind-iam/pkg/constants"
	appViewer "go-wind-iam/pkg/entgo/viewer"
)

// newMenuSvcForSyncTest 用内存 SQLite 建真实 MenuRepo + MenuService。
func newMenuSvcForSyncTest(t *testing.T) (*MenuService, *ent.Client) {
	t.Helper()
	client := enttest.Open(t, dialect.SQLite, "file:menu_sync_test?mode=memory&cache=shared&_fk=1")
	t.Cleanup(func() { _ = client.Close() })

	entClient := entgo.NewEntClient[*ent.Client](client, entsql.OpenDB(dialect.SQLite, nil))
	repo := data.NewMenuRepoForTest(entClient, log.NewHelper(log.DefaultLogger))
	svc := &MenuService{
		log:      log.NewHelper(log.DefaultLogger),
		menuRepo: repo,
	}
	return svc, client
}

// TestMenuSync_ParentChildSamePath 补种判重键必须与库内唯一索引 (parent_id, path)
// 对齐：收件箱/个人中心等子路由与父目录同路径，全局 path 判重会把它们误判为
// 已存在而漏种（历史实锤：InboxPage/UserProfileIndex 升级后被父行挡掉）。
func TestMenuSync_ParentChildSamePath(t *testing.T) {
	svc, client := newMenuSvcForSyncTest(t)
	ctx := appViewer.NewSystemViewerContext(context.Background())

	require.NoError(t, svc.createDefaultMenus(ctx))

	// 模拟升级 SQL 删掉与父目录同路径的子菜单行
	deleted, err := client.Menu.Delete().Where(menu.IDIn(6, 8)).Exec(ctx)
	require.NoError(t, err)
	require.Equal(t, 2, deleted)

	svc.syncDefaultMenus(ctx)

	for _, id := range []int64{6, 8} {
		got, err := client.Menu.Query().Where(menu.ID(id)).First(ctx)
		require.NoError(t, err, "menu %d 应被补种", id)
		require.Equal(t, id, got.ID)
	}
}

// TestMenuSync_Idempotent 重复启动幂等：补种不产生重复行。
func TestMenuSync_Idempotent(t *testing.T) {
	svc, client := newMenuSvcForSyncTest(t)
	ctx := appViewer.NewSystemViewerContext(context.Background())

	require.NoError(t, svc.createDefaultMenus(ctx))
	total, err := client.Menu.Query().Count(ctx)
	require.NoError(t, err)
	require.Equal(t, len(constants.DefaultMenus), total)

	svc.syncDefaultMenus(ctx)
	svc.syncDefaultMenus(ctx)

	after, err := client.Menu.Query().Count(ctx)
	require.NoError(t, err)
	require.Equal(t, total, after, "重复 sync 不应新增菜单行")
}
