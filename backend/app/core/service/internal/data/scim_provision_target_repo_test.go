package data

import (
	"context"
	"testing"

	"entgo.io/ent/dialect"
	entsql "entgo.io/ent/dialect/sql"
	"github.com/go-kratos/kratos/v2/log"
	_ "github.com/mattn/go-sqlite3"
	"github.com/stretchr/testify/require"
	entCrud "github.com/tx7do/go-crud/entgo"
	conf "github.com/tx7do/kratos-bootstrap/api/gen/go/conf/v1"
	"github.com/tx7do/kratos-bootstrap/bootstrap"

	"go-wind-iam/app/core/service/internal/data/ent"
	"go-wind-iam/app/core/service/internal/data/ent/enttest"
	appViewer "go-wind-iam/pkg/entgo/viewer"
)

func TestScimProvisionTargetRepo_Lifecycle(t *testing.T) {
	client := enttest.Open(t, dialect.SQLite, "file:scim_target_repo_test?mode=memory&cache=shared&_fk=1")
	t.Cleanup(func() { _ = client.Close() })

	drv := entsql.OpenDB(dialect.SQLite, nil)
	entClient := entCrud.NewEntClient[*ent.Client](client, drv)
	bctx := bootstrap.NewContextWithParam(context.Background(), nil, &conf.Bootstrap{}, log.DefaultLogger)
	repo := NewScimProvisionTargetRepo(bctx, entClient)
	ctx := appViewer.NewSystemViewerContext(context.Background())

	created, err := repo.Create(ctx, &ScimProvisionTarget{
		TenantID: 1,
		Name:     "target-1",
		BaseURL:  "https://scim.example/v2",
		Token:    "tok",
		Enabled:  true,
	})
	require.NoError(t, err)
	require.True(t, created.ID > 0)

	// 租户隔离 Get / List / ListEnabled
	got, err := repo.Get(ctx, 2, created.ID)
	require.NoError(t, err)
	require.Nil(t, got)

	got, err = repo.Get(ctx, 1, created.ID)
	require.NoError(t, err)
	require.Equal(t, "target-1", got.Name)

	all, err := repo.List(ctx, 1)
	require.NoError(t, err)
	require.Len(t, all, 1)
	enabled, err := repo.ListEnabled(ctx, 1)
	require.NoError(t, err)
	require.Len(t, enabled, 1)

	// MarkSynced 失败与成功
	repo.MarkSynced(ctx, created.ID, "timeout")
	got, _ = repo.Get(ctx, 1, created.ID)
	require.Equal(t, "timeout", got.LastError)

	repo.MarkSynced(ctx, created.ID, "")
	got, _ = repo.Get(ctx, 1, created.ID)
	require.Equal(t, "", got.LastError)
	require.NotNil(t, got.LastSyncedAt)

	// Update 停用后 ListEnabled 为空
	got.Enabled = false
	got.Name = "target-1-upd"
	require.NoError(t, repo.Update(ctx, got))
	enabled, err = repo.ListEnabled(ctx, 1)
	require.NoError(t, err)
	require.Empty(t, enabled)

	// 跨租户 Delete 无效，本租户 Delete 生效
	require.NoError(t, repo.Delete(ctx, 2, created.ID))
	still, _ := repo.List(ctx, 1)
	require.Len(t, still, 1)

	require.NoError(t, repo.Delete(ctx, 1, created.ID))
	after, _ := repo.List(ctx, 1)
	require.Empty(t, after)
}
