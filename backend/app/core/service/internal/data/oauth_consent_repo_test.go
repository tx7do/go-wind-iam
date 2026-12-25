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

func TestOAuthConsentRepo_Lifecycle(t *testing.T) {
	client := enttest.Open(t, dialect.SQLite, "file:oauth_consent_repo_test?mode=memory&cache=shared&_fk=1")
	t.Cleanup(func() { _ = client.Close() })

	drv := entsql.OpenDB(dialect.SQLite, nil)
	entClient := entCrud.NewEntClient[*ent.Client](client, drv)
	bctx := bootstrap.NewContextWithParam(context.Background(), nil, &conf.Bootstrap{}, log.DefaultLogger)
	repo := NewOAuthConsentRepo(bctx, entClient)
	ctx := appViewer.NewSystemViewerContext(context.Background())

	// 不存在返回 (nil, nil)
	got, err := repo.Get(ctx, 1, 10, "app-1")
	require.NoError(t, err)
	require.Nil(t, got)

	// 首次授权（去重规范化）
	require.NoError(t, repo.Grant(ctx, 1, 10, "app-1", " openid  profile openid "))
	got, err = repo.Get(ctx, 1, 10, "app-1")
	require.NoError(t, err)
	require.NotNil(t, got)
	require.Equal(t, "openid profile", got.Scope)

	// 再次授权覆盖 scope
	require.NoError(t, repo.Grant(ctx, 1, 10, "app-1", "openid email"))
	got, err = repo.Get(ctx, 1, 10, "app-1")
	require.NoError(t, err)
	require.Equal(t, "openid email", got.Scope)

	// 租户隔离
	other, err := repo.Get(ctx, 2, 10, "app-1")
	require.NoError(t, err)
	require.Nil(t, other)

	// ListByUser
	list, err := repo.ListByUser(ctx, 1, 10)
	require.NoError(t, err)
	require.Len(t, list, 1)

	// Revoke
	ok, err := repo.Revoke(ctx, 2, 10, "app-1")
	require.NoError(t, err)
	require.False(t, ok)

	ok, err = repo.Revoke(ctx, 1, 10, "app-1")
	require.NoError(t, err)
	require.True(t, ok)

	after, err := repo.Get(ctx, 1, 10, "app-1")
	require.NoError(t, err)
	require.Nil(t, after)
}

func TestConsentScopeHelpers(t *testing.T) {
	require.Equal(t, "", normalizeScope("   "))
	require.Equal(t, "openid profile", normalizeScope("openid  profile openid"))
	require.True(t, ScopeCovered("", ""))
	require.False(t, ScopeCovered("", "openid"))
	require.True(t, ScopeCovered("openid profile email", "openid email"))
	require.False(t, ScopeCovered("openid profile", "openid email"))
}
