package data

import (
	"context"
	"testing"
	"time"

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

func TestScimTokenRepo_Lifecycle(t *testing.T) {
	client := enttest.Open(t, dialect.SQLite, "file:scim_token_repo_test?mode=memory&cache=shared&_fk=1")
	t.Cleanup(func() { _ = client.Close() })

	drv := entsql.OpenDB(dialect.SQLite, nil)
	entClient := entCrud.NewEntClient[*ent.Client](client, drv)
	bctx := bootstrap.NewContextWithParam(context.Background(), nil, &conf.Bootstrap{}, log.DefaultLogger)
	repo := NewScimTokenRepo(bctx, entClient)
	ctx := appViewer.NewSystemViewerContext(context.Background())

	// 空明文返回 nil
	got, err := repo.GetByToken(ctx, "   ")
	require.NoError(t, err)
	require.Nil(t, got)

	// 创建并校验
	exp := time.Now().Add(time.Hour)
	plain, tok, err := repo.Create(ctx, 1, "okta", &exp)
	require.NoError(t, err)
	require.True(t, len(plain) > 10)
	require.Equal(t, plain[:9], tok.TokenPrefix)
	require.True(t, tok.Enabled)

	found, err := repo.GetByToken(ctx, plain)
	require.NoError(t, err)
	require.NotNil(t, found)
	require.Equal(t, int64(1), found.TenantID)

	// Touch 刷新 LastUsedAt
	repo.Touch(ctx, found.ID)
	afterTouch, err := repo.GetByToken(ctx, plain)
	require.NoError(t, err)
	require.NotNil(t, afterTouch.LastUsedAt)

	// 列表按租户隔离
	list1, err := repo.List(ctx, 1)
	require.NoError(t, err)
	require.Len(t, list1, 1)
	list2, err := repo.List(ctx, 2)
	require.NoError(t, err)
	require.Empty(t, list2)

	// 停用后查不到
	require.NoError(t, repo.SetEnabled(ctx, 1, found.ID, false))
	disabled, err := repo.GetByToken(ctx, plain)
	require.NoError(t, err)
	require.Nil(t, disabled)

	// 已过期查不到
	past := time.Now().Add(-time.Minute)
	expiredPlain, _, err := repo.Create(ctx, 1, "expired", &past)
	require.NoError(t, err)
	expired, err := repo.GetByToken(ctx, expiredPlain)
	require.NoError(t, err)
	require.Nil(t, expired)

	// 删除（租户 2 无法删除租户 1 令牌）
	require.NoError(t, repo.Delete(ctx, 2, found.ID))
	still, err := repo.List(ctx, 1)
	require.NoError(t, err)
	require.Len(t, still, 2)
	require.NoError(t, repo.Delete(ctx, 1, found.ID))
	afterDel, err := repo.List(ctx, 1)
	require.NoError(t, err)
	require.Len(t, afterDel, 1)
}
