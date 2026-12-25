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

// TestUserIdentityRepo_LinkPreservesTenantID 回归：
// 此前 Link() 硬编码 SetTenantID(0)，导致非 0 租户写入后 GetByExternal/ListByUser/
// ListByProvider/DeleteByProvider 永远查不到记录（幂等同步与解绑彻底失效）。
func TestUserIdentityRepo_LinkPreservesTenantID(t *testing.T) {
	client := enttest.Open(t, dialect.SQLite, "file:user_identity_repo_test?mode=memory&cache=shared&_fk=1")
	t.Cleanup(func() { _ = client.Close() })

	drv := entsql.OpenDB(dialect.SQLite, nil)
	entClient := entCrud.NewEntClient[*ent.Client](client, drv)
	bctx := bootstrap.NewContextWithParam(context.Background(), nil, &conf.Bootstrap{}, log.DefaultLogger)
	repo := NewUserIdentityRepo(bctx, entClient)
	ctx := appViewer.NewSystemViewerContext(context.Background())

	linked, err := repo.Link(ctx, &UserIdentity{
		TenantID:    7,
		UserID:      100,
		ProviderID:  3,
		ExternalID:  "ext-alice",
		Email:       "alice@tenant7.example",
		Username:    "alice",
		DisplayName: "Alice",
	})
	require.NoError(t, err)
	require.Equal(t, int64(7), linked.TenantID)

	got, err := repo.GetByExternal(ctx, 7, 3, "ext-alice")
	require.NoError(t, err)
	require.NotNil(t, got, "租户 7 必须能查回自己刚 Link 的身份记录")
	require.Equal(t, int64(7), got.TenantID)

	// 其他租户查不到
	other, err := repo.GetByExternal(ctx, 8, 3, "ext-alice")
	require.NoError(t, err)
	require.Nil(t, other)

	byUser, err := repo.ListByUser(ctx, 7, 100)
	require.NoError(t, err)
	require.Len(t, byUser, 1)

	byProv, err := repo.ListByProvider(ctx, 7, 3)
	require.NoError(t, err)
	require.Len(t, byProv, 1)

	n, err := repo.DeleteByProvider(ctx, 7, 3)
	require.NoError(t, err)
	require.Equal(t, 1, n)
}
