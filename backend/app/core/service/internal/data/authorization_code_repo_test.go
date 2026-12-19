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
	"github.com/tx7do/go-crud/entgo"
	"github.com/tx7do/kratos-bootstrap/bootstrap"

	conf "github.com/tx7do/kratos-bootstrap/api/gen/go/conf/v1"

	"go-wind-iam/app/core/service/internal/data/ent"
	"go-wind-iam/app/core/service/internal/data/ent/enttest"
)

func newAuthCodeRepoForTest(t *testing.T) (*AuthorizationCodeRepo, *entgo.EntClient[*ent.Client]) {
	t.Helper()
	client := enttest.Open(t, dialect.SQLite, "file:auth_code_repo_test?mode=memory&cache=shared&_fk=1")
	t.Cleanup(func() { _ = client.Close() })

	drv := entsql.OpenDB(dialect.SQLite, nil)
	entClient := entgo.NewEntClient[*ent.Client](client, drv)
	bctx := bootstrap.NewContextWithParam(context.Background(), nil, &conf.Bootstrap{}, log.DefaultLogger)
	return NewAuthorizationCodeRepo(bctx, entClient), entClient
}

// seedAuthCode 建一条未消费授权码。
func seedAuthCode(t *testing.T, entClient *entgo.EntClient[*ent.Client], code string) {
	t.Helper()
	now := time.Now()
	require.NoError(t, entClient.Client().AuthorizationCode.Create().
		SetCode(code).
		SetClientID("cid").
		SetRedirectURI("https://app/cb").
		SetScope("openid").
		SetUserID(1).
		SetExpiresAt(now.Add(5*time.Minute)).
		Exec(context.Background()))
}

// TestAuthorizationCode_MarkUsedIfUnused 消费权守卫：首抢成功,再抢拒绝
// （审计#3-1 回归——原无条件 UPDATE 并发窗口内同码可双花）。
func TestAuthorizationCode_MarkUsedIfUnused(t *testing.T) {
	repo, entClient := newAuthCodeRepoForTest(t)
	seedAuthCode(t, entClient, "code-1")

	won, err := repo.MarkUsedIfUnused(context.Background(), "code-1")
	require.NoError(t, err)
	require.True(t, won, "首次消费应抢到")

	won, err = repo.MarkUsedIfUnused(context.Background(), "code-1")
	require.NoError(t, err)
	require.False(t, won, "第二次消费(并发重放)必须被守卫拒绝")

	// 未知码：同样返回 false（0 行受影响）
	won, err = repo.MarkUsedIfUnused(context.Background(), "no-such-code")
	require.NoError(t, err)
	require.False(t, won)
}
