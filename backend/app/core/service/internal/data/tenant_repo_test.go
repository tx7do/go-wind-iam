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
	"github.com/tx7do/go-utils/trans"
	"github.com/tx7do/kratos-bootstrap/bootstrap"

	conf "github.com/tx7do/kratos-bootstrap/api/gen/go/conf/v1"

	identityV1 "go-wind-iam/api/gen/go/identity/service/v1"
	"go-wind-iam/app/core/service/internal/data/ent"
	"go-wind-iam/app/core/service/internal/data/ent/enttest"
	appViewer "go-wind-iam/pkg/entgo/viewer"
)

// newTenantRepoForTest 内存 SQLite 的最小可用 TenantRepo（真实 ent 客户端 + 真实 mapper）。
func newTenantRepoForTest(t *testing.T) (*TenantRepo, *ent.Client) {
	t.Helper()
	client := enttest.Open(t, dialect.SQLite, "file:tenant_repo_test?mode=memory&cache=shared&_fk=1")
	t.Cleanup(func() { _ = client.Close() })

	drv := entsql.OpenDB(dialect.SQLite, nil)
	entClient := entgo.NewEntClient[*ent.Client](client, drv)
	bctx := bootstrap.NewContextWithParam(context.Background(), nil, &conf.Bootstrap{}, log.DefaultLogger)

	return NewTenantRepo(bctx, entClient), client
}

// TestTenantRepo_AuthFlowJSONRoundTrip 认证流编排列必须真正落库
// （创建 + 更新两条显式 setter 链全覆盖——漏链即本测试红；
// 实机 E2E 曾抓到「200 但零写入」）。
func TestTenantRepo_AuthFlowJSONRoundTrip(t *testing.T) {
	ctx := appViewer.NewSystemViewerContext(context.Background())
	repo, client := newTenantRepoForTest(t)

	// ── 创建路径 ──
	created, err := repo.Create(ctx, &identityV1.Tenant{
		Name:         trans.Ptr("ACME"),
		Code:         trans.Ptr("acme"),
		Status:       trans.Ptr(identityV1.Tenant_ON),
		AuthFlowJson: trans.Ptr(`{"risk":"observe"}`),
	})
	require.NoError(t, err)
	require.NotNil(t, created)

	row, err := client.Tenant.Get(ctx, created.GetId())
	require.NoError(t, err)
	require.Equal(t, `{"risk":"observe"}`, derefStr(row.AuthFlowJSON), "创建链漏 SetNillableAuthFlowJSON 即此处红")

	// ── 更新路径（管理台改认证流编排的写入咽喉点）──
	require.NoError(t, repo.Update(ctx, &identityV1.UpdateTenantRequest{
		Id:   created.GetId(),
		Data: &identityV1.Tenant{AuthFlowJson: trans.Ptr(`{"captcha":"off","mfa":"enforce"}`)},
	}))

	updated, err := client.Tenant.Get(ctx, created.GetId())
	require.NoError(t, err)
	require.Equal(t, `{"captcha":"off","mfa":"enforce"}`, derefStr(updated.AuthFlowJSON), "更新链漏 SetNillableAuthFlowJSON 即此处红")

	// ── 清空路径（租户回退全局策略）──
	require.NoError(t, repo.Update(ctx, &identityV1.UpdateTenantRequest{
		Id:   created.GetId(),
		Data: &identityV1.Tenant{AuthFlowJson: trans.Ptr("")},
	}))
	cleared, err := client.Tenant.Get(ctx, created.GetId())
	require.NoError(t, err)
	require.Equal(t, "", derefStr(cleared.AuthFlowJSON))
}
