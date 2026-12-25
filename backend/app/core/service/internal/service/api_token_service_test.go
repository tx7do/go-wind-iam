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
	"github.com/tx7do/go-utils/trans"
	conf "github.com/tx7do/kratos-bootstrap/api/gen/go/conf/v1"
	"github.com/tx7do/kratos-bootstrap/bootstrap"

	authenticationV1 "go-wind-iam/api/gen/go/authentication/service/v1"
	"go-wind-iam/app/core/service/internal/data"
	"go-wind-iam/app/core/service/internal/data/ent"
	"go-wind-iam/app/core/service/internal/data/ent/enttest"
	appViewer "go-wind-iam/pkg/entgo/viewer"
	"go-wind-iam/pkg/middleware/auth"
)

func apiTokenStackForTest(t *testing.T) (*ent.Client, *ApiTokenService, *data.ApiTokenRepo) {
	t.Helper()
	client := enttest.Open(t, dialect.SQLite, "file:api_token_svc_test?mode=memory&cache=shared&_fk=1")
	t.Cleanup(func() { _ = client.Close() })

	drv := entsql.OpenDB(dialect.SQLite, nil)
	entClient := entgo.NewEntClient[*ent.Client](client, drv)
	bctx := bootstrap.NewContextWithParam(context.Background(), nil, &conf.Bootstrap{}, log.DefaultLogger)

	repo := data.NewApiTokenRepo(bctx, entClient)
	svc := NewApiTokenService(bctx, repo)
	return client, svc, repo
}

func operatorCtx(base context.Context, tenantID, userID int64) context.Context {
	return auth.NewContext(base, &authenticationV1.UserTokenPayload{
		TenantId: &tenantID,
		UserId:   userID,
	})
}

func TestApiTokenService_LifecycleAndTenantIsolation(t *testing.T) {
	_, svc, repo := apiTokenStackForTest(t)
	sysCtx := appViewer.NewSystemViewerContext(context.Background())

	tenant1Ctx := operatorCtx(sysCtx, 1, 10)
	platformCtx := operatorCtx(sysCtx, 0, 1)

	// 缺名称拒绝
	_, err := svc.Create(tenant1Ctx, &authenticationV1.CreateApiTokenRequest{})
	require.Error(t, err)

	// 非法 expires_at 拒绝
	_, err = svc.Create(tenant1Ctx, &authenticationV1.CreateApiTokenRequest{
		Name:      "bad-exp",
		ExpiresAt: trans.Ptr("not-rfc3339"),
	})
	require.Error(t, err)

	// 回归：租户 1 操作者不得越权创建/列出租户 2 令牌
	_, err = svc.Create(tenant1Ctx, &authenticationV1.CreateApiTokenRequest{
		TenantId: trans.Ptr(int64(2)),
		Name:     "hijack",
	})
	require.Error(t, err, "租户管理员不得跨租户创建 API 令牌")

	_, err = svc.List(tenant1Ctx, &authenticationV1.ListApiTokensRequest{TenantId: trans.Ptr(int64(2))})
	require.Error(t, err, "租户管理员不得跨租户列出 API 令牌")

	// 正常创建租户 1 令牌
	future := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	created, err := svc.Create(tenant1Ctx, &authenticationV1.CreateApiTokenRequest{
		Name:      "ci-bot",
		Scopes:    []string{"/admin/v1/users/*"},
		ExpiresAt: trans.Ptr(future),
	})
	require.NoError(t, err)
	require.True(t, len(created.GetToken()) > 10)
	require.Equal(t, "ENABLED", created.GetData().GetStatus())
	tokenID := created.GetData().GetId()

	// 平台管理员可按指定租户创建并查看
	platCreated, err := svc.Create(platformCtx, &authenticationV1.CreateApiTokenRequest{
		TenantId: trans.Ptr(int64(2)),
		Name:     "t2-bot",
	})
	require.NoError(t, err)
	require.NotEmpty(t, platCreated.GetToken())

	list1, err := svc.List(tenant1Ctx, &authenticationV1.ListApiTokensRequest{})
	require.NoError(t, err)
	require.Len(t, list1.GetItems(), 1)
	require.Equal(t, "ci-bot", list1.GetItems()[0].GetName())

	// 校验主链路：有效 / 停用失效 / 非法前缀
	authSvc := &AuthenticationService{apiTokenRepo: repo}
	valid, err := authSvc.ValidateApiToken(sysCtx, &authenticationV1.ValidateApiTokenRequest{Token: created.GetToken()})
	require.NoError(t, err)
	require.True(t, valid.GetValid())
	require.Equal(t, []string{"/admin/v1/users/*"}, valid.GetScopes())
	require.Equal(t, []string{"api-token"}, valid.GetPayload().GetRoles())

	// 等待异步 UpdateLastUsed 落库
	require.Eventually(t, func() bool {
		list, lerr := svc.List(tenant1Ctx, &authenticationV1.ListApiTokensRequest{})
		return lerr == nil && len(list.GetItems()) == 1 && list.GetItems()[0].GetLastUsedAt() != ""
	}, 2*time.Second, 20*time.Millisecond, "ValidateApiToken 必须成功写入 last_used_at")

	// 非法前缀 / 不存在
	bad, err := authSvc.ValidateApiToken(sysCtx, &authenticationV1.ValidateApiTokenRequest{Token: "not-at-prefix"})
	require.NoError(t, err)
	require.False(t, bad.GetValid())

	// 停用后立即失效
	_, err = svc.UpdateStatus(tenant1Ctx, &authenticationV1.UpdateApiTokenStatusRequest{Id: tokenID, Status: "DISABLED"})
	require.NoError(t, err)
	disabledResp, err := authSvc.ValidateApiToken(sysCtx, &authenticationV1.ValidateApiTokenRequest{Token: created.GetToken()})
	require.NoError(t, err)
	require.False(t, disabledResp.GetValid())

	// 删除
	_, err = svc.Delete(tenant1Ctx, &authenticationV1.DeleteApiTokenRequest{Id: tokenID})
	require.NoError(t, err)
	listAfter, err := svc.List(tenant1Ctx, &authenticationV1.ListApiTokensRequest{})
	require.NoError(t, err)
	require.Empty(t, listAfter.GetItems())
}
