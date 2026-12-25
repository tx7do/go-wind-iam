package service

import (
	"context"
	"testing"

	"github.com/go-kratos/kratos/v2/log"
	kratosTransport "github.com/go-kratos/kratos/v2/transport"
	"github.com/stretchr/testify/require"
	"github.com/tx7do/go-utils/trans"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/types/known/emptypb"

	adminV1 "go-wind-iam/api/gen/go/admin/service/v1"
	authenticationV1 "go-wind-iam/api/gen/go/authentication/service/v1"
	"go-wind-iam/pkg/constants"
	"go-wind-iam/pkg/middleware/auth"
)

type stubAuthSvcClient struct {
	authenticationV1.AuthenticationServiceClient
	sessionsResp *authenticationV1.ListOidcSessionsResponse
	revokedResp  *authenticationV1.RevokeOidcUserSessionsResponse
	consentsResp *authenticationV1.ListOAuthConsentsResponse
}

func (c *stubAuthSvcClient) ListOidcSessions(context.Context, *authenticationV1.ListOidcSessionsRequest, ...grpc.CallOption) (*authenticationV1.ListOidcSessionsResponse, error) {
	return c.sessionsResp, nil
}
func (c *stubAuthSvcClient) RevokeOidcSession(context.Context, *authenticationV1.RevokeOidcSessionRequest, ...grpc.CallOption) (*emptypb.Empty, error) {
	return &emptypb.Empty{}, nil
}
func (c *stubAuthSvcClient) RevokeOidcUserSessions(context.Context, *authenticationV1.RevokeOidcUserSessionsRequest, ...grpc.CallOption) (*authenticationV1.RevokeOidcUserSessionsResponse, error) {
	return c.revokedResp, nil
}
func (c *stubAuthSvcClient) ListOAuthConsents(context.Context, *authenticationV1.ListOAuthConsentsRequest, ...grpc.CallOption) (*authenticationV1.ListOAuthConsentsResponse, error) {
	return c.consentsResp, nil
}
func (c *stubAuthSvcClient) RevokeOAuthConsent(context.Context, *authenticationV1.RevokeOAuthConsentRequest, ...grpc.CallOption) (*emptypb.Empty, error) {
	return &emptypb.Empty{}, nil
}

func sessionOpCtx(userID, tenantID int64, sessionID string) context.Context {
	ctx := auth.NewContext(context.Background(), &authenticationV1.UserTokenPayload{
		UserId:   userID,
		TenantId: trans.Ptr(tenantID),
	})
	if sessionID != "" {
		tr := &fakeTransporter{operation: "session", header: &testHeader{}}
		tr.header.Set(currentSessionHeader, sessionID)
		ctx = kratosTransport.NewServerContext(ctx, tr)
	}
	return ctx
}

func TestSessionService_SelfAndAdminFlows(t *testing.T) {
	stub := &stubAuthSvcClient{
		sessionsResp: &authenticationV1.ListOidcSessionsResponse{
			Items: []*authenticationV1.OidcSessionItem{
				{SessionId: "s-cur", UserId: 10, Username: "alice"},
				{SessionId: "s-oth", UserId: 10, Username: "alice"},
			},
		},
		revokedResp: &authenticationV1.RevokeOidcUserSessionsResponse{Revoked: 1},
		consentsResp: &authenticationV1.ListOAuthConsentsResponse{
			Items: []*authenticationV1.OAuthConsentItem{{ClientId: "app-1", ClientName: "App 1", Scope: "openid"}},
		},
	}
	svc := &SessionService{
		log:                         log.NewHelper(log.DefaultLogger),
		authenticationServiceClient: stub,
	}

	// nil header 安全
	nilHdrCtx := kratosTransport.NewServerContext(context.Background(), &fakeTransporter{operation: "x"})
	require.Equal(t, "", currentSessionID(nilHdrCtx))

	// 我的会话（标记当前设备）
	myCtx := sessionOpCtx(10, 1, "s-cur")
	res, err := svc.ListMySessions(myCtx, &emptypb.Empty{})
	require.NoError(t, err)
	require.Len(t, res.GetItems(), 2)
	require.True(t, res.GetItems()[0].GetCurrent())
	require.False(t, res.GetItems()[1].GetCurrent())

	// 踢出自己会话 / 参数校验
	_, err = svc.RevokeMySession(myCtx, &adminV1.RevokeSessionRequest{})
	require.Error(t, err)
	_, err = svc.RevokeMySession(myCtx, &adminV1.RevokeSessionRequest{Id: "s-oth"})
	require.NoError(t, err)

	rev, err := svc.RevokeOtherSessions(myCtx, &emptypb.Empty{})
	require.NoError(t, err)
	require.Equal(t, int32(1), rev.GetRevoked())

	// 授权列表 / 撤销
	cons, err := svc.ListMyConsents(myCtx, &emptypb.Empty{})
	require.NoError(t, err)
	require.Len(t, cons.GetItems(), 1)
	require.Equal(t, "app-1", cons.GetItems()[0].GetClientId())

	_, err = svc.RevokeMyConsent(myCtx, &adminV1.RevokeConsentRequest{})
	require.Error(t, err)
	_, err = svc.RevokeMyConsent(myCtx, &adminV1.RevokeConsentRequest{Id: "app-1"})
	require.NoError(t, err)

	// 平台管理员监控：非平台拒绝，平台放行
	tenantCtx := sessionOpCtx(10, 1, "")
	_, err = svc.ListAllSessions(tenantCtx, &emptypb.Empty{})
	require.Error(t, err)
	_, err = svc.RevokeAnySession(tenantCtx, &adminV1.RevokeAnySessionRequest{UserId: 10, SessionId: "s-oth"})
	require.Error(t, err)

	platCtx := auth.NewContext(context.Background(), &authenticationV1.UserTokenPayload{
		UserId:   1,
		TenantId: trans.Ptr(int64(0)),
		Roles:    []string{constants.PlatformAdminRoleCode},
	})
	all, err := svc.ListAllSessions(platCtx, &emptypb.Empty{})
	require.NoError(t, err)
	require.Len(t, all.GetItems(), 2)
	_, err = svc.RevokeAnySession(platCtx, &adminV1.RevokeAnySessionRequest{})
	require.Error(t, err)
	_, err = svc.RevokeAnySession(platCtx, &adminV1.RevokeAnySessionRequest{UserId: 10, SessionId: "s-oth"})
	require.NoError(t, err)

	// 管理员按用户查/踢参数校验
	_, err = svc.ListUserSessions(platCtx, &adminV1.ListUserSessionsRequest{})
	require.Error(t, err)
	_, err = svc.ListUserSessions(platCtx, &adminV1.ListUserSessionsRequest{Id: 10})
	require.NoError(t, err)
	_, err = svc.RevokeUserSessions(platCtx, &adminV1.RevokeUserSessionsRequest{})
	require.Error(t, err)
	_, err = svc.RevokeUserSessions(platCtx, &adminV1.RevokeUserSessionsRequest{Id: 10})
	require.NoError(t, err)

	// 未登录拒绝
	_, err = svc.ListMySessions(context.Background(), &emptypb.Empty{})
	require.Error(t, err)
	_, err = svc.RevokeMySession(context.Background(), &adminV1.RevokeSessionRequest{Id: "x"})
	require.Error(t, err)
	_, err = svc.RevokeOtherSessions(context.Background(), &emptypb.Empty{})
	require.Error(t, err)
	_, err = svc.ListMyConsents(context.Background(), &emptypb.Empty{})
	require.Error(t, err)
	_, err = svc.RevokeMyConsent(context.Background(), &adminV1.RevokeConsentRequest{Id: "x"})
	require.Error(t, err)
}
