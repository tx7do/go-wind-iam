package service

import (
	"context"

	"github.com/go-kratos/kratos/v2/log"
	kratosTransport "github.com/go-kratos/kratos/v2/transport"
	"github.com/tx7do/go-utils/trans"
	"github.com/tx7do/kratos-bootstrap/bootstrap"
	"google.golang.org/protobuf/types/known/emptypb"

	adminV1 "go-wind-iam/api/gen/go/admin/service/v1"
	authenticationV1 "go-wind-iam/api/gen/go/authentication/service/v1"
	"go-wind-iam/pkg/middleware/auth"
)

// SessionService 会话管理 BFF(设备可见性)。
//
// 会话事实源在 core 的 Redis,本服务只做鉴权收敛与字段整形:
// - 用户自助只看/踢自己的会话;
// - 管理员可按 user_id 代管(强制下线)。
//
// 「当前设备」的判定:请求头 X-Session-Id 由前端带上(它持有自己的 OIDC 会话 cookie
// 时才能读到),admin 侧不信任其它来源。
type SessionService struct {
	adminV1.SessionServiceHTTPServer

	log *log.Helper

	authenticationServiceClient authenticationV1.AuthenticationServiceClient
}

func NewSessionService(
	ctx *bootstrap.Context,
	authenticationServiceClient authenticationV1.AuthenticationServiceClient,
) *SessionService {
	return &SessionService{
		log:                         log.NewHelper(log.With(ctx.GetLogger(), "module", "session/service/admin-service")),
		authenticationServiceClient: authenticationServiceClient,
	}
}

// ListMySessions 我的登录设备。
func (s *SessionService) ListMySessions(ctx context.Context, _ *emptypb.Empty) (*adminV1.ListSessionsResponse, error) {
	operator, err := auth.FromContext(ctx)
	if err != nil {
		return nil, err
	}

	resp, err := s.authenticationServiceClient.ListOidcSessions(ctx, &authenticationV1.ListOidcSessionsRequest{
		UserId: operator.GetUserId(),
	})
	if err != nil {
		return nil, err
	}

	current := currentSessionID(ctx)
	items := make([]*adminV1.Session, 0, len(resp.GetItems()))
	for _, it := range resp.GetItems() {
		items = append(items, toAdminSession(it, current))
	}
	return &adminV1.ListSessionsResponse{Items: items}, nil
}

// RevokeMySession 踢出自己的一条会话。
// 注意:踢掉的若正是当前设备,前端需要重新登录(返回成功,由前端处理跳转)。
func (s *SessionService) RevokeMySession(ctx context.Context, req *adminV1.RevokeSessionRequest) (*emptypb.Empty, error) {
	operator, err := auth.FromContext(ctx)
	if err != nil {
		return nil, err
	}
	if req.GetId() == "" {
		return nil, adminV1.ErrorBadRequest("session_id is required")
	}

	if _, err = s.authenticationServiceClient.RevokeOidcSession(ctx, &authenticationV1.RevokeOidcSessionRequest{
		UserId:    operator.GetUserId(),
		SessionId: req.GetId(),
	}); err != nil {
		return nil, err
	}
	return &emptypb.Empty{}, nil
}

// RevokeOtherSessions 踢出我的其他全部会话(保留当前这台)。
func (s *SessionService) RevokeOtherSessions(ctx context.Context, _ *emptypb.Empty) (*adminV1.RevokeSessionsResponse, error) {
	operator, err := auth.FromContext(ctx)
	if err != nil {
		return nil, err
	}

	resp, err := s.authenticationServiceClient.RevokeOidcUserSessions(ctx, &authenticationV1.RevokeOidcUserSessionsRequest{
		UserId:        operator.GetUserId(),
		KeepSessionId: currentSessionID(ctx),
	})
	if err != nil {
		return nil, err
	}
	return &adminV1.RevokeSessionsResponse{Revoked: resp.GetRevoked()}, nil
}

// ListAllSessions 全量在线会话(平台管理员"在线会话监控"页):
// 透传 core 的 all=true 分支,按最后活跃倒序返回(上限 500)。
func (s *SessionService) ListAllSessions(ctx context.Context, _ *emptypb.Empty) (*adminV1.ListSessionsResponse, error) {
	if err := requirePlatformAdmin(ctx, s.log, "session monitoring"); err != nil {
		return nil, err
	}

	resp, err := s.authenticationServiceClient.ListOidcSessions(ctx, &authenticationV1.ListOidcSessionsRequest{
		All:   trans.Ptr(true),
		Limit: trans.Ptr(int32(500)),
	})
	if err != nil {
		return nil, err
	}

	items := make([]*adminV1.Session, 0, len(resp.GetItems()))
	for _, it := range resp.GetItems() {
		items = append(items, toAdminSession(it, ""))
	}
	return &adminV1.ListSessionsResponse{Items: items}, nil
}

// RevokeAnySession 强制下线任一会话(平台管理员):
// 走 core RevokeOidcSession(连带 refresh 失效 + back-channel 通知已授权应用)。
func (s *SessionService) RevokeAnySession(ctx context.Context, req *adminV1.RevokeAnySessionRequest) (*emptypb.Empty, error) {
	if err := requirePlatformAdmin(ctx, s.log, "session monitoring"); err != nil {
		return nil, err
	}
	if req.GetSessionId() == "" || req.GetUserId() <= 0 {
		return nil, adminV1.ErrorBadRequest("session_id and user_id are required")
	}

	if _, err := s.authenticationServiceClient.RevokeOidcSession(ctx, &authenticationV1.RevokeOidcSessionRequest{
		UserId:    req.GetUserId(),
		SessionId: req.GetSessionId(),
	}); err != nil {
		return nil, err
	}
	return &emptypb.Empty{}, nil
}

// ListUserSessions 管理员查看某用户的会话。
func (s *SessionService) ListUserSessions(ctx context.Context, req *adminV1.ListUserSessionsRequest) (*adminV1.ListSessionsResponse, error) {
	if req.GetId() <= 0 {
		return nil, adminV1.ErrorBadRequest("user_id is required")
	}

	resp, err := s.authenticationServiceClient.ListOidcSessions(ctx, &authenticationV1.ListOidcSessionsRequest{
		UserId: req.GetId(),
	})
	if err != nil {
		return nil, err
	}

	current := currentSessionID(ctx)
	items := make([]*adminV1.Session, 0, len(resp.GetItems()))
	for _, it := range resp.GetItems() {
		items = append(items, toAdminSession(it, current))
	}
	return &adminV1.ListSessionsResponse{Items: items}, nil
}

// RevokeUserSessions 管理员强制下线某用户(keep_session_id 为空则全踢)。
func (s *SessionService) RevokeUserSessions(ctx context.Context, req *adminV1.RevokeUserSessionsRequest) (*adminV1.RevokeSessionsResponse, error) {
	if req.GetId() <= 0 {
		return nil, adminV1.ErrorBadRequest("user_id is required")
	}

	resp, err := s.authenticationServiceClient.RevokeOidcUserSessions(ctx, &authenticationV1.RevokeOidcUserSessionsRequest{
		UserId:        req.GetId(),
		KeepSessionId: req.GetKeepSessionId(),
	})
	if err != nil {
		return nil, err
	}
	return &adminV1.RevokeSessionsResponse{Revoked: resp.GetRevoked()}, nil
}

// ListMyConsents 我的已授权应用（OIDC consent）。
func (s *SessionService) ListMyConsents(ctx context.Context, _ *emptypb.Empty) (*adminV1.ListConsentsResponse, error) {
	operator, err := auth.FromContext(ctx)
	if err != nil {
		return nil, err
	}

	resp, err := s.authenticationServiceClient.ListOAuthConsents(ctx, &authenticationV1.ListOAuthConsentsRequest{
		UserId: operator.GetUserId(),
	})
	if err != nil {
		return nil, err
	}

	items := make([]*adminV1.Consent, 0, len(resp.GetItems()))
	for _, it := range resp.GetItems() {
		items = append(items, &adminV1.Consent{
			ClientId:   it.GetClientId(),
			ClientName: it.GetClientName(),
			Scope:      it.GetScope(),
			GrantedAt:  it.GetGrantedAt(),
		})
	}
	return &adminV1.ListConsentsResponse{Items: items}, nil
}

// RevokeMyConsent 撤销我的某应用授权（下次授权重新询问）。
func (s *SessionService) RevokeMyConsent(ctx context.Context, req *adminV1.RevokeConsentRequest) (*emptypb.Empty, error) {
	operator, err := auth.FromContext(ctx)
	if err != nil {
		return nil, err
	}
	if req.GetId() == "" {
		return nil, adminV1.ErrorBadRequest("client_id is required")
	}

	if _, err = s.authenticationServiceClient.RevokeOAuthConsent(ctx, &authenticationV1.RevokeOAuthConsentRequest{
		UserId:   operator.GetUserId(),
		ClientId: req.GetId(),
	}); err != nil {
		return nil, err
	}
	return &emptypb.Empty{}, nil
}

// ────────────────────────── 信任设备(MFA 记住本设备) ──────────────────────────

// ListMyTrustedDevices 我的信任设备。
func (s *SessionService) ListMyTrustedDevices(ctx context.Context, _ *emptypb.Empty) (*adminV1.ListTrustedDevicesResponse, error) {
	operator, err := auth.FromContext(ctx)
	if err != nil {
		return nil, err
	}

	resp, err := s.authenticationServiceClient.ListTrustedDevices(ctx, &authenticationV1.ListTrustedDevicesRequest{
		UserId: operator.GetUserId(),
	})
	if err != nil {
		return nil, err
	}
	return &adminV1.ListTrustedDevicesResponse{Items: toAdminTrustedDevices(resp.GetItems())}, nil
}

// RevokeMyTrustedDevice 撤销我的一台信任设备。
func (s *SessionService) RevokeMyTrustedDevice(ctx context.Context, req *adminV1.RevokeMyTrustedDeviceRequest) (*emptypb.Empty, error) {
	operator, err := auth.FromContext(ctx)
	if err != nil {
		return nil, err
	}
	if req.GetToken() == "" {
		return nil, adminV1.ErrorBadRequest("token is required")
	}

	if _, err = s.authenticationServiceClient.RevokeTrustedDevice(ctx, &authenticationV1.RevokeTrustedDeviceRequest{
		UserId: operator.GetUserId(),
		Token:  req.GetToken(),
	}); err != nil {
		return nil, err
	}
	return &emptypb.Empty{}, nil
}

// RevokeAllMyTrustedDevices 撤销我的全部信任设备。
func (s *SessionService) RevokeAllMyTrustedDevices(ctx context.Context, _ *emptypb.Empty) (*adminV1.RevokeTrustedDevicesResponse, error) {
	operator, err := auth.FromContext(ctx)
	if err != nil {
		return nil, err
	}

	resp, err := s.authenticationServiceClient.RevokeAllTrustedDevices(ctx, &authenticationV1.RevokeAllTrustedDevicesRequest{
		UserId: operator.GetUserId(),
	})
	if err != nil {
		return nil, err
	}
	return &adminV1.RevokeTrustedDevicesResponse{Revoked: resp.GetRevoked()}, nil
}

// ListUserTrustedDevices 管理员查看某用户的信任设备。
func (s *SessionService) ListUserTrustedDevices(ctx context.Context, req *adminV1.ListUserTrustedDevicesRequest) (*adminV1.ListTrustedDevicesResponse, error) {
	if req.GetId() <= 0 {
		return nil, adminV1.ErrorBadRequest("user_id is required")
	}

	resp, err := s.authenticationServiceClient.ListTrustedDevices(ctx, &authenticationV1.ListTrustedDevicesRequest{
		UserId: req.GetId(),
	})
	if err != nil {
		return nil, err
	}
	return &adminV1.ListTrustedDevicesResponse{Items: toAdminTrustedDevices(resp.GetItems())}, nil
}

// RevokeUserTrustedDevices 管理员撤销某用户的全部信任设备(下次登录全部重新走 MFA)。
func (s *SessionService) RevokeUserTrustedDevices(ctx context.Context, req *adminV1.RevokeUserTrustedDevicesRequest) (*adminV1.RevokeTrustedDevicesResponse, error) {
	if req.GetId() <= 0 {
		return nil, adminV1.ErrorBadRequest("user_id is required")
	}

	resp, err := s.authenticationServiceClient.RevokeAllTrustedDevices(ctx, &authenticationV1.RevokeAllTrustedDevicesRequest{
		UserId: req.GetId(),
	})
	if err != nil {
		return nil, err
	}
	return &adminV1.RevokeTrustedDevicesResponse{Revoked: resp.GetRevoked()}, nil
}

// toAdminTrustedDevices core 信任设备项 → admin 视图(字段一一对应,层间解耦)。
func toAdminTrustedDevices(items []*authenticationV1.TrustedDeviceItem) []*adminV1.TrustedDevice {
	adminItems := make([]*adminV1.TrustedDevice, 0, len(items))
	for _, it := range items {
		adminItems = append(adminItems, &adminV1.TrustedDevice{
			Token:       it.GetToken(),
			TokenPrefix: it.GetTokenPrefix(),
			DeviceId:    it.GetDeviceId(),
			Ip:          it.GetIp(),
			IssuedAt:    it.GetIssuedAt(),
			ExpiresAt:   it.GetExpiresAt(),
			LastUsedAt:  it.GetLastUsedAt(),
		})
	}
	return adminItems
}

// currentSessionID 读前端带上的当前会话标识(请求头 X-Session-Id)。
// 缺失时返回空,即不标记"当前设备"——宁可少标也不错标。
func currentSessionID(ctx context.Context) string {
	tr, ok := kratosTransport.FromServerContext(ctx)
	if !ok || tr.RequestHeader() == nil {
		return ""
	}
	return tr.RequestHeader().Get(currentSessionHeader)
}

// currentSessionHeader 前端标注自身会话的请求头。
const currentSessionHeader = "X-Session-Id"

// toAdminSession core 会话项 → admin 视图(补齐「当前设备」标记)。
func toAdminSession(it *authenticationV1.OidcSessionItem, current string) *adminV1.Session {
	return &adminV1.Session{
		SessionId:  it.GetSessionId(),
		UserId:     it.GetUserId(),
		Username:   it.GetUsername(),
		UserAgent:  it.GetUserAgent(),
		Ip:         it.GetIp(),
		AuthMethod: it.GetAuthMethod(),
		ClientIds:  it.GetClientIds(),
		CreatedAt:  it.GetCreatedAt(),
		LastSeen:   it.GetLastSeen(),
		Current:    current != "" && it.GetSessionId() == current,
		Location:   it.GetLocation(),
	}
}
