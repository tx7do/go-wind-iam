package service

import (
	"context"
	"time"

	"github.com/go-kratos/kratos/v2/log"
	kratosHttp "github.com/go-kratos/kratos/v2/transport/http"
	"github.com/tx7do/go-utils/timeutil"
	"github.com/tx7do/go-utils/trans"
	"github.com/tx7do/kratos-bootstrap/bootstrap"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/fieldmaskpb"

	adminV1 "go-wind-iam/api/gen/go/admin/service/v1"
	authenticationV1 "go-wind-iam/api/gen/go/authentication/service/v1"
	identityV1 "go-wind-iam/api/gen/go/identity/service/v1"

	"go-wind-iam/pkg/license"
	"go-wind-iam/pkg/middleware/auth"
	applogging "go-wind-iam/pkg/middleware/logging"
	"go-wind-iam/pkg/sso"
)

type AuthenticationService struct {
	adminV1.AuthenticationServiceHTTPServer

	log *log.Helper

	authenticationServiceClient authenticationV1.AuthenticationServiceClient
	userServiceClient           identityV1.UserServiceClient
}

func NewAuthenticationService(
	ctx *bootstrap.Context,
	authenticationServiceClient authenticationV1.AuthenticationServiceClient,
	userServiceClient identityV1.UserServiceClient,
) *AuthenticationService {
	return &AuthenticationService{
		log:                         log.NewHelper(log.With(ctx.GetLogger(), "module", "user/service/admin-service")),
		authenticationServiceClient: authenticationServiceClient,
		userServiceClient:           userServiceClient,
	}
}

// Login 登录
func (s *AuthenticationService) Login(ctx context.Context, req *authenticationV1.LoginRequest) (*authenticationV1.LoginResponse, error) {
	if req == nil {
		return nil, authenticationV1.ErrorBadRequest("invalid request")
	}

	req.ClientType = trans.Ptr(authenticationV1.ClientType_admin)

	if req.GetGrantType() == authenticationV1.GrantType_refresh_token {
		operator, err := auth.FromContext(ctx)
		if err != nil {
			return nil, err
		}

		req.Jti = operator.Jti
		req.UserId = trans.Ptr(operator.GetUserId())
	}

	// 把真实客户端 IP/UA 透传给 core：core 侧只有 gRPC 上下文，取不到 HTTP 头，
	// 否则设备会话的 IP/地理位置/UA 永远是空的。
	ctx = withClientMeta(ctx)

	resp, err := s.authenticationServiceClient.Login(ctx, req)
	if err != nil {
		return nil, err
	}

	// 登录成功记录最后登录时间与 IP（用户列表/个人中心展示用）；失败不阻断登录。
	// 网关层才有原始 HTTP 请求可取真实 IP，故在此记录而非 core 服务。
	if req.GetGrantType() == authenticationV1.GrantType_password {
		s.recordUserLastLogin(ctx, req.GetUserId(), resp)
	}

	return resp, nil
}

// clientIPMetadataKey 承载真实客户端 IP 的 gRPC 元数据键（与 core 侧约定）。
const clientIPMetadataKey = "x-client-real-ip"

// clientUserAgentMetadataKey 承载客户端 UA 的 gRPC 元数据键（与 core 侧约定）。
// 与 IP 同理：core 侧只有 gRPC 上下文，取不到入站 HTTP 的 User-Agent 头，
// 不在此透传的话设备会话的 UA 永远为空。
const clientUserAgentMetadataKey = "x-client-user-agent"

// withClientMeta 从入站 HTTP 请求取真实 IP 与 UA 并写入出站 gRPC 元数据；
// 两者都取不到则原样返回。
func withClientMeta(ctx context.Context) context.Context {
	htr, ok := kratosHttp.RequestFromServerContext(ctx)
	if !ok || htr == nil {
		return ctx
	}
	if ip := applogging.ClientRealIP(htr); ip != "" {
		ctx = metadata.AppendToOutgoingContext(ctx, clientIPMetadataKey, ip)
	}
	if ua := htr.Header.Get(applogging.HeaderKeyUserAgent); ua != "" {
		ctx = metadata.AppendToOutgoingContext(ctx, clientUserAgentMetadataKey, ua)
	}
	return ctx
}

// recordUserLastLogin 记录用户最后登录时间与 IP。
// ImpersonateUser 用户模拟登录转发（管理员排障；权限由 OPA 端点策略约束）。
func (s *AuthenticationService) ImpersonateUser(ctx context.Context, req *authenticationV1.ImpersonateUserRequest) (*authenticationV1.LoginResponse, error) {
	return s.authenticationServiceClient.ImpersonateUser(ctx, req)
}
func (s *AuthenticationService) recordUserLastLogin(ctx context.Context, userID int64, resp *authenticationV1.LoginResponse) {
	if userID == 0 || s.userServiceClient == nil {
		return
	}

	var clientIP string
	if htr, ok := kratosHttp.RequestFromServerContext(ctx); ok && htr != nil {
		clientIP = applogging.ClientRealIP(htr)
	}

	mask, err := fieldmaskpb.New(&identityV1.User{}, "last_login_at", "last_login_ip")
	if err != nil {
		s.log.Errorf("build last-login fieldmask failed: %s", err.Error())
		return
	}
	if _, uerr := s.userServiceClient.Update(ctx, &identityV1.UpdateUserRequest{
		Id: userID,
		Data: &identityV1.User{
			LastLoginAt: timeutil.TimeToTimestamppb(trans.Ptr(time.Now())),
			LastLoginIp: trans.Ptr(clientIP),
		},
		UpdateMask: mask,
	}); uerr != nil {
		s.log.Errorf("record last login for user [%d] failed: %s", userID, uerr.Error())
	}
}

// Capabilities 查询平台已授权的企业能力(公开接口;开源构建恒为空)。
func (s *AuthenticationService) Capabilities(ctx context.Context, _ *emptypb.Empty) (*adminV1.CapabilitiesResponse, error) {
	return &adminV1.CapabilitiesResponse{
		Capabilities: license.Capabilities(),
	}, nil
}

// GetLoginLockout 查询账号登录失败锁定状态（公开；登录页在失败后提示剩余时间）。
// 只查询账号维度，IP 维度不对外暴露（避免被用来探测内网/客户端信息）。
func (s *AuthenticationService) GetLoginLockout(ctx context.Context, req *authenticationV1.GetLoginLockoutRequest) (*authenticationV1.GetLoginLockoutResponse, error) {
	if req.GetUsername() == "" {
		return nil, adminV1.ErrorBadRequest("username is required")
	}
	return s.authenticationServiceClient.GetLoginLockout(ctx, &authenticationV1.GetLoginLockoutRequest{
		Username: req.GetUsername(),
	})
}

// UnlockLoginLockout 解除账号登录锁定（管理员解锁被锁定的用户）。
func (s *AuthenticationService) UnlockLoginLockout(ctx context.Context, req *authenticationV1.UnlockLoginLockoutRequest) (*emptypb.Empty, error) {
	if req.GetUsername() == "" {
		return nil, adminV1.ErrorBadRequest("username is required")
	}
	return s.authenticationServiceClient.UnlockLoginLockout(ctx, req)
}

// ssoUnavailable 单点登录不可用的统一报错:
// 开源构建未配置校验器,或企业构建未启用 sso 能力(校验器仅在能力开启时装配)。
func ssoUnavailable() error {
	return authenticationV1.ErrorBadRequest("single sign-on is not available on this deployment")
}

// ssoReady 单点登录入口的可用性判定(开源侧协议通用,不感知具体能力名)。
func ssoReady() bool {
	return license.IsConfigured() && sso.Available()
}

// SsoAuthorize 生成 IdP 授权地址与防 CSRF 的 state(公开接口)。
func (s *AuthenticationService) SsoAuthorize(ctx context.Context, _ *emptypb.Empty) (*adminV1.SsoAuthorizeResponse, error) {
	if !ssoReady() {
		return nil, ssoUnavailable()
	}

	authorizeURL, state, err := sso.Current().AuthorizeURL(ctx)
	if err != nil {
		return nil, err
	}
	return &adminV1.SsoAuthorizeResponse{
		AuthorizeUrl: authorizeURL,
		State:        state,
	}, nil
}

// SsoCallback 授权码换平台令牌(公开接口):校验 state 与 IdP 令牌后,
// 以已验证身份经 core 换取与密码登录等价的平台令牌。
func (s *AuthenticationService) SsoCallback(ctx context.Context, req *adminV1.SsoCallbackRequest) (*authenticationV1.LoginResponse, error) {
	if !ssoReady() {
		return nil, ssoUnavailable()
	}
	if req == nil || req.GetCode() == "" || req.GetState() == "" {
		return nil, authenticationV1.ErrorBadRequest("invalid request")
	}

	provider, identityType, identifier, err := sso.Current().Verify(ctx, req.GetCode(), req.GetState())
	if err != nil {
		return nil, err
	}

	resp, err := s.authenticationServiceClient.SsoLogin(ctx, &authenticationV1.SsoLoginRequest{
		Provider:     provider,
		IdentityType: identityType,
		Identifier:   identifier,
		ClientType:   authenticationV1.ClientType_admin,
	})
	if err != nil {
		return nil, err
	}

	// 记录最后登录(失败不阻断登录);用户可能按邮箱映射,先取回用户 ID。
	if user, gerr := s.userServiceClient.Get(ctx, &identityV1.GetUserRequest{
		QueryBy: &identityV1.GetUserRequest_Email{Email: identifier},
	}); gerr == nil {
		s.recordUserLastLogin(ctx, user.GetId(), resp)
	}

	return resp, nil
}

// Logout 登出
func (s *AuthenticationService) Logout(ctx context.Context, _ *emptypb.Empty) (*emptypb.Empty, error) {
	operator, err := auth.FromContext(ctx)
	if err != nil {
		return nil, err
	}

	return s.authenticationServiceClient.Logout(ctx, &authenticationV1.LogoutRequest{
		ClientType: authenticationV1.ClientType_admin,
		UserId:     operator.GetUserId(),
	})
}

// RefreshToken 刷新令牌
func (s *AuthenticationService) RefreshToken(ctx context.Context, req *authenticationV1.LoginRequest) (*authenticationV1.LoginResponse, error) {
	if req == nil {
		return nil, authenticationV1.ErrorBadRequest("invalid request")
	}

	operator, err := auth.FromContext(ctx)
	if err != nil {
		return nil, err
	}

	req.ClientType = trans.Ptr(authenticationV1.ClientType_admin)
	req.UserId = trans.Ptr(operator.GetUserId())
	req.Jti = operator.Jti

	return s.authenticationServiceClient.RefreshToken(ctx, req)
}

func (s *AuthenticationService) WhoAmI(ctx context.Context, _ *emptypb.Empty) (*authenticationV1.WhoAmIResponse, error) {
	// 获取操作人信息
	operator, err := auth.FromContext(ctx)
	if err != nil {
		return nil, err
	}

	return &authenticationV1.WhoAmIResponse{
		UserId:   operator.GetUserId(),
		Username: operator.GetUsername(),
	}, nil
}

// ────────────────────────── P12 自助注册与找回闭环 ──────────────────────────

// SendRegisterCode 发送注册验证码（公开）。
func (s *AuthenticationService) SendRegisterCode(ctx context.Context, req *authenticationV1.SendVerificationCodeRequest) (*emptypb.Empty, error) {
	return s.authenticationServiceClient.SendRegisterCode(ctx, req)
}

// RegisterByCode 凭验证码自助注册（公开）。
func (s *AuthenticationService) RegisterByCode(ctx context.Context, req *authenticationV1.RegisterByCodeRequest) (*authenticationV1.RegisterUserResponse, error) {
	return s.authenticationServiceClient.RegisterByCode(ctx, req)
}

// StartPasskeyLogin Passkey 优先登录第一步（公开）。
func (s *AuthenticationService) StartPasskeyLogin(ctx context.Context, req *emptypb.Empty) (*authenticationV1.StartPasskeyLoginResponse, error) {
	return s.authenticationServiceClient.StartPasskeyLogin(ctx, req)
}

// CompletePasskeyLogin 完成 Passkey 登录（公开）。
func (s *AuthenticationService) CompletePasskeyLogin(ctx context.Context, req *authenticationV1.CompletePasskeyLoginRequest) (*authenticationV1.LoginResponse, error) {
	return s.authenticationServiceClient.CompletePasskeyLogin(ctx, req)
}

// SendLoginOtpCode 发送 OTP 登录验证码（公开）。
func (s *AuthenticationService) SendLoginOtpCode(ctx context.Context, req *authenticationV1.SendLoginOtpCodeRequest) (*emptypb.Empty, error) {
	return s.authenticationServiceClient.SendLoginOtpCode(ctx, req)
}

// LoginByOtp OTP 登录（公开；走 core 登录流程状态机）。
func (s *AuthenticationService) LoginByOtp(ctx context.Context, req *authenticationV1.LoginByOtpRequest) (*authenticationV1.LoginResponse, error) {
	return s.authenticationServiceClient.LoginByOtp(ctx, req)
}

// SendPasswordResetCode 发送找回密码验证码（公开）。
func (s *AuthenticationService) SendPasswordResetCode(ctx context.Context, req *authenticationV1.SendVerificationCodeRequest) (*emptypb.Empty, error) {
	return s.authenticationServiceClient.SendPasswordResetCode(ctx, req)
}

// ResetPasswordByCode 凭验证码重置密码（公开）。
func (s *AuthenticationService) ResetPasswordByCode(ctx context.Context, req *authenticationV1.ResetPasswordByCodeRequest) (*emptypb.Empty, error) {
	return s.authenticationServiceClient.ResetPasswordByCode(ctx, req)
}

// SendEmailBindCode 发送邮箱换绑验证码（需登录）。
func (s *AuthenticationService) SendEmailBindCode(ctx context.Context, req *authenticationV1.SendEmailBindCodeRequest) (*emptypb.Empty, error) {
	return s.authenticationServiceClient.SendEmailBindCode(ctx, req)
}

// ConfirmEmailBind 确认邮箱换绑（需登录）。
func (s *AuthenticationService) ConfirmEmailBind(ctx context.Context, req *authenticationV1.ConfirmEmailBindRequest) (*emptypb.Empty, error) {
	return s.authenticationServiceClient.ConfirmEmailBind(ctx, req)
}
