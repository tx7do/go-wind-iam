package service

import (
	"context"
	"strings"
	"time"

	"github.com/go-kratos/kratos/v2/log"
	kratosTransport "github.com/go-kratos/kratos/v2/transport"
	"github.com/tx7do/go-crud/viewer"
	"github.com/tx7do/go-utils/geoip"
	"github.com/tx7do/go-utils/timeutil"
	"github.com/tx7do/go-utils/trans"
	"github.com/tx7do/kratos-bootstrap/bootstrap"
	grpcMetadata "google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"go-wind-iam/app/core/service/internal/data"
	"go-wind-iam/app/core/service/internal/data/ent/privacy"

	authenticationV1 "go-wind-iam/api/gen/go/authentication/service/v1"
	identityV1 "go-wind-iam/api/gen/go/identity/service/v1"
	"go-wind-iam/pkg/constants"
	"go-wind-iam/pkg/metadata"
	"go-wind-iam/pkg/middleware/auth"
	"go-wind-iam/pkg/netutil"
)

type AuthenticationService struct {
	authenticationV1.UnimplementedAuthenticationServiceServer

	userRepo          data.UserRepo
	mfaChallengeCache *data.MfaChallengeCache
	loginLockoutCache *data.LoginLockoutCache
	mfaFactorRepo     *data.UserMfaFactorRepo
	roleRepo          *data.RoleRepo
	tenantRepo        *data.TenantRepo

	permissionRepo *data.PermissionRepo

	userCredentialRepo *data.UserCredentialRepo

	// 验证码缓存与邮件发送（自助注册 / 找回密码 / 邮箱换绑）
	verificationCodeCache    *data.VerificationCodeCache
	notificationChannelRepo  *data.NotificationChannelRepo
	transactionalMailer      *TransactionMailer

	authenticator *data.Authenticator

	// oidcService 仅用于会话管理面(会话事实源在 OidcService 的 Redis 结构里)
	oidcService *OidcService

	log *log.Helper
}

func NewAuthenticationService(
	ctx *bootstrap.Context,
	authenticator *data.Authenticator,
	userCredentialRepo *data.UserCredentialRepo,
	userRepo data.UserRepo,
	roleRepo *data.RoleRepo,
	mfaChallengeCache *data.MfaChallengeCache,
	loginLockoutCache *data.LoginLockoutCache,
	mfaFactorRepo *data.UserMfaFactorRepo,
	tenantRepo *data.TenantRepo,
	permissionRepo *data.PermissionRepo,
	oidcService *OidcService,
	verificationCodeCache *data.VerificationCodeCache,
	notificationChannelRepo *data.NotificationChannelRepo,
	transactionalMailer *TransactionMailer,
) *AuthenticationService {
	l := log.NewHelper(log.With(ctx.GetLogger(), "module", "authn/service/core-service"))
	return &AuthenticationService{
		log:                     l,
		userRepo:                userRepo,
		userCredentialRepo:      userCredentialRepo,
		tenantRepo:              tenantRepo,
		roleRepo:                roleRepo,
		permissionRepo:          permissionRepo,
		authenticator:           authenticator,
		mfaChallengeCache:       mfaChallengeCache,
		loginLockoutCache:       loginLockoutCache,
		mfaFactorRepo:           mfaFactorRepo,
		oidcService:             oidcService,
		verificationCodeCache:   verificationCodeCache,
		notificationChannelRepo: notificationChannelRepo,
		transactionalMailer:     transactionalMailer,
	}
}

// Login 登录
func (s *AuthenticationService) Login(ctx context.Context, req *authenticationV1.LoginRequest) (*authenticationV1.LoginResponse, error) {
	// 没有 viewer 信息，使用空的 NoopContext
	ctx = viewer.WithContext(ctx, viewer.NewNoopContext())
	// 绕过隐私保护中间件
	ctx = privacy.DecisionContext(ctx, privacy.Allow)
	ctx, _ = metadata.NewContext(ctx, metadata.NewUserOperator(0, 0, 0, identityV1.DataScope_ALL))

	switch req.GetGrantType() {
	case authenticationV1.GrantType_password:
		return s.doGrantTypePassword(ctx, req)

	case authenticationV1.GrantType_refresh_token:
		return s.doGrantTypeRefreshToken(ctx, req)

	case authenticationV1.GrantType_client_credentials:
		return s.doGrantTypeClientCredentials(ctx, req)

	default:
		return nil, authenticationV1.ErrorInvalidGrantType("invalid grant type")
	}
}

// containsPermission 检查权限代码列表中是否包含指定权限代码
func containsPermission(perms []string, target string) bool {
	for _, p := range perms {
		if p == target {
			return true
		}
	}
	return false
}

// authorizeAndEnrichUserTokenPayloadUserTenantRelationOneToOne 一对一用户-租户关系的授权与丰富
func (s *AuthenticationService) authorizeAndEnrichUserTokenPayloadUserTenantRelationOneToOne(ctx context.Context, userID, tenantID int64, tokenPayload *authenticationV1.UserTokenPayload) error {
	hasBackendAccess := false

	if tenantID > 0 {
		// 检查租户状态
		tenant, _ := s.tenantRepo.Get(ctx, &identityV1.GetTenantRequest{
			QueryBy: &identityV1.GetTenantRequest_Id{Id: tenantID},
		})
		if tenant == nil || tenant.GetStatus() != identityV1.Tenant_ON {
			return authenticationV1.ErrorForbidden("insufficient authority")
		}
	}

	// 获取角色 ID 列表
	roleIDs, err := s.userRepo.ListRoleIDsByUserID(ctx, userID)
	if err != nil || len(roleIDs) == 0 {
		s.log.Errorf("get roles by user [%d] failed [%v]", userID, err)
		return authenticationV1.ErrorForbidden("insufficient authority")
	}

	// 获取权限 ID 列表
	permissionIDs, err := s.roleRepo.ListPermissionIDsByRoleIDs(ctx, roleIDs)
	if err != nil || len(permissionIDs) == 0 {
		s.log.Errorf("get permissions by role ids failed [%v]", err)
		return authenticationV1.ErrorForbidden("insufficient authority")
	}

	// 获取权限代码列表
	permissionCodes, err := s.permissionRepo.ListPermissionCodesByIds(ctx, permissionIDs)
	if err != nil || len(permissionCodes) == 0 {
		s.log.Errorf("get permission codes by ids failed [%v]", err)
		return authenticationV1.ErrorForbidden("insufficient authority")
	}

	// 检查是否包含系统访问后台权限
	if containsPermission(permissionCodes, constants.SystemAccessBackendPermissionCode) {
		hasBackendAccess = true
	}

	// 授权决策
	if !hasBackendAccess {
		s.log.Errorf("user [%d] has no backend access permission", userID)
		return authenticationV1.ErrorForbidden("insufficient authority")
	}

	// 获取角色代码列表
	roleCodes, err := s.roleRepo.ListRoleCodesByIds(ctx, roleIDs)
	if err != nil || len(roleCodes) == 0 {
		s.log.Errorf("list role codes by role ids failed [%v]", err)
		return authenticationV1.ErrorForbidden("insufficient authority")
	}
	tokenPayload.Roles = roleCodes

	return nil
}

// authorizeAndEnrichUserTokenPayload 授权并丰富用户令牌载荷
func (s *AuthenticationService) authorizeAndEnrichUserTokenPayload(ctx context.Context, userID, tenantID int64, tokenPayload *authenticationV1.UserTokenPayload) error {
	switch constants.DefaultUserTenantRelationType {
	case constants.UserTenantRelationOneToOne:
		return s.authorizeAndEnrichUserTokenPayloadUserTenantRelationOneToOne(ctx, userID, tenantID, tokenPayload)

	case constants.UserTenantRelationOneToMany:
		s.log.Errorf("user-tenant relation type one-to-many is not implemented yet")
		return authenticationV1.ErrorServiceUnavailable("user-tenant relation type one-to-many is not implemented yet")

	default:
		s.log.Errorf("unsupported user-tenant relation type: %d", constants.DefaultUserTenantRelationType)
		return authenticationV1.ErrorServiceUnavailable("unsupported user-tenant relation type")
	}
}

// resolveUserAuthority 解析用户权限信息
func (s *AuthenticationService) resolveUserAuthority(ctx context.Context, user *identityV1.User, tokenPayload *authenticationV1.UserTokenPayload) error {
	if user.GetStatus() != identityV1.User_NORMAL {
		s.log.Errorf("user [%d] is [%v]", user.GetId(), user.GetStatus())
		return authenticationV1.ErrorForbidden("user is disabled")
	}

	if err := s.authorizeAndEnrichUserTokenPayload(ctx, user.GetId(), user.GetTenantId(), tokenPayload); err != nil {
		return err
	}

	return nil
}

// isMfaPending 判断本轮登录是否还要走二次验证（已绑定 ENABLED TOTP 因子）。
// 调用前 resolveUserAuthority 已通过，payload 已装配完整（角色/权限已在
// authorize 阶段回填），可直接作为挑战上下文快照。
func (s *AuthenticationService) isMfaPending(ctx context.Context, user *identityV1.User) (bool, error) {
	if s.mfaFactorRepo == nil || s.mfaChallengeCache == nil {
		return false, nil
	}
	has, err := s.mfaFactorRepo.HasEnabledTotp(ctx, user.GetTenantId(), user.GetId())
	if err != nil {
		return false, err
	}
	return has, nil
}

// issueMfaChallenge 写挑战上下文并返回只带 mfa_operation_id 的登录响应。
// 真 token 由前端跳转动态码页后走 VerifyMFAChallenge 兑换。
func (s *AuthenticationService) issueMfaChallenge(
	ctx context.Context,
	payload *authenticationV1.UserTokenPayload,
	clientType authenticationV1.ClientType,
) (*authenticationV1.LoginResponse, error) {
	opId, err := s.mfaChallengeCache.SetLoginChallenge(ctx, payload, clientType)
	if err != nil {
		return nil, err
	}
	return &authenticationV1.LoginResponse{
		MfaOperationId: trans.Ptr(opId),
	}, nil
}

// doGrantTypePassword 处理授权类型 - 密码
func (s *AuthenticationService) doGrantTypePassword(ctx context.Context, req *authenticationV1.LoginRequest) (*authenticationV1.LoginResponse, error) {
	username := req.GetUsername()
	clientIP := netutil.ClientIPFromContext(ctx)
	policy := s.authenticator.LockoutPolicy()

	// 账号维度按用户名计数，登录名不区分租户（登录请求不带租户），故用 tenantID=0。
	const lockoutTenantID int64 = 0

	// 先查锁定，被锁时不再校验密码——否则锁定期间仍可通过响应快慢探测密码正确性
	if remain, locked := s.loginLockoutCache.Locked(ctx, lockoutTenantID, username, clientIP); locked {
		// 向上取整到分钟，避免「请 901 秒后再试」这类难读的提示
		minutes := int((remain + time.Minute - 1) / time.Minute)
		if minutes < 1 {
			minutes = 1
		}
		return nil, authenticationV1.ErrorLocked("账号已被临时锁定，请约 %d 分钟后再试", minutes)
	}

	var err error
	if _, err = s.userCredentialRepo.VerifyCredential(ctx, &authenticationV1.VerifyCredentialRequest{
		IdentityType: authenticationV1.UserCredential_USERNAME,
		Identifier:   username,
		Credential:   req.GetPassword(),
		NeedDecrypt:  true,
	}); err != nil {
		// 密码错误才计数；账号不存在等其它错误不计数，避免被用来探测用户名是否存在
		s.loginLockoutCache.RecordFailure(ctx, lockoutTenantID, username, clientIP, policy)
		return nil, err
	}

	// 获取用户信息
	var user *identityV1.User
	user, err = s.userRepo.Get(ctx, &identityV1.GetUserRequest{
		QueryBy: &identityV1.GetUserRequest_Username{Username: username},
	})
	if err != nil {
		return nil, err
	}

	// 密码正确：清空账号维度的失败计数（MFA 阶段失败不计入密码锁定）
	s.loginLockoutCache.Reset(ctx, lockoutTenantID, username)

	return s.issueTokensForUser(ctx, user, req.GetClientType(), req.ClientId, req.DeviceId)
}

// SsoLogin 单点登录:identifier 必须是已由外部 IdP 验证过的身份标识,
// 本方法不做任何凭据校验,仅供受信调用方(如企业版 SSO 回调)使用。
func (s *AuthenticationService) SsoLogin(ctx context.Context, req *authenticationV1.SsoLoginRequest) (*authenticationV1.LoginResponse, error) {
	// 与密码登录相同的上下文准备:无 viewer、绕过隐私保护、全量数据域
	ctx = viewer.WithContext(ctx, viewer.NewNoopContext())
	ctx = privacy.DecisionContext(ctx, privacy.Allow)
	ctx, _ = metadata.NewContext(ctx, metadata.NewUserOperator(0, 0, 0, identityV1.DataScope_ALL))

	if req == nil || req.GetIdentifier() == "" {
		return nil, authenticationV1.ErrorBadRequest("invalid request")
	}

	var user *identityV1.User
	var err error
	switch strings.ToLower(req.GetIdentityType()) {
	case "email":
		user, err = s.userRepo.Get(ctx, &identityV1.GetUserRequest{
			QueryBy: &identityV1.GetUserRequest_Email{Email: req.GetIdentifier()},
		})
	case "username":
		user, err = s.userRepo.Get(ctx, &identityV1.GetUserRequest{
			QueryBy: &identityV1.GetUserRequest_Username{Username: req.GetIdentifier()},
		})
	default:
		return nil, authenticationV1.ErrorBadRequest("unsupported identity type: %s", req.GetIdentityType())
	}
	if err != nil {
		return nil, err
	}

	return s.issueTokensForUser(ctx, user, req.GetClientType(), trans.Ptr(req.GetClientId()), trans.Ptr(req.GetDeviceId()))
}

// clientIPFromContext 取调用方 IP：优先网关透传的 gRPC 元数据（admin 侧写入），
// 其次入站 HTTP 头；都取不到返回空。
func clientIPFromContext(ctx context.Context) string {
	if md, ok := grpcMetadata.FromIncomingContext(ctx); ok {
		if v := md.Get("x-client-real-ip"); len(v) > 0 {
			return v[0]
		}
	}
	if tr, ok := kratosTransport.FromServerContext(ctx); ok {
		if ip := tr.RequestHeader().Get("X-Forwarded-For"); ip != "" {
			return ip
		}
		return tr.RequestHeader().Get("X-Real-Ip")
	}
	return ""
}

// startConsoleSession 为控制台登录落一条设备会话,返回会话 id(失败不影响登录)。
//
// 控制台登录不走 OIDC 授权页,若不在此补建,"我的登录设备"会永远空着——
// 用户在后台登录了却看不见这台机器。UA/IP 取自请求上下文,登录方式标为密码(+动态码)。
func (s *AuthenticationService) startConsoleSession(ctx context.Context, userID, tenantID int64, username string, withMfa bool) string {
	if s.oidcService == nil {
		return ""
	}
	meta := SessionMeta{AuthMethod: "password", IP: clientIPFromContext(ctx)}
	if withMfa {
		meta.AuthMethod = "password+totp"
	}
	if tr, ok := kratosTransport.FromServerContext(ctx); ok {
		meta.UserAgent = tr.RequestHeader().Get("User-Agent")
	}
	sessID, err := s.oidcService.CreateSession(ctx, userID, tenantID, username, meta)
	if err != nil {
		s.log.Warnf("create console session failed: %v", err)
		return ""
	}
	return sessID
}

// issueTokensForUser 为已确认身份的用户完成权限装配并签发平台令牌;
// 密码登录与单点登录共用,差异只在入口处的身份验证方式。
func (s *AuthenticationService) issueTokensForUser(
	ctx context.Context,
	user *identityV1.User,
	clientType authenticationV1.ClientType,
	clientId, deviceId *string,
) (*authenticationV1.LoginResponse, error) {
	tokenPayload := &authenticationV1.UserTokenPayload{
		UserId:   user.GetId(),
		TenantId: user.TenantId,
		Username: user.Username,
		ClientId: clientId,
		DeviceId: deviceId,
	}

	// 验证权限
	if err := s.resolveUserAuthority(ctx, user, tokenPayload); err != nil {
		return nil, err
	}

	// MFA 闸门：已绑定 TOTP 的用户在权限校验通过后不直接签发——写挑战上下文，
	// 返回 mfa_operation_id；前端跳转动态码页走 VerifyMFAChallenge 兑换真 token。
	// 闸门放在权限校验之后，避免「账号密码对但无后台权限」的用户白过一遍动态码。
	if pending, err := s.isMfaPending(ctx, user); err != nil {
		return nil, err
	} else if pending {
		return s.issueMfaChallenge(ctx, tokenPayload, clientType)
	}

	roleCodes, err := s.roleRepo.ListRoleCodesByIds(ctx, user.GetRoleIds())
	if err != nil {
		s.log.Errorf("get user role codes failed [%s]", err.Error())
	}
	if roleCodes != nil {
		user.Roles = roleCodes
	}

	// 生成令牌
	accessToken, refreshToken, err := s.authenticator.CreateUserToken(ctx, clientType, tokenPayload)
	if err != nil {
		return nil, err
	}

	return &authenticationV1.LoginResponse{
		TokenType:        authenticationV1.TokenType_bearer,
		AccessToken:      accessToken,
		RefreshToken:     trans.Ptr(refreshToken),
		ExpiresIn:        int64(s.authenticator.GetAccessTokenExpires(clientType).Seconds()),
		RefreshExpiresIn: trans.Ptr(int64(s.authenticator.GetRefreshTokenExpires(clientType).Seconds())),
		SessionId:        trans.Ptr(s.startConsoleSession(ctx, user.GetId(), user.GetTenantId(), user.GetUsername(), false)),
	}, nil
}

// doGrantTypeRefreshToken 处理授权类型 - 刷新令牌
func (s *AuthenticationService) doGrantTypeRefreshToken(ctx context.Context, req *authenticationV1.LoginRequest) (*authenticationV1.LoginResponse, error) {
	// 获取用户信息
	user, err := s.userRepo.Get(ctx, &identityV1.GetUserRequest{
		QueryBy: &identityV1.GetUserRequest_Id{
			Id: req.GetUserId(),
		},
	})
	if err != nil {
		return nil, err
	}

	tokenPayload := &authenticationV1.UserTokenPayload{
		UserId:   user.GetId(),
		TenantId: user.TenantId,
		Username: user.Username,
		ClientId: req.ClientId,
		DeviceId: req.DeviceId,
	}

	// 解析用户权限信息
	err = s.resolveUserAuthority(ctx, user, tokenPayload)
	if err != nil {
		s.log.Errorf("resolve user [%d] authority failed [%s]", user.GetId(), err.Error())
		return nil, err
	}

	// 验证刷新令牌
	if err = s.authenticator.VerifyRefreshToken(ctx, req.GetClientType(), req.GetUserId(), req.GetJti(), req.GetRefreshToken()); err != nil {
		s.log.Errorf("verify refresh token failed for user [%d]: [%s]", req.GetUserId(), err)
		return nil, authenticationV1.ErrorIncorrectRefreshToken("invalid refresh token")
	}

	roleCodes, err := s.roleRepo.ListRoleCodesByIds(ctx, user.GetRoleIds())
	if err != nil {
		s.log.Errorf("get user role codes failed [%s]", err.Error())
	}
	if roleCodes != nil {
		user.Roles = roleCodes
	}

	// 生成令牌
	accessToken, refreshToken, err := s.authenticator.CreateUserToken(ctx, req.GetClientType(), tokenPayload)
	if err != nil {
		return nil, authenticationV1.ErrorServiceUnavailable("generate token failed")
	}

	return &authenticationV1.LoginResponse{
		TokenType:        authenticationV1.TokenType_bearer,
		AccessToken:      accessToken,
		RefreshToken:     trans.Ptr(refreshToken),
		ExpiresIn:        int64(s.authenticator.GetAccessTokenExpires(req.GetClientType()).Seconds()),
		RefreshExpiresIn: trans.Ptr(int64(s.authenticator.GetRefreshTokenExpires(req.GetClientType()).Seconds())),
	}, nil
}

// doGrantTypeClientCredentials 处理授权类型 - 客户端凭据
func (s *AuthenticationService) doGrantTypeClientCredentials(_ context.Context, _ *authenticationV1.LoginRequest) (*authenticationV1.LoginResponse, error) {
	return nil, authenticationV1.ErrorInvalidGrantType("invalid grant type")
}

// Logout 登出
func (s *AuthenticationService) Logout(ctx context.Context, req *authenticationV1.LogoutRequest) (*emptypb.Empty, error) {
	if err := s.authenticator.RevokeUserToken(ctx, req.GetClientType(), req.GetUserId()); err != nil {
		return nil, err
	}

	return &emptypb.Empty{}, nil
}

// RegisterUser 注册用户
func (s *AuthenticationService) RegisterUser(ctx context.Context, req *authenticationV1.RegisterUserRequest) (*authenticationV1.RegisterUserResponse, error) {
	var err error

	var tenantId *int64
	if constants.IsTenantModeEnabled {
		var tenant *identityV1.Tenant
		tenant, err = s.tenantRepo.Get(ctx, &identityV1.GetTenantRequest{
			QueryBy: &identityV1.GetTenantRequest_Code{Code: req.GetTenantCode()},
		})
		if err != nil {
			s.log.Errorf("get tenant by code [%s] failed: %v", req.GetTenantCode(), err)
			return nil, authenticationV1.ErrorServiceUnavailable("failed to get tenant information")
		}

		if tenant != nil {
			tenantId = tenant.Id
		}
	}

	user, err := s.userRepo.Create(ctx, &identityV1.CreateUserRequest{
		Data: &identityV1.User{
			TenantId: tenantId,
			Username: trans.Ptr(req.Username),
			Email:    req.Email,
			Status:   trans.Ptr(identityV1.User_NORMAL),
		},
	})
	if err != nil {
		s.log.Errorf("create user error: %v", err)
		return nil, err
	}

	if err = s.userCredentialRepo.Create(ctx, &authenticationV1.CreateUserCredentialRequest{
		Data: &authenticationV1.UserCredential{
			UserId:   user.Id,
			TenantId: user.TenantId,

			IdentityType: authenticationV1.UserCredential_USERNAME.Enum(),
			Identifier:   trans.Ptr(req.GetUsername()),

			CredentialType: authenticationV1.UserCredential_PASSWORD_HASH.Enum(),
			Credential:     trans.Ptr(req.GetPassword()),

			IsPrimary: trans.Ptr(true),
			Status:    authenticationV1.UserCredential_ENABLED.Enum(),
		},
	}); err != nil {
		s.log.Errorf("create user credentials error: %v", err)
		return nil, err
	}

	return &authenticationV1.RegisterUserResponse{
		UserId: user.GetId(),
	}, nil
}

// RefreshToken 刷新令牌
func (s *AuthenticationService) RefreshToken(ctx context.Context, req *authenticationV1.LoginRequest) (*authenticationV1.LoginResponse, error) {
	// 校验授权类型
	if req.GetGrantType() != authenticationV1.GrantType_refresh_token {
		return nil, authenticationV1.ErrorInvalidGrantType("invalid grant type")
	}

	return s.doGrantTypeRefreshToken(ctx, req)
}

// ValidateToken 验证令牌
func (s *AuthenticationService) ValidateToken(ctx context.Context, req *authenticationV1.ValidateTokenRequest) (*authenticationV1.ValidateTokenResponse, error) {
	return s.authenticator.Authenticate(ctx, req)
}

// WhoAmI 返回当前登录用户身份
func (s *AuthenticationService) WhoAmI(ctx context.Context, _ *emptypb.Empty) (*authenticationV1.WhoAmIResponse, error) {
	operator, err := auth.FromContext(ctx)
	if err != nil {
		return nil, err
	}

	return &authenticationV1.WhoAmIResponse{
		UserId:   operator.GetUserId(),
		Username: operator.GetUsername(),
	}, nil
}

func (s *AuthenticationService) GetAccessTokens(ctx context.Context, req *authenticationV1.GetAccessTokensRequest) (*authenticationV1.GetAccessTokensResponse, error) {
	accessTokens := s.authenticator.GetAccessTokens(ctx, req.GetClientType(), req.GetUserId())
	return &authenticationV1.GetAccessTokensResponse{
		AccessTokens: accessTokens,
	}, nil
}

func (s *AuthenticationService) BlockToken(ctx context.Context, req *authenticationV1.BlockTokenRequest) (*authenticationV1.BlockTokenResponse, error) {
	if err := s.authenticator.BlockToken(ctx, req); err != nil {
		return nil, err
	}

	var blockedUntil time.Time
	if req.GetDuration().Seconds > 0 {
		blockedUntil = time.Now().Add(req.GetDuration().AsDuration() * time.Second)
	}

	return &authenticationV1.BlockTokenResponse{
		BlockedUntil: timeutil.TimeToTimestamppb(trans.Ptr(blockedUntil)),
	}, nil
}

func (s *AuthenticationService) UnblockToken(ctx context.Context, req *authenticationV1.UnblockTokenRequest) (*emptypb.Empty, error) {
	if err := s.authenticator.UnblockToken(ctx, req); err != nil {
		return nil, err
	}

	return &emptypb.Empty{}, nil
}

func (s *AuthenticationService) RevokeTokenById(ctx context.Context, req *authenticationV1.RevokeTokenByIdRequest) (*emptypb.Empty, error) {
	if err := s.authenticator.RevokeTokenByJti(ctx, req.ClientType, req.GetUserId(), req.GetJti()); err != nil {
		return nil, err
	}

	return &emptypb.Empty{}, nil
}

// ────────────────────────── OIDC 会话管理(设备可见性) ──────────────────────────

// formatLocation 把地理位置压成一行展示串;缺失时返回空串。
func formatLocation(loc *geoip.Result) string {
	if loc == nil {
		return ""
	}
	parts := make([]string, 0, 3)
	for _, p := range []string{loc.Country, loc.Province, loc.City} {
		// 库对内网 IP 返回「局域网」等重复占位,去重避免「局域网 局域网」
		if p != "" && (len(parts) == 0 || parts[len(parts)-1] != p) {
			parts = append(parts, p)
		}
	}
	return strings.Join(parts, " ")
}

// ListOidcSessions 列用户活跃会话(最近活跃在前)。
// 会话存于 OIDC 会话域,tenant 维度由用户行决定;operator 已过鉴权,tenant 隔离在调用方保证。
func (s *AuthenticationService) ListOidcSessions(ctx context.Context, req *authenticationV1.ListOidcSessionsRequest) (*authenticationV1.ListOidcSessionsResponse, error) {
	if s.oidcService == nil {
		return &authenticationV1.ListOidcSessionsResponse{}, nil
	}
	tenantID, err := s.tenantOfUser(ctx, req.GetUserId())
	if err != nil {
		return nil, err
	}

	views := s.oidcService.ListSessions(ctx, tenantID, req.GetUserId())
	items := make([]*authenticationV1.OidcSessionItem, 0, len(views))
	for _, v := range views {
		items = append(items, &authenticationV1.OidcSessionItem{
			SessionId:  v.SessionID,
			Username:   v.Session.Username,
			UserAgent:  v.Session.UserAgent,
			Ip:         v.Session.IP,
			AuthMethod: v.Session.AuthMethod,
			ClientIds:  v.Session.ClientIDs,
			CreatedAt:  timestamppb.New(v.Session.CreatedAt),
			LastSeen:   timestamppb.New(v.Session.LastSeen),
			Location:   formatLocation(v.Session.Location),
		})
	}
	return &authenticationV1.ListOidcSessionsResponse{Items: items}, nil
}

// RevokeOidcSession 踢出单个会话(连带失效 refresh + back-channel 通知已授权应用)。
func (s *AuthenticationService) RevokeOidcSession(ctx context.Context, req *authenticationV1.RevokeOidcSessionRequest) (*emptypb.Empty, error) {
	if s.oidcService == nil {
		return &emptypb.Empty{}, nil
	}
	if !s.oidcService.RevokeSession(ctx, req.GetSessionId()) {
		return nil, authenticationV1.ErrorNotFound("session not found")
	}
	return &emptypb.Empty{}, nil
}

// RevokeOidcUserSessions 踢出用户全部会话(keep_session_id 非空则保留,用于"踢出其他设备")。
func (s *AuthenticationService) RevokeOidcUserSessions(ctx context.Context, req *authenticationV1.RevokeOidcUserSessionsRequest) (*authenticationV1.RevokeOidcUserSessionsResponse, error) {
	if s.oidcService == nil {
		return &authenticationV1.RevokeOidcUserSessionsResponse{}, nil
	}
	tenantID, err := s.tenantOfUser(ctx, req.GetUserId())
	if err != nil {
		return nil, err
	}
	n := s.oidcService.RevokeAllSessions(ctx, tenantID, req.GetUserId(), req.GetKeepSessionId())
	return &authenticationV1.RevokeOidcUserSessionsResponse{Revoked: int32(n)}, nil
}

// ────────────────────────── OIDC 授权同意(consent) ──────────────────────────

// ListOAuthConsents 列出用户已授权的应用。
// client_name 通过 application 表补齐展示名，取不到回退 client_id。
func (s *AuthenticationService) ListOAuthConsents(ctx context.Context, req *authenticationV1.ListOAuthConsentsRequest) (*authenticationV1.ListOAuthConsentsResponse, error) {
	if s.oidcService == nil {
		return &authenticationV1.ListOAuthConsentsResponse{}, nil
	}
	tenantID, err := s.tenantOfUser(ctx, req.GetUserId())
	if err != nil {
		return nil, err
	}

	recs, err := s.oidcService.ListConsents(ctx, tenantID, req.GetUserId())
	if err != nil {
		return nil, authenticationV1.ErrorInternalServerError("list consents failed")
	}

	items := make([]*authenticationV1.OAuthConsentItem, 0, len(recs))
	for _, rec := range recs {
		item := &authenticationV1.OAuthConsentItem{
			ClientId:   rec.ClientID,
			ClientName: s.oidcService.ClientDisplayName(ctx, rec.ClientID),
			Scope:      rec.Scope,
		}
		if !rec.GrantedAt.IsZero() {
			item.GrantedAt = timestamppb.New(rec.GrantedAt)
		}
		items = append(items, item)
	}
	return &authenticationV1.ListOAuthConsentsResponse{Items: items}, nil
}

// RevokeOAuthConsent 撤销用户对某应用的授权。
func (s *AuthenticationService) RevokeOAuthConsent(ctx context.Context, req *authenticationV1.RevokeOAuthConsentRequest) (*emptypb.Empty, error) {
	if s.oidcService == nil {
		return &emptypb.Empty{}, nil
	}
	if req.GetClientId() == "" {
		return nil, authenticationV1.ErrorBadRequest("client_id is required")
	}
	tenantID, err := s.tenantOfUser(ctx, req.GetUserId())
	if err != nil {
		return nil, err
	}

	if _, err = s.oidcService.RevokeConsent(ctx, tenantID, req.GetUserId(), req.GetClientId()); err != nil {
		return nil, authenticationV1.ErrorInternalServerError("revoke consent failed")
	}
	return &emptypb.Empty{}, nil
}

// ────────────────────────── 登录失败锁定 ──────────────────────────

// GetLoginLockout 查询账号（及可选 IP）是否被锁定，附带窗口内失败次数。
func (s *AuthenticationService) GetLoginLockout(ctx context.Context, req *authenticationV1.GetLoginLockoutRequest) (*authenticationV1.GetLoginLockoutResponse, error) {
	username := req.GetUsername()
	if username == "" {
		return nil, authenticationV1.ErrorBadRequest("username is required")
	}

	const lockoutTenantID int64 = 0
	remain, locked := s.loginLockoutCache.Locked(ctx, lockoutTenantID, username, req.GetIp())
	resp := &authenticationV1.GetLoginLockoutResponse{
		Locked:   locked,
		FailureCount: int32(s.loginLockoutCache.FailureCount(ctx, lockoutTenantID, username)),
	}
	if locked {
		resp.RemainingSeconds = int32(remain.Seconds()) + 1
	}
	return resp, nil
}

// UnlockLoginLockout 解除账号（及可选 IP）的登录失败锁定。
func (s *AuthenticationService) UnlockLoginLockout(ctx context.Context, req *authenticationV1.UnlockLoginLockoutRequest) (*emptypb.Empty, error) {
	username := req.GetUsername()
	if username == "" {
		return nil, authenticationV1.ErrorBadRequest("username is required")
	}

	const lockoutTenantID int64 = 0
	s.loginLockoutCache.Unlock(ctx, lockoutTenantID, username)
	if req.GetIp() != "" {
		s.loginLockoutCache.UnlockIP(ctx, req.GetIp())
	}
	return &emptypb.Empty{}, nil
}

// tenantOfUser 取用户所属租户(会话索引键含 tenant 维度)。
func (s *AuthenticationService) tenantOfUser(ctx context.Context, userID int64) (int64, error) {
	user, err := s.userRepo.Get(ctx, &identityV1.GetUserRequest{
		QueryBy: &identityV1.GetUserRequest_Id{Id: userID},
	})
	if err != nil {
		return 0, authenticationV1.ErrorNotFound("user not found")
	}
	return user.GetTenantId(), nil
}
