package service

import (
	"context"
	"strconv"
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

	paginationV1 "github.com/tx7do/go-crud/api/gen/go/pagination/v1"

	authenticationV1 "go-wind-iam/api/gen/go/authentication/service/v1"
	identityV1 "go-wind-iam/api/gen/go/identity/service/v1"
	notificationV1 "go-wind-iam/api/gen/go/notification/service/v1"
	"go-wind-iam/pkg/authflow"
	"go-wind-iam/pkg/captcha"
	"go-wind-iam/pkg/constants"
	appViewer "go-wind-iam/pkg/entgo/viewer"
	"go-wind-iam/pkg/hook"
	"go-wind-iam/pkg/metadata"
	"go-wind-iam/pkg/metrics"
	mfaenforcement "go-wind-iam/pkg/mfaenforcement"
	"go-wind-iam/pkg/middleware/auth"
	"go-wind-iam/pkg/netutil"
	networkpolicy "go-wind-iam/pkg/networkpolicy"
	"go-wind-iam/pkg/risk"
)

type AuthenticationService struct {
	authenticationV1.UnimplementedAuthenticationServiceServer

	userRepo           data.UserRepo
	mfaChallengeCache  *data.MfaChallengeCache
	trustedDeviceCache *data.TrustedDeviceCache
	loginLockoutCache  *data.LoginLockoutCache
	mfaFactorRepo      *data.UserMfaFactorRepo
	roleRepo           *data.RoleRepo
	tenantRepo         *data.TenantRepo

	permissionRepo *data.PermissionRepo

	userCredentialRepo *data.UserCredentialRepo

	// 验证码缓存与邮件发送（自助注册 / 找回密码 / 邮箱换绑）
	verificationCodeCache *data.VerificationCodeCache
	// webauthnService Passkey 优先登录用（wiring 构造后注入）。
	webauthnService         *WebauthnService
	notificationChannelRepo *data.NotificationChannelRepo
	transactionalMailer     *TransactionMailer

	// loginRiskCache 自适应风控信号（来源 IP 集合 / 最近登录画像）。
	// 为 nil 时不采集信号（兼容单测）。
	loginRiskCache *data.LoginRiskCache
	// captchaVerifier 登录人机校验（authenticator.captcha 段；nil/未启用时零开销）。
	// wiring 构造后注入（SetCaptchaVerifier）。
	captchaVerifier *captcha.Verifier
	// apiTokenRepo Scoped 管理 API 令牌仓储（ValidateApiToken 用；wiring 注入）。
	apiTokenRepo *data.ApiTokenRepo
	// mfaEnforcement 强制 MFA 静态策略（authenticator.yaml mfa_enforcement 段；
	// wiring 构造后注入，nil=策略关闭）。
	mfaEnforcement *mfaenforcement.Cache
	// riskEventRepo 风控判定事件落表（管理面回溯）。为 nil 时跳过落表（兼容单测）。
	riskEventRepo *data.RiskEventRepo
	// hookDeliveryRepo 钩子派发记录查询（管理面回溯）。为 nil 时返回空列表。
	hookDeliveryRepo *data.HookDeliveryRepo

	authenticator *data.Authenticator

	// hooks 事件钩子（Hook/Action 扩展点）。为 nil 时跳过（兼容单测）。
	hooks *hook.Handler

	// notifier 风险告警通知出口（RISK_ALERT 事件 → 通知规则路由的渠道）。
	// 为 nil 时跳过告警（兼容单测）。
	notifier Notifier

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
	trustedDeviceCache *data.TrustedDeviceCache,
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
		trustedDeviceCache:      trustedDeviceCache,
		loginLockoutCache:       loginLockoutCache,
		mfaFactorRepo:           mfaFactorRepo,
		oidcService:             oidcService,
		verificationCodeCache:   verificationCodeCache,
		notificationChannelRepo: notificationChannelRepo,
		transactionalMailer:     transactionalMailer,
	}
}

// SetLoginRiskCache 注入登录风控信号存储（wiring 在构造完成后调用）。
func (s *AuthenticationService) SetLoginRiskCache(c *data.LoginRiskCache) {
	s.loginRiskCache = c
}

// SetRiskEventRepo 注入风控判定事件仓储（wiring 在构造完成后调用）。
func (s *AuthenticationService) SetRiskEventRepo(r *data.RiskEventRepo) {
	s.riskEventRepo = r
}

// SetHookDeliveryRepo 注入钩子派发记录仓储（wiring 在构造完成后调用）。
func (s *AuthenticationService) SetHookDeliveryRepo(r *data.HookDeliveryRepo) {
	s.hookDeliveryRepo = r
}

// evaluateLoginRisk 自适应风控：采集本次登录的上下文信号并交给 pkg/risk 评分。
//
// 判定语义：
//   - Deny=true     → 直接拒绝本次登录（高危，如失败多次 + 多来源 + 新设备）；
//   - RequireMFA=true → 即使未绑定 TOTP 也强制走 MFA 挑战（中危）；
//   - 其余           → 放行（LevelNone/LevelLow 不改变既有登录行为）。
//
// 未装配评估器（AllowAllEvaluator，社区默认）时恒放行，不产生任何副作用。
func (s *AuthenticationService) evaluateLoginRisk(ctx context.Context, username string, user *identityV1.User, clientIP, userAgent, deviceFingerprint string) (risk.Decision, error) {
	if !risk.IsConfigured() {
		return risk.Decision{Level: risk.LevelNone}, nil
	}

	var tenantID, userID int64
	if user != nil {
		tenantID, userID = user.GetTenantId(), user.GetId()
		if username == "" {
			username = user.GetUsername()
		}
	}

	snap := risk.SignalSnapshot{AuthAt: time.Now(), DeviceFingerprint: deviceFingerprint}
	if s.loginRiskCache != nil && username != "" {
		snap.FailedAttempts = s.loginLockoutCache.FailureCount(ctx, 0, username)
		snap.DistinctIPs = s.loginRiskCache.RecordIP(ctx, tenantID, username, clientIP)
		if last := s.loginRiskCache.LastLogin(ctx, tenantID, username); last != nil {
			// 陌生设备判定：优先比设备指纹（device_id 稳定，UA 会随浏览器升级漂移）；
			// 指纹缺失（旧画像/未上报）时回退比较 UserAgent。
			if deviceFingerprint != "" && last.DeviceFingerprint != "" {
				snap.NewDevice = last.DeviceFingerprint != deviceFingerprint
			} else if last.UserAgent != "" && userAgent != "" {
				snap.NewDevice = last.UserAgent != userAgent
			}
			if last.IP != "" && clientIP != "" && last.IP != clientIP {
				snap.NewIP = true
			}
			// 地理速达（impossible travel）：观察窗口内来源国家变更。
			// 解析失败/画像无国家（旧数据）时 fail-open 不加信号。
			snap.ImpossibleTravel = impossibleTravelBetween(last, resolveLocation(clientIP), snap.AuthAt)
		}
	}

	// 信号经 context 交给判定器：社区版 ScoringEvaluator 会从 context 读回快照
	// 并按策略评分；企业版可自行实现 Evaluator（如接设备指纹服务）覆盖。
	d, err := risk.Evaluate(risk.WithSignals(ctx, snap.ToSignals()), risk.Attempt{
		TenantID:          tenantID,
		UserID:            userID,
		Username:          username,
		IP:                clientIP,
		UserAgent:         userAgent,
		DeviceFingerprint: deviceFingerprint,
		AuthAt:            snap.AuthAt,
	})
	if err == nil {
		// 判定命中（Level > None）落风控事件表（fail-open，不阻断登录）。
		s.recordRiskEvent(ctx, tenantID, userID, username, clientIP, userAgent, deviceFingerprint, d, snap)
	}
	return d, err
}

// recordRiskEvent 风控判定落审计表（fail-open：仓储未装配或写失败只记日志）。
func (s *AuthenticationService) recordRiskEvent(ctx context.Context, tenantID, userID int64, username, clientIP, userAgent, deviceFingerprint string, d risk.Decision, snap risk.SignalSnapshot) {
	if s.riskEventRepo == nil || d.Level <= risk.LevelNone {
		return
	}
	score := 0
	// 社区版评分型评估器的分值：直接按当前策略对信号重算（仅审计展示用）。
	if se, ok := risk.Current().(*risk.ScoringEvaluator); ok {
		score = se.CurrentPolicy().EffectiveFor(tenantID).Score(snap.ToSignals())
	}
	ua := userAgent
	if len(ua) > 512 {
		ua = ua[:512]
	}
	reason := d.Reason
	if len(reason) > 256 {
		reason = reason[:256]
	}
	item := &authenticationV1.RiskEvent{
		TenantId:          tenantID,
		UserId:            userID,
		Username:          username,
		Ip:                clientIP,
		UserAgent:         ua,
		DeviceFingerprint: deviceFingerprint,
		Level:             d.Level.String(),
		Score:             int32(score),
		Reason:            reason,
		Deny:              d.Deny,
		RequireMfa:        d.RequireMFA,
		ObserveOnly:       d.ObserveOnly,
	}
	// 登录链路的 viewer 是 noop（匿名,租户 0）——租户隐私层的 CREATE 规则
	// 会把 tenant_id 强制覆盖为 viewer 租户,这里必须用系统 viewer 让显式
	// 设置的租户生效（平台/系统上下文尊重 SetTenantID）。
	if err := s.riskEventRepo.Create(appViewer.NewSystemViewerContext(ctx), item); err != nil {
		s.log.Warnf("record risk event failed: %v", err)
	}
}

// recordLoginRiskProfile 登录成功后记录画像（IP / UA / 设备指纹 / 国家），
// 供下次「陌生设备 / 地理速达」判定用。
func (s *AuthenticationService) recordLoginRiskProfile(ctx context.Context, user *identityV1.User, clientIP, userAgent, deviceFingerprint string) {
	if s.loginRiskCache == nil || user == nil || user.GetUsername() == "" {
		return
	}
	country := ""
	if loc := resolveLocation(clientIP); loc != nil {
		country = loc.Country
	}
	s.loginRiskCache.RecordLogin(ctx, user.GetTenantId(), user.GetUsername(), clientIP, userAgent, deviceFingerprint, country)
}

// impossibleTravelBetween 地理速达判定（纯函数，便于单测）：
// 最近成功登录画像带国家、距今在观察窗口内，且本次来源国家与之不同 → 命中。
// 窗口取当前风控策略的 impossible_travel_window_minutes；任一前提缺失（旧画像
// 无国家 / geoip 解析失败 / 超窗）一律不命中（fail-open，宁漏勿冤）。
func impossibleTravelBetween(last *data.LastLoginProfile, cur *geoip.Result, now time.Time) bool {
	if last == nil || cur == nil || last.Country == "" || cur.Country == "" {
		return false
	}
	if last.At.IsZero() || now.Sub(last.At) <= 0 {
		return false
	}
	window := time.Duration(risk.CurrentScoringPolicy().ImpossibleTravelWindowMinutes) * time.Minute
	if now.Sub(last.At) > window {
		return false
	}
	return last.Country != cur.Country
}

// tenantAuthFlow 解析租户认证流编排（nil 仓储/查询失败/解析失败一律全 inherit，
// fail-open——编排配置读不到绝不阻断登录）。
func (s *AuthenticationService) tenantAuthFlow(ctx context.Context, tenantID int64) authflow.Config {
	if s.tenantRepo == nil || tenantID <= 0 {
		return authflow.Config{}
	}
	t, err := s.tenantRepo.Get(ctx, &identityV1.GetTenantRequest{
		QueryBy: &identityV1.GetTenantRequest_Id{Id: tenantID},
	})
	if err != nil || t == nil {
		return authflow.Config{}
	}
	return authflow.Parse(t.GetAuthFlowJson())
}

// Login 登录
// SetHookHandler 注入事件钩子分发器（wiring 在构造完成后调用）。
func (s *AuthenticationService) SetHookHandler(h *hook.Handler) {
	s.hooks = h
}

// SetNotifier 注入通知出口（风控告警用，wiring 在构造完成后调用）。
func (s *AuthenticationService) SetNotifier(n Notifier) {
	s.notifier = n
}

// emitRiskAlert 风控告警：记录审计日志 + 经通知规则派发 RISK_ALERT 事件。
//
// fail-open：告警通道未配置 / 发送失败只记日志，绝不影响登录主流程。
func (s *AuthenticationService) emitRiskAlert(ctx context.Context, tenantID, userID int64, username, clientIP, reason string, decision risk.Decision) {
	if decision.Level <= risk.LevelNone {
		return
	}

	level := "low"
	switch decision.Level {
	case risk.LevelMedium:
		level = "medium"
	case risk.LevelHigh:
		level = "high"
	}

	observeOnly := decision.ObserveOnly
	s.log.Warnf("login risk alert: user=[%s] tenant=[%d] level=[%s] reason=[%s] ip=[%s] deny=[%v] require_mfa=[%v] observe_only=[%v]",
		username, tenantID, level, reason, clientIP, decision.Deny, decision.RequireMFA, observeOnly)

	if s.notifier == nil {
		return
	}

	// 通知内容只带可读事实，不塞原始信号；投递路由由 sys_notification_rules 决定。
	content := "login risk alert: level=" + level + " reason=" + reason +
		" username=" + username + " ip=" + clientIP +
		" deny=" + strconv.FormatBool(decision.Deny) +
		" require_mfa=" + strconv.FormatBool(decision.RequireMFA) +
		" observe_only=" + strconv.FormatBool(observeOnly)

	_, err := s.notifier.SendDirect(ctx, &notificationV1.SendDirectNotificationRequest{
		EventType: notificationV1.EventType_RISK_ALERT,
		Title:     "Login risk alert: " + username,
		Content:   content,
		RelatedId: trans.Ptr(userID),
	})
	if err != nil {
		s.log.Warnf("dispatch risk alert notification failed: %v", err)
	}
}

// emitHook 派发事件（fail-open：失败只记日志，不影响主流程）。
func (s *AuthenticationService) emitHook(ctx context.Context, t hook.EventType, tenantID, actorID, subjectID int64, payload map[string]any) {
	if s.hooks == nil {
		return
	}
	for _, res := range s.hooks.DispatchType(ctx, t, tenantID, actorID, subjectID, payload) {
		if res.Err != nil {
			s.log.Errorf("hook [%s] action [%s] failed: %s", t, res.Action, res.ErrorMessage)
		}
	}
}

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

	// 获取角色代码列表（只保留生效中的绑定：JIT 临时角色到期后不再进入令牌）
	roleCodes, err := s.roleRepo.ListRoleCodesByIdsForUser(ctx, roleIDs, userID)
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
	return s.isMfaPendingForDevice(ctx, user, "", false)
}

// isMfaPendingForDevice 判断是否需要走 MFA 挑战。
// deviceToken 命中（该用户在本设备上勾选过「记住本设备」）时跳过挑战，
// 实现「二次登录免验证码」。
func (s *AuthenticationService) isMfaPendingForDevice(ctx context.Context, user *identityV1.User, deviceToken string, force bool) (bool, error) {
	if s.mfaFactorRepo == nil || s.mfaChallengeCache == nil {
		return false, nil
	}
	has, err := s.mfaFactorRepo.HasEnabledMfa(ctx, user.GetTenantId(), user.GetId())
	if err != nil {
		return false, err
	}
	// 风控要求增强认证时，未绑定 TOTP 的用户也必须过挑战（MFA 闸门按需打开）。
	if !has && !force {
		return false, nil
	}
	if deviceToken != "" && s.trustedDeviceCache != nil &&
		s.trustedDeviceCache.Match(ctx, deviceToken, user.GetTenantId(), user.GetId()) {
		return false, nil
	}
	return true, nil
}

// issueTrustedDeviceToken 登录成功后按需签发信任设备令牌（remember_device=true 时）。
// 签发失败不影响登录主流程，仅记录告警。
func (s *AuthenticationService) issueTrustedDeviceToken(ctx context.Context, req *authenticationV1.LoginRequest, user *identityV1.User) string {
	if !req.GetRememberDevice() || s.trustedDeviceCache == nil {
		return ""
	}
	token, err := s.trustedDeviceCache.Issue(ctx, user.GetTenantId(), user.GetId(),
		req.GetDeviceId(), netutil.ClientIPFromContext(ctx))
	if err != nil {
		s.log.Warnf("issue trusted device token failed: %v", err)
		return ""
	}
	return token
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
// SetWebauthnService 注入 Passkey 服务（wiring 构造完成后调用）。
func (s *AuthenticationService) SetWebauthnService(w *WebauthnService) {
	s.webauthnService = w
}

// SetCaptchaVerifier 注入登录人机校验器（wiring 构造完成后调用；nil=关闭）。
func (s *AuthenticationService) SetCaptchaVerifier(v *captcha.Verifier) {
	s.captchaVerifier = v
}

// SetApiTokenRepo 注入 API 令牌仓储（ValidateApiToken 鉴权面用）。
func (s *AuthenticationService) SetApiTokenRepo(r *data.ApiTokenRepo) {
	s.apiTokenRepo = r
}

// SetMfaEnforcement 注入强制 MFA 策略缓存（nil=策略关闭）。
func (s *AuthenticationService) SetMfaEnforcement(c *mfaenforcement.Cache) {
	s.mfaEnforcement = c
}

// StartPasskeyLogin Passkey 优先登录第一步：无用户名断言挑战（公开）。
func (s *AuthenticationService) StartPasskeyLogin(ctx context.Context, _ *emptypb.Empty) (*authenticationV1.StartPasskeyLoginResponse, error) {
	if s.webauthnService == nil {
		return nil, authenticationV1.ErrorServiceUnavailable("passkey login is not available")
	}
	opID, optionsJSON, err := s.webauthnService.BeginDiscoverableLogin(ctx, 0)
	if err != nil {
		s.log.Warnf("start passkey login failed: %s", err.Error())
		return nil, authenticationV1.ErrorServiceUnavailable("passkey login is not available")
	}
	return &authenticationV1.StartPasskeyLoginResponse{
		OperationId: opID,
		OptionsJson: optionsJSON,
	}, nil
}

// CompletePasskeyLogin Passkey 优先登录第二步：断言校验 → 凭据反查用户 →
// 登录流程状态机（网络策略/风控/MFA 闸门/令牌签发与密码登录同路径）。
func (s *AuthenticationService) CompletePasskeyLogin(ctx context.Context, req *authenticationV1.CompletePasskeyLoginRequest) (*authenticationV1.LoginResponse, error) {
	if s.webauthnService == nil {
		return nil, authenticationV1.ErrorServiceUnavailable("passkey login is not available")
	}
	if req.GetOperationId() == "" || req.GetResponseJson() == "" {
		return nil, authenticationV1.ErrorBadRequest("operation_id and response_json are required")
	}

	clientIP := clientIPFromContext(ctx)
	if nperr := networkpolicy.CheckLoginIP(clientIP); nperr != nil {
		metrics.LoginAttempts.Inc("passkey", "denied")
		s.log.Warnf("passkey login blocked by network policy: ip=%s", clientIP)
		return nil, authenticationV1.ErrorForbidden("login from this network is not allowed")
	}

	userID, credID, err := s.webauthnService.FinishDiscoverableLogin(ctx, 0, req.GetOperationId(), []byte(req.GetResponseJson()))
	if err != nil {
		metrics.LoginAttempts.Inc("passkey", "failed")
		return nil, authenticationV1.ErrorBadRequest("passkey assertion rejected: %s", err.Error())
	}

	user, err := s.userRepo.Get(ctx, &identityV1.GetUserRequest{
		QueryBy: &identityV1.GetUserRequest_Id{Id: userID},
	})
	if err != nil || user == nil {
		return nil, authenticationV1.ErrorNotFound("user not found")
	}
	if user.GetStatus() != identityV1.User_NORMAL {
		return nil, authenticationV1.ErrorForbidden("account is disabled")
	}

	flow := newLoginFlow(s, ctx, user)
	flow.deviceFingerprint = req.GetDeviceId()
	flow.method = "passkey"
	if ferr := flow.evaluateRisk(); ferr != nil {
		return nil, ferr
	}

	return flow.finalize(finalizeParams{
		ClientType:  req.GetClientType(),
		ClientID:    req.GetClientId(),
		DeviceID:    req.GetDeviceId(),
		DeviceToken: req.GetDeviceToken(),
		DpopJkt:     req.GetDpopJkt(),
		MtlsX5TS256: req.GetMtlsX5Ts256(),
		GrantType:   "passkey",
		AuthMethod:  "passkey",
		HookExtra:   map[string]any{"credential_id": credID},
	})
}

func (s *AuthenticationService) doGrantTypePassword(ctx context.Context, req *authenticationV1.LoginRequest) (*authenticationV1.LoginResponse, error) {
	started := time.Now()
	defer func() { metrics.LoginDuration.Observe(time.Since(started).Seconds()) }()

	username := req.GetUsername()
	clientIP := clientIPFromContext(ctx)

	// 网络访问策略：deny 命中 / allow 未命中即拒（authenticator.yaml
	// network_policy 段，管理可改现读现生效；未装配/未启用全放行）。
	if nperr := networkpolicy.CheckLoginIP(clientIP); nperr != nil {
		metrics.LoginAttempts.Inc("password", "denied")
		s.log.Warnf("login blocked by network policy: ip=%s username=%s", clientIP, req.GetUsername())
		return nil, authenticationV1.ErrorForbidden("login from this network is not allowed")
	}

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
		metrics.LoginAttempts.Inc("password", "locked")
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
		metrics.LoginAttempts.Inc("password", "failed")
		s.emitHook(ctx, hook.EventLoginFailed, 0, 0, 0, map[string]any{
			"username":  username,
			"client_ip": clientIP,
			"reason":    err.Error(),
		})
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

	// 人机校验（认证流编排门控）：租户 captcha=off 时本租户用户免校验
	// （GetBranding 同口径不下发 widget）。校验器 nil/全局未启用零开销；
	// siteverify 网络失败由校验器 fail-open。校验位置在凭据校验之后——
	// 租户身份此时才可解析（编排语义优先于防 bot 前置，见 gap_analysis P21-12）。
	tenantFlow := s.tenantAuthFlow(ctx, user.GetTenantId())
	if authflow.EffectiveCaptcha(s.captchaVerifier.Enabled(), tenantFlow) {
		if cerr := s.captchaVerifier.Verify(clientIP, req.GetCaptchaToken()); cerr != nil {
			metrics.LoginAttempts.Inc("password", "denied")
			s.log.Warnf("login blocked by captcha: ip=%s username=%s err=%s", clientIP, username, cerr.Error())
			return nil, authenticationV1.ErrorForbidden("captcha verification failed")
		}
	}

	// 风控 → 签发收尾走统一的登录流程状态机（密码/SSO/后续联邦入口共用）。
	flow := newLoginFlow(s, ctx, user)
	flow.deviceFingerprint = req.GetDeviceId()
	flow.method = "password" // 指标标签（此前误落在 passkey 块上，密码流恒空标签，顺修）
	flow.authFlow = tenantFlow

	if ferr := flow.evaluateRisk(); ferr != nil {
		return nil, ferr // 拒绝/内部错误已携带具体错误,不存在空响应歧义态
	}

	// 密码正确且风控放行：清账号维度失败计数（MFA 阶段失败不计入密码锁定）。
	s.loginLockoutCache.Reset(ctx, lockoutTenantID, username)

	resp, err := flow.finalize(finalizeParams{
		ClientType:  req.GetClientType(),
		ClientID:    req.GetClientId(),
		DeviceID:    req.GetDeviceId(),
		DeviceToken: req.GetDeviceToken(),
		DpopJkt:     req.GetDpopJkt(),
		MtlsX5TS256: req.GetMtlsX5TS256(),
		GrantType:   "password",
		AuthMethod:  "password",
	})
	if err != nil {
		return nil, err
	}
	// 信任设备令牌签发（remember_device=true 时）:命中过令牌的设备二次登录免动态码。
	// 安全边界：仅在登录**真正完成**（拿到 access_token,而非停在 MFA 挑战）时签发——
	// 否则只偷到密码的攻击者凭挑战响应里的设备令牌即可在下次登录绕过 MFA。
	if resp.GetAccessToken() != "" && resp.GetMfaOperationId() == "" {
		if tok := s.issueTrustedDeviceToken(ctx, req, user); tok != "" {
			resp.DeviceToken = trans.Ptr(tok)
		}
	}
	return resp, nil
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
		metrics.LoginAttempts.Inc("sso", "failed")
		return nil, err
	}

	// 风控 → 签发收尾走统一的登录流程状态机（与密码登录同一链路,
	// SSO 不再遗漏低风险告警与画像口径）。
	flow := newLoginFlow(s, ctx, user)
	flow.deviceFingerprint = req.GetDeviceId()
	flow.method = "sso"

	if ferr := flow.evaluateRisk(); ferr != nil {
		return nil, ferr
	}

	return flow.finalize(finalizeParams{
		ClientType:  req.GetClientType(),
		ClientID:    req.GetClientId(),
		DeviceID:    req.GetDeviceId(),
		DpopJkt:     req.GetDpopJkt(),
		MtlsX5TS256: req.GetMtlsX5TS256(),
		GrantType:   "sso",
		AuthMethod:  "sso",
		HookExtra:   map[string]any{"identity": req.GetIdentityType()},
	})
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

// clientUserAgentFromContext 取调用方 UA：优先网关透传的 gRPC 元数据（admin 侧写入），
// 其次入站 HTTP 头；都取不到返回空。与 clientIPFromContext 对称。
func clientUserAgentFromContext(ctx context.Context) string {
	if md, ok := grpcMetadata.FromIncomingContext(ctx); ok {
		if v := md.Get("x-client-user-agent"); len(v) > 0 {
			return v[0]
		}
	}
	if tr, ok := kratosTransport.FromServerContext(ctx); ok {
		return tr.RequestHeader().Get("User-Agent")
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
	meta.UserAgent = clientUserAgentFromContext(ctx)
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
	dpopJkt ...string,
) (*authenticationV1.LoginResponse, error) {
	return s.issueTokensForUserWithDevice(ctx, user, clientType, clientId, deviceId, "", false, false, dpopJkt...)
}

// issueTokensForUserWithDevice 同 issueTokensForUser，额外接受信任设备令牌：
// 命中时跳过 MFA 挑战（二次登录免验证码）。
func (s *AuthenticationService) issueTokensForUserWithDevice(
	ctx context.Context,
	user *identityV1.User,
	clientType authenticationV1.ClientType,
	clientId, deviceId *string,
	deviceToken string,
	forceMfa bool,
	skipMfa bool,
	dpopJkt ...string,
) (*authenticationV1.LoginResponse, error) {
	return s.issueTokensForUserWithDeviceAndFlow(ctx, user, clientType, clientId, deviceId,
		deviceToken, forceMfa, skipMfa, authflow.Config{}, dpopJkt...)
}

// issueTokensForUserWithDeviceAndFlow 同 issueTokensForUserWithDevice，额外接受
// 租户认证流编排（mfa=enforce 时未绑定第二因子的用户按强制注册引导处理——
// 复用 mfa_enforcement 语义；刻意不支持 outright 关闭 MFA）。
func (s *AuthenticationService) issueTokensForUserWithDeviceAndFlow(
	ctx context.Context,
	user *identityV1.User,
	clientType authenticationV1.ClientType,
	clientId, deviceId *string,
	deviceToken string,
	forceMfa bool,
	skipMfa bool,
	authFlow authflow.Config,
	dpopJkt ...string,
) (*authenticationV1.LoginResponse, error) {
	tokenPayload := &authenticationV1.UserTokenPayload{
		UserId:   user.GetId(),
		TenantId: user.TenantId,
		Username: user.Username,
		ClientId: clientId,
		DeviceId: deviceId,
	}
	// DPoP 持有者绑定（RFC 9449 §6）：把客户端公钥指纹写进令牌 cnf.jkt。
	if len(dpopJkt) > 0 && dpopJkt[0] != "" {
		tokenPayload.DpopJkt = trans.Ptr(dpopJkt[0])
	}

	// 验证权限
	if err := s.resolveUserAuthority(ctx, user, tokenPayload); err != nil {
		return nil, err
	}

	// MFA 闸门：已绑定 TOTP 的用户在权限校验通过后不直接签发——写挑战上下文，
	// 返回 mfa_operation_id；前端跳转动态码页走 VerifyMFAChallenge 兑换真 token。
	// 闸门放在权限校验之后，避免「账号密码对但无后台权限」的用户白过一遍动态码。
	if !skipMfa { // skipMfa：模拟登录等管理动作跳过目标用户的 MFA 闸门（排障语义）
		if pending, err := s.isMfaPendingForDevice(ctx, user, deviceToken, forceMfa); err != nil {
			return nil, err
		} else if pending {
			return s.issueMfaChallenge(ctx, tokenPayload, clientType)
		}
	}

	roleCodes, err := s.roleRepo.ListRoleCodesByIdsForUser(ctx, user.GetRoleIds(), user.GetId())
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

	tokenType := authenticationV1.TokenType_bearer
	switch {
	case tokenPayload.GetDpopJkt() != "":
		tokenType = authenticationV1.TokenType_dpop
	case tokenPayload.GetMtlsX5TS256() != "":
		tokenType = authenticationV1.TokenType_mtls
	}

	// 强制 MFA 静态策略：命中租户/角色且未绑定任何因子 → 响应带注册引导标志
	//（token 照常签发不破坏可用性；前端收到后强制引导至绑定页完成注册）。
	enrollmentRequired := false
	if s.mfaFactorRepo != nil {
		if hasFactor, ferr := s.mfaFactorRepo.HasEnabledMfa(ctx, user.GetTenantId(), user.GetId()); ferr == nil {
			enforced := s.mfaEnforcement != nil && s.mfaEnforcement.RequiredFor(user.GetTenantId(), roleCodes)
			enrollmentRequired = !hasFactor && (enforced || authFlow.MFAEnforced())
		}
	}

	return &authenticationV1.LoginResponse{
		TokenType:             tokenType,
		AccessToken:           accessToken,
		RefreshToken:          trans.Ptr(refreshToken),
		ExpiresIn:             int64(s.authenticator.GetAccessTokenExpires(clientType).Seconds()),
		RefreshExpiresIn:      trans.Ptr(int64(s.authenticator.GetRefreshTokenExpires(clientType).Seconds())),
		SessionId:             trans.Ptr(s.startConsoleSession(ctx, user.GetId(), user.GetTenantId(), user.GetUsername(), false)),
		DpopJkt:               tokenPayload.DpopJkt,
		MtlsX5TS256:           tokenPayload.MtlsX5TS256,
		MfaEnrollmentRequired: trans.Ptr(enrollmentRequired),
		MustChangePassword:    trans.Ptr(user.GetMustChangePassword()),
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
	// 刷新时沿用原绑定：请求带了 dpop_jkt 就用新的，否则维持原令牌绑定。
	if req.GetDpopJkt() != "" {
		tokenPayload.DpopJkt = trans.Ptr(req.GetDpopJkt())
	}
	if req.GetMtlsX5TS256() != "" {
		tokenPayload.MtlsX5TS256 = trans.Ptr(req.GetMtlsX5TS256())
	}

	// 解析用户权限信息
	err = s.resolveUserAuthority(ctx, user, tokenPayload)
	if err != nil {
		s.log.Errorf("resolve user [%d] authority failed [%s]", user.GetId(), err.Error())
		return nil, err
	}

	// 验证刷新令牌。错误透传（不重包装）：重放检测的「reuse detected; all
	// sessions revoked」文案要到达客户端——它提示合法用户会话已全体失效，
	// 应重新认证。普通 invalid 的防枚举语义不变（两者同为 401 形态）。
	if err = s.authenticator.VerifyRefreshToken(ctx, req.GetClientType(), req.GetUserId(), req.GetJti(), req.GetRefreshToken()); err != nil {
		s.log.Errorf("verify refresh token failed for user [%d]: [%s]", req.GetUserId(), err)
		return nil, err
	}

	roleCodes, err := s.roleRepo.ListRoleCodesByIdsForUser(ctx, user.GetRoleIds(), user.GetId())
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

	tokenType := authenticationV1.TokenType_bearer
	switch {
	case tokenPayload.GetDpopJkt() != "":
		tokenType = authenticationV1.TokenType_dpop
	case tokenPayload.GetMtlsX5TS256() != "":
		tokenType = authenticationV1.TokenType_mtls
	}
	return &authenticationV1.LoginResponse{
		TokenType:        tokenType,
		AccessToken:      accessToken,
		RefreshToken:     trans.Ptr(refreshToken),
		ExpiresIn:        int64(s.authenticator.GetAccessTokenExpires(req.GetClientType()).Seconds()),
		RefreshExpiresIn: trans.Ptr(int64(s.authenticator.GetRefreshTokenExpires(req.GetClientType()).Seconds())),
		DpopJkt:          tokenPayload.DpopJkt,
		MtlsX5TS256:      tokenPayload.MtlsX5TS256,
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

	s.emitHook(ctx, hook.EventLogout, 0, req.GetUserId(), req.GetUserId(), map[string]any{
		"client_type": req.GetClientType().String(),
	})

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
	// 全量在线会话(管理面"在线会话监控"):忽略 user_id,SCAN 全局并按最后活跃倒序
	if req.GetAll() {
		limit := int(req.GetLimit())
		if limit <= 0 {
			limit = 500
		}
		views := s.oidcService.ListAllSessions(ctx, limit)
		items := make([]*authenticationV1.OidcSessionItem, 0, len(views))
		for _, v := range views {
			items = append(items, &authenticationV1.OidcSessionItem{
				SessionId:  v.SessionID,
				UserId:     v.Session.UserID,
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

// ────────────────────────── 信任设备(MFA 记住本设备) ──────────────────────────

// ListTrustedDevices 列用户的信任设备(自助查看与管理员代管共用)。
func (s *AuthenticationService) ListTrustedDevices(ctx context.Context, req *authenticationV1.ListTrustedDevicesRequest) (*authenticationV1.ListTrustedDevicesResponse, error) {
	if s.trustedDeviceCache == nil {
		return &authenticationV1.ListTrustedDevicesResponse{}, nil
	}
	tenantID, err := s.tenantOfUser(ctx, req.GetUserId())
	if err != nil {
		return nil, err
	}
	items, err := s.trustedDeviceCache.ListByUser(ctx, tenantID, req.GetUserId())
	if err != nil {
		return nil, err
	}
	return &authenticationV1.ListTrustedDevicesResponse{Items: items}, nil
}

// RevokeTrustedDevice 撤销一台信任设备(下次该设备登录重新走 MFA 挑战)。
func (s *AuthenticationService) RevokeTrustedDevice(ctx context.Context, req *authenticationV1.RevokeTrustedDeviceRequest) (*emptypb.Empty, error) {
	if s.trustedDeviceCache == nil {
		return &emptypb.Empty{}, nil
	}
	if req.GetToken() == "" {
		return nil, authenticationV1.ErrorBadRequest("token is required")
	}
	if err := s.trustedDeviceCache.Revoke(ctx, req.GetToken()); err != nil {
		return nil, err
	}
	return &emptypb.Empty{}, nil
}

// RevokeAllTrustedDevices 撤销用户全部信任设备(管理面「全部重新走 MFA」)。
func (s *AuthenticationService) RevokeAllTrustedDevices(ctx context.Context, req *authenticationV1.RevokeAllTrustedDevicesRequest) (*authenticationV1.RevokeTrustedDevicesResponse, error) {
	if s.trustedDeviceCache == nil {
		return &authenticationV1.RevokeTrustedDevicesResponse{}, nil
	}
	tenantID, err := s.tenantOfUser(ctx, req.GetUserId())
	if err != nil {
		return nil, err
	}
	n, err := s.trustedDeviceCache.RevokeAllForUser(ctx, tenantID, req.GetUserId())
	if err != nil {
		return nil, err
	}
	return &authenticationV1.RevokeTrustedDevicesResponse{Revoked: int32(n)}, nil
}

// ────────────────────────── 风控判定事件(管理面回溯) ──────────────────────────

// ListRiskEvents 查询风控判定事件（分页，过滤经 paging 的 query/filter 传递；
// 租户隔离由数据层 viewer 保证）。
func (s *AuthenticationService) ListRiskEvents(ctx context.Context, req *paginationV1.PagingRequest) (*authenticationV1.ListRiskEventsResponse, error) {
	if s.riskEventRepo == nil {
		return &authenticationV1.ListRiskEventsResponse{}, nil
	}
	return s.riskEventRepo.List(ctx, req)
}

// ListHookDeliveries 查询钩子派发记录（持久化事实，时间倒序分页）。
func (s *AuthenticationService) ListHookDeliveries(ctx context.Context, req *authenticationV1.ListHookDeliveriesRequest) (*authenticationV1.ListHookDeliveriesResponse, error) {
	if s.hookDeliveryRepo == nil {
		return &authenticationV1.ListHookDeliveriesResponse{}, nil
	}
	total, items, err := s.hookDeliveryRepo.List(ctx, req.GetEventType(), req.GetPage(), req.GetPageSize())
	if err != nil {
		return nil, authenticationV1.ErrorInternalServerError("list hook deliveries failed")
	}
	return &authenticationV1.ListHookDeliveriesResponse{Total: total, Items: items}, nil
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
		Locked:       locked,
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
