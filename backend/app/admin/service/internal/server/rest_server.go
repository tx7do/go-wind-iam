package server

import (
	"context"
	"time"

	"github.com/go-kratos/kratos/v2/middleware"
	"github.com/go-kratos/kratos/v2/middleware/logging"
	"github.com/go-kratos/kratos/v2/middleware/recovery"
	"github.com/go-kratos/kratos/v2/middleware/selector"
	"github.com/go-kratos/kratos/v2/transport/http"
	"github.com/redis/go-redis/v9"

	authzEngine "github.com/tx7do/kratos-authz/engine"
	authz "github.com/tx7do/kratos-authz/middleware"

	swaggerUI "github.com/tx7do/kratos-swagger-ui"

	"github.com/tx7do/kratos-bootstrap/bootstrap"
	"github.com/tx7do/kratos-bootstrap/rpc"

	"go-wind-iam/app/admin/service/cmd/server/assets"
	"go-wind-iam/app/admin/service/internal/service"

	adminV1 "go-wind-iam/api/gen/go/admin/service/v1"
	auditV1 "go-wind-iam/api/gen/go/audit/service/v1"
	authenticationV1 "go-wind-iam/api/gen/go/authentication/service/v1"
	identityV1 "go-wind-iam/api/gen/go/identity/service/v1"

	"go-wind-iam/pkg/metadata"
	"go-wind-iam/pkg/middleware/auth"
	applogging "go-wind-iam/pkg/middleware/logging"
	oidcLib "go-wind-iam/pkg/oidc"
	"go-wind-iam/pkg/siemforwarder"
)

// buildDPoPNonceOptions DPoP-Nonce 强制模式（RFC 9449 §5）装配：
// 配置 protocol.dpop_nonce_required 开启时，资源端要求 DPoP 绑定令牌的每次
// 使用携带服务端下发的一次性 nonce；nonce 存储走 Redis（GetDel 原子消费），
// 多副本共享同一份已发 nonce 集。配置关闭或 Redis 未装配时不加选项——
// 中间件不校验 nonce，零开销（与既有 WithDPoPEnabled(true) 行为兼容）。
func buildDPoPNonceOptions(ctx *bootstrap.Context, redisClient *redis.Client) []auth.Option {
	required := false
	if raw, ok := ctx.GetCustomConfig("Authenticator"); ok {
		if wrapper, ok := raw.(*authenticationV1.AuthenticatorOptionWrapper); ok && wrapper.GetAuthenticator() != nil {
			required = wrapper.GetAuthenticator().GetProtocol().GetDpopNonceRequired()
		}
	}
	if !required || redisClient == nil {
		return nil
	}
	store := oidcLib.NewRedisDPoPNonceStore(oidcLib.NonceKV{
		SetNX: func(ctx context.Context, key string, value any, ttl time.Duration) (bool, error) {
			return redisClient.SetNX(ctx, key, value, ttl).Result()
		},
		GetDel: func(ctx context.Context, key string) (string, error) {
			return redisClient.GetDel(ctx, key).Result()
		},
	}, "")
	return []auth.Option{auth.WithDPoPNonce(store, true)}
}

// NewRestMiddleware 创建中间件
func NewRestMiddleware(
	ctx *bootstrap.Context,
	accessTokenChecker auth.AccessTokenChecker,
	authorizer authzEngine.Engine,
	apiAuditLogServiceClient auditV1.ApiAuditLogServiceClient,
	loginAuditLogServiceClient auditV1.LoginAuditLogServiceClient,
	siemForwarder *siemforwarder.Forwarder,
	redisClient *redis.Client,
) []middleware.Middleware {
	var ms []middleware.Middleware
	// 链首 panic 兜底：任何 handler panic 转 500，而非崩掉请求 goroutine
	ms = append(ms, recovery.Recovery())
	ms = append(ms, logging.Server(ctx.GetLogger()))

	// add white list for authentication.
	rpc.AddWhiteList(
		adminV1.OperationAuthenticationServiceLogin,
		adminV1.OperationMfaServiceStartMFAChallenge,
		adminV1.OperationMfaServiceVerifyMFAChallenge,
		// 企业能力与单点登录入口(公开;可用性由 license/校验器装配决定)
		adminV1.OperationAuthenticationServiceGetLoginLockout,
		adminV1.OperationAuthenticationServiceCapabilities,
		adminV1.OperationAuthenticationServiceSsoAuthorize,
		adminV1.OperationAuthenticationServiceSsoCallback,
		// 自助注册与找回密码(公开:登录页/注册页调用)
		adminV1.OperationAuthenticationServiceSendRegisterCode,
		adminV1.OperationAuthenticationServiceRegisterByCode,
		// OTP 登录（公开:登录页验证码方式）
		adminV1.OperationAuthenticationServiceSendLoginOtpCode,
		adminV1.OperationAuthenticationServiceLoginByOtp,
		// Passkey 优先登录（公开）
		adminV1.OperationAuthenticationServiceStartPasskeyLogin,
		adminV1.OperationAuthenticationServiceCompletePasskeyLogin,
		adminV1.OperationAuthenticationServiceSendPasswordResetCode,
		adminV1.OperationAuthenticationServiceResetPasswordByCode,
		// 身份联邦:登录页列身份源与发起跳转(公开)
		adminV1.OperationFederationServiceListEnabledProviders,
		adminV1.OperationFederationServiceAuthorize,
		adminV1.OperationFederationServiceCallback,
		adminV1.OperationFederationServiceCallbackGet,
		// 成员邀请：邀请落地页与接受邀请（公开，受邀人未登录）
		adminV1.OperationInvitationServiceGetInvitation,
		adminV1.OperationInvitationServiceAcceptInvitation,
		// 登录页品牌（公开，登录前拉取白标主题）
		adminV1.OperationTenantServiceGetBranding,
		// SCIM 2.0 目录同步端点（用 SCIM Token 自校验，不走平台 JWT）
		service.OperationScimUsersList,
		service.OperationScimUsersCreate,
		service.OperationScimUsersGet,
		service.OperationScimUsersUpdate,
		service.OperationScimUsersPatch,
		service.OperationScimUsersDelete,
		service.OperationScimGroupsList,
		service.OperationScimGroupsCreate,
		service.OperationScimGroupsGet,
		service.OperationScimGroupsUpdate,
		service.OperationScimGroupsPatch,
		service.OperationScimGroupsDelete,
		service.OperationScimServiceProviderConfig,
		service.OperationScimResourceTypes,
		service.OperationScimSchemas,
	)

	ms = append(ms, applogging.Server(
		applogging.WithWriteApiLogFunc(func(ctx context.Context, data *auditV1.ApiAuditLog) error {
			// SIEM 外发（旁路）：异步推送到 webhook，失败/丢弃不影响库内审计。
			siemForwarder.Enqueue("api", data)
			ctx, _ = metadata.NewContext(ctx, metadata.NewUserOperator(0, 0, 0, identityV1.DataScope_ALL))
			// TODO 如果系统的负载比较小，可以同步写入数据库，否则，建议使用异步方式，即投递进队列。
			_, err := apiAuditLogServiceClient.Create(ctx, &auditV1.CreateApiAuditLogRequest{Data: data})
			return err
		}),
		applogging.WithWriteLoginLogFunc(func(ctx context.Context, data *auditV1.LoginAuditLog) error {
			// SIEM 外发（旁路）：异步推送到 webhook，失败/丢弃不影响库内审计。
			siemForwarder.Enqueue("login", data)
			// TODO 如果系统的负载比较小，可以同步写入数据库，否则，建议使用异步方式，即投递进队列。
			ctx, _ = metadata.NewContext(ctx, metadata.NewUserOperator(0, 0, 0, identityV1.DataScope_ALL))
			_, err := loginAuditLogServiceClient.Create(ctx, &auditV1.CreateLoginAuditLogRequest{Data: data})
			return err
		}),
	))

	dpopOpts := buildDPoPNonceOptions(ctx, redisClient)
	authOpts := []auth.Option{
		auth.WithAccessTokenChecker(accessTokenChecker),
		auth.WithInjectMetadata(true),
		auth.WithInjectEnt(true),
		auth.WithDPoPEnabled(true),
	}
	authOpts = append(authOpts, dpopOpts...)
	ms = append(ms, selector.Server(
		auth.Server(authOpts...),
		authz.Server(authorizer),
	).Match(rpc.NewRestWhiteListMatcher()).Build())

	return ms
}

// NewRestServer new an REST server.
func NewRestServer(
	ctx *bootstrap.Context,

	middlewares []middleware.Middleware,
	accessTokenChecker auth.AccessTokenChecker,

	userService *service.UserService,
	apiTokenService *service.ApiTokenService,
	userProfileService *service.UserProfileService,
	roleService *service.RoleService,
	tenantService *service.TenantService,
	tenantConfigService *service.TenantConfigService,
	orgUnitService *service.OrgUnitService,
	positionService *service.PositionService,

	menuSvc *service.MenuService,
	apiService *service.ApiService,
	permissionGroupService *service.PermissionGroupService,
	permissionService *service.PermissionService,

	adminPortalService *service.AdminPortalService,
	taskService *service.TaskService,

	authenticationService *service.AuthenticationService,
	loginPolicyService *service.LoginPolicyService,
	sessionService *service.SessionService,
	federationService *service.FederationService,
	scimService *service.ScimService,
	directorySyncService *service.DirectorySyncService,
	invitationService *service.InvitationService,

	dictTypeService *service.DictTypeService,
	dictEntryService *service.DictEntryService,
	languageService *service.LanguageService,

	apiAuditLogService *service.ApiAuditLogService,
	dataAccessAuditLogService *service.DataAccessAuditLogService,
	loginAuditLogService *service.LoginAuditLogService,
	policyEvaluationLogService *service.PolicyEvaluationLogService,
	// riskEventService 风控判定事件管理 BFF(代理 core)。
	riskEventService *service.RiskEventService,
	permissionPolicyService *service.PermissionPolicyService,
	relationTupleService *service.RelationTupleService,
	dynamicGroupService *service.DynamicGroupService,
	privilegeElevationService *service.PrivilegeElevationService,
	operationAuditLogService *service.OperationAuditLogService,
	permissionAuditLogService *service.PermissionAuditLogService,
	applicationService *service.ApplicationService,
	mfaBffService *service.MfaService,

	internalMessageService *service.InternalMessageService,
	internalMessageCategoryService *service.InternalMessageCategoryService,
	internalMessageRecipientService *service.InternalMessageRecipientService,
	notificationBffService *service.NotificationService,
	notificationRuleBffService *service.NotificationRuleService,
	notificationTemplateBffService *service.NotificationTemplateService,
	notificationPreferenceBffService *service.NotificationPreferenceService,
	notificationChannelBffService *service.NotificationChannelService,

	// hookService 钩子管理 BFF（契约 i_hook.proto;快照源经 wiring 注入）。
	hookService *service.HookService,

	// riskPolicyService 风控策略管理 BFF（契约 i_risk_policy.proto）。
	riskPolicyService *service.RiskPolicyService,
	// periodicTaskService 周期任务管理 BFF（契约 i_periodic_task.proto）。
	periodicTaskService *service.PeriodicTaskService,
	// passwordPolicyService 密码策略管理 BFF（契约 i_password_policy.proto）。
	passwordPolicyService *service.PasswordPolicyService,
	// monitorAlertRuleService 监控告警规则管理 BFF（契约 i_monitor_alert.proto）。
	monitorAlertRuleService *service.MonitorAlertRuleService,
	// recycleBinService 回收站管理 BFF（契约 i_recycle_bin.proto）。
	recycleBinService *service.RecycleBinService,

	// register:rest-param ── 新模块服务形参在此行后追加(make register 工具锚点,勿删)
) *http.Server {
	cfg := ctx.GetConfig()

	if cfg == nil || cfg.Server == nil || cfg.Server.Rest == nil {
		return nil
	}

	srv, err := rpc.CreateRestServer(cfg, middlewares...)
	if err != nil {
		panic(err)
	}

	// 全站请求体护栏包在最外层（CORS/pprof 过滤器与路由都在其内层），
	// 使 401/413 的判定发生在任何 body 读取之前。
	srv.Handler = requestBodyGuard(accessTokenChecker)(srv.Handler)

	adminV1.RegisterApiTokenServiceHTTPServer(srv, apiTokenService)
	adminV1.RegisterAuthenticationServiceHTTPServer(srv, authenticationService)
	adminV1.RegisterLoginPolicyServiceHTTPServer(srv, loginPolicyService)
	adminV1.RegisterSessionServiceHTTPServer(srv, sessionService)
	adminV1.RegisterFederationServiceHTTPServer(srv, federationService)

	// SCIM 2.0 目录同步端点（/scim/v2/*，用 SCIM Token 鉴权，不走平台 JWT）
	scimService.RegisterScimRoutes(srv)
	// SCIM 令牌管理端点（/admin/v1/scim/tokens，走平台 JWT + OPA）
	adminV1.RegisterScimTokenServiceHTTPServer(srv, scimService)
	adminV1.RegisterDirectorySyncServiceHTTPServer(srv, directorySyncService)
	adminV1.RegisterInvitationServiceHTTPServer(srv, invitationService)

	adminV1.RegisterUserProfileServiceHTTPServer(srv, userProfileService)
	adminV1.RegisterUserServiceHTTPServer(srv, userService)
	adminV1.RegisterRoleServiceHTTPServer(srv, roleService)
	adminV1.RegisterTenantServiceHTTPServer(srv, tenantService)
	adminV1.RegisterTenantConfigServiceHTTPServer(srv, tenantConfigService)
	adminV1.RegisterOrgUnitServiceHTTPServer(srv, orgUnitService)
	adminV1.RegisterPositionServiceHTTPServer(srv, positionService)

	adminV1.RegisterAdminPortalServiceHTTPServer(srv, adminPortalService)
	adminV1.RegisterTaskServiceHTTPServer(srv, taskService)

	adminV1.RegisterDictTypeServiceHTTPServer(srv, dictTypeService)
	adminV1.RegisterDictEntryServiceHTTPServer(srv, dictEntryService)
	adminV1.RegisterLanguageServiceHTTPServer(srv, languageService)

	adminV1.RegisterApiServiceHTTPServer(srv, apiService)
	adminV1.RegisterMenuServiceHTTPServer(srv, menuSvc)
	adminV1.RegisterPermissionGroupServiceHTTPServer(srv, permissionGroupService)
	adminV1.RegisterPermissionServiceHTTPServer(srv, permissionService)

	adminV1.RegisterApiAuditLogServiceHTTPServer(srv, apiAuditLogService)
	adminV1.RegisterDataAccessAuditLogServiceHTTPServer(srv, dataAccessAuditLogService)
	adminV1.RegisterLoginAuditLogServiceHTTPServer(srv, loginAuditLogService)
	adminV1.RegisterOperationAuditLogServiceHTTPServer(srv, operationAuditLogService)
	adminV1.RegisterPermissionAuditLogServiceHTTPServer(srv, permissionAuditLogService)
	adminV1.RegisterMfaServiceHTTPServer(srv, mfaBffService)
	adminV1.RegisterApplicationServiceHTTPServer(srv, applicationService)

	adminV1.RegisterInternalMessageServiceHTTPServer(srv, internalMessageService)
	adminV1.RegisterInternalMessageCategoryServiceHTTPServer(srv, internalMessageCategoryService)
	adminV1.RegisterInternalMessageRecipientServiceHTTPServer(srv, internalMessageRecipientService)

	adminV1.RegisterNotificationServiceHTTPServer(srv, notificationBffService)
	adminV1.RegisterNotificationRuleServiceHTTPServer(srv, notificationRuleBffService)
	adminV1.RegisterNotificationTemplateServiceHTTPServer(srv, notificationTemplateBffService)
	adminV1.RegisterNotificationPreferenceServiceHTTPServer(srv, notificationPreferenceBffService)
	adminV1.RegisterNotificationChannelServiceHTTPServer(srv, notificationChannelBffService)
	adminV1.RegisterPolicyEvaluationLogServiceHTTPServer(srv, policyEvaluationLogService)
	adminV1.RegisterRiskEventServiceHTTPServer(srv, riskEventService)
	adminV1.RegisterPermissionPolicyServiceHTTPServer(srv, permissionPolicyService)
	adminV1.RegisterRelationTupleServiceHTTPServer(srv, relationTupleService)
	adminV1.RegisterDynamicGroupServiceHTTPServer(srv, dynamicGroupService)
	adminV1.RegisterPrivilegeElevationServiceHTTPServer(srv, privilegeElevationService)

	// 服务端全量导出（:export 手动锚点）：生成 Handler 走 JSON 编码器无法输出文件
	// 字节流，手动注册，鉴权/审计照走中间件链（见 export_http.go）。
	registerExportRoutes(srv,
		apiAuditLogService,
		loginAuditLogService,
		operationAuditLogService,
		dataAccessAuditLogService,
		permissionAuditLogService,
	)

	// 钩子可观测性端点（/admin/v1/hooks、/admin/v1/hooks/stats、/admin/v1/hooks/history）
	adminV1.RegisterHookServiceHTTPServer(srv, hookService)
	adminV1.RegisterRiskPolicyServiceHTTPServer(srv, riskPolicyService)
	adminV1.RegisterPeriodicTaskServiceHTTPServer(srv, periodicTaskService)
	adminV1.RegisterPasswordPolicyServiceHTTPServer(srv, passwordPolicyService)
	adminV1.RegisterMonitorAlertRuleServiceHTTPServer(srv, monitorAlertRuleService)
	adminV1.RegisterRecycleBinServiceHTTPServer(srv, recycleBinService)

	// register:rest-route ── 新模块服务路由在此行后注册(make register 工具锚点,勿删)

	if cfg.GetServer().GetRest().GetEnableSwagger() {
		swaggerUI.RegisterSwaggerUIServerWithOption(
			srv,
			swaggerUI.WithTitle("GoWind IAM Admin API"),
			swaggerUI.WithMemoryData(assets.OpenApiData, "yaml"),
		)
	}

	return srv
}
