package app

import (
	"os"
	"strings"

	"github.com/go-kratos/kratos/v2"
	appCrypto "github.com/tx7do/go-utils/crypto"
	"github.com/tx7do/kratos-bootstrap/bootstrap"
	"go-wind-iam/app/core/service/internal/data"
	"go-wind-iam/app/core/service/internal/data/client"
	"go-wind-iam/app/core/service/internal/server"
	"go-wind-iam/app/core/service/internal/service"

	authenticationV1 "go-wind-iam/api/gen/go/authentication/service/v1"
	oidcLib "go-wind-iam/pkg/oidc"
)

// initApp 手写装配整个应用,是本服务的依赖注入点(替代原 google/wire 生成)。
// initApp assembles the whole application by hand — the dependency injection point.
//
// 装配严格单向分层,自上而下的阅读顺序即依赖方向:
// The wiring is strictly layered; reading top-down follows the dependency direction:
//
//	基础设施 → 仓储层(data) → 服务层(service) → 传输层(server)
//
// 约定 / Conventions:
//   - 新增仓储/服务:在对应分层小节追加一行构造,并传给下游消费者;漏接由编译器在调用处报错。
//     To add a repo/service: append one constructor line in its layer section, then pass it to
//     downstream consumers; a missing connection is a compile error at the call site.
//   - 持有 cleanup 的资源创建成功后立即注册进 cleanups;任何一步失败,rollback 逆序执行已注册
//     的清理(shutdown 与中途失败共用同一条 LIFO 路径)。
//     Resources owning a cleanup register it immediately; rollback runs them LIFO both on
//     mid-way failure and on shutdown.
//   - 本文件只做构造与传参,不写业务逻辑。
//     Construction and parameter passing only; no business logic in this file.
func initApp(ctx *bootstrap.Context) (*kratos.App, func(), error) {
	// cleanup 注册表:rollback 时逆序执行。
	// Cleanup registry; rollback runs entries in reverse order.
	var cleanups []func()
	rollback := func() {
		for i := len(cleanups) - 1; i >= 0; i-- {
			cleanups[i]()
		}
	}

	// ═══════════════════════ 一、基础设施 ═══════════════════════

	// 全局凭据加密器（AES-256-GCM）：MFA TOTP secret 等凭据类字段落库加密的
	// 总开关。key 从 ENCRYPTION_KEY 环境变量读取；未配置时降级明文并告警
	// （生产必须配置）。
	if encKey := os.Getenv("ENCRYPTION_KEY"); encKey != "" {
		if err := appCrypto.InitGlobalEncryptor(encKey, true); err != nil {
			rollback()
			return nil, nil, err
		}
	} else {
		ctx.NewLoggerHelper("crypto/wiring").Warnf(
			"ENCRYPTION_KEY not set: credential encryption DISABLED (secrets stored in plaintext)")
	}

	authenticatorOption := data.NewAuthenticatorConfig(ctx)
	redisClient, cleanupRedis, err := client.NewRedisClient(ctx)
	if err != nil {
		rollback()
		return nil, nil, err
	}
	cleanups = append(cleanups, cleanupRedis)

	userTokenCache := data.NewUserTokenCache(ctx, redisClient)
	authenticator := data.NewAuthenticator(ctx, authenticatorOption, userTokenCache)
	entClient, cleanupEnt, err := client.NewEntClient(ctx)
	if err != nil {
		rollback()
		return nil, nil, err
	}
	cleanups = append(cleanups, cleanupEnt)

	crypto := data.NewPasswordCrypto()

	// ═══════════ OIDC Provider(协议端点;P2)═══════════
	// issuer:生产用 OIDC_ISSUER(如 https://auth.example.com),本地默认 :7790。
	issuer := os.Getenv("OIDC_ISSUER")
	if issuer == "" {
		issuer = "http://localhost:7790"
	}
	// 签名密钥:OIDC_SIGNING_KEY_FILE 指向 PEM;未配置用内置开发密钥并告警
	// (与 JWT 开发密钥同款约定;私钥随源码分发无保密性,生产必须覆盖)。
	var signingKeyPEM []byte
	if keyFile := os.Getenv("OIDC_SIGNING_KEY_FILE"); keyFile != "" {
		raw, readErr := os.ReadFile(strings.TrimSpace(keyFile))
		if readErr != nil {
			rollback()
			return nil, nil, readErr
		}
		signingKeyPEM = raw
	} else {
		signingKeyPEM = []byte(oidcLib.DevSigningKeyPEM)
		ctx.NewLoggerHelper("oidc/wiring").Warnf(
			"⚠️ OIDC_SIGNING_KEY_FILE not set: using built-in DEV signing key, MUST be replaced in production")
	}
	tokener, tokenerErr := oidcLib.NewTokenIssuer(signingKeyPEM, oidcLib.DefaultKeyID, issuer)
	if tokenerErr != nil {
		rollback()
		return nil, nil, tokenerErr
	}

	// ═══════════════════════ 二、仓储层(internal/data) ═══════════════════════

	userCredentialRepo := data.NewUserCredentialRepo(ctx, entClient, crypto)
	userRoleRepo := data.NewUserRoleRepo(ctx, entClient)
	userOrgUnitRepo := data.NewUserOrgUnitRepo(ctx, entClient)
	userPositionRepo := data.NewUserPositionRepo(ctx, entClient)
	userRepo := data.NewUserRepo(ctx, entClient, userRoleRepo, userOrgUnitRepo, userPositionRepo)
	rolePermissionRepo := data.NewRolePermissionRepo(ctx, entClient)
	permissionApiRepo := data.NewPermissionApiRepo(ctx, entClient)
	permissionMenuRepo := data.NewPermissionMenuRepo(ctx, entClient)
	permissionRepo := data.NewPermissionRepo(ctx, entClient, permissionApiRepo, permissionMenuRepo)
	roleMetadataRepo := data.NewRoleMetadataRepo(ctx, entClient)
	roleRepo := data.NewRoleRepo(ctx, entClient, rolePermissionRepo, permissionRepo, roleMetadataRepo, userRoleRepo)
	tenantRepo := data.NewTenantRepo(ctx, entClient)
	loginPolicyRepo := data.NewLoginPolicyRepo(ctx, entClient)
	taskRepo := data.NewTaskRepo(ctx, entClient)
	dictTypeRepo := data.NewDictTypeRepo(ctx, entClient)
	dictEntryI18nRepo := data.NewDictEntryI18nRepo(ctx, entClient)
	dictEntryRepo := data.NewDictEntryRepo(ctx, entClient, dictEntryI18nRepo)
	languageRepo := data.NewLanguageRepo(ctx, entClient)
	positionRepo := data.NewPositionRepo(ctx, entClient)
	orgUnitRepo := data.NewOrgUnitRepo(ctx, entClient)
	menuRepo := data.NewMenuRepo(ctx, entClient)
	apiRepo := data.NewApiRepo(ctx, entClient)
	permissionGroupRepo := data.NewPermissionGroupRepo(ctx, entClient)
	applicationRepo := data.NewApplicationRepo(ctx, entClient)
	mfaChallengeCache := data.NewMfaChallengeCache(ctx, redisClient)
	loginLockoutCache := data.NewLoginLockoutCache(ctx, redisClient)
	verificationCodeCache := data.NewVerificationCodeCache(ctx, redisClient)
	oauthConsentRepo := data.NewOAuthConsentRepo(ctx, entClient)
	mfaFactorRepo := data.NewUserMfaFactorRepo(ctx, entClient)
	backupCodeRepo := data.NewUserBackupCodeRepo(ctx, entClient)
	webauthnCredRepo := data.NewUserWebauthnCredentialRepo(ctx, entClient)
	internalMessageRepo := data.NewInternalMessageRepo(ctx, entClient)
	internalMessageCategoryRepo := data.NewInternalMessageCategoryRepo(ctx, entClient)
	internalMessageRecipientRepo := data.NewInternalMessageRecipientRepo(ctx, entClient)
	notificationChannelRepo := data.NewNotificationChannelRepo(ctx, entClient)
	notificationDeliveryRepo := data.NewNotificationDeliveryRepo(ctx, entClient)
	notificationPreferenceRepo := data.NewNotificationPreferenceRepo(ctx, entClient)
	notificationRuleRepo := data.NewNotificationRuleRepo(ctx, entClient)
	notificationTemplateRepo := data.NewNotificationTemplateRepo(ctx, entClient)
	authCodeRepo := data.NewAuthorizationCodeRepo(ctx, entClient)
	permissionAuditLogRepo := data.NewPermissionAuditLogRepo(ctx, entClient)
	policyEvaluationLogRepo := data.NewPolicyEvaluationLogRepo(ctx, entClient)
	loginAuditLogRepo := data.NewLoginAuditLogRepo(ctx, entClient)
	apiAuditLogRepo := data.NewApiAuditLogRepo(ctx, entClient)
	operationAuditLogRepo := data.NewOperationAuditLogRepo(ctx, entClient)
	dataAccessAuditLogRepo := data.NewDataAccessAuditLogRepo(ctx, entClient)
	identityProviderRepo := data.NewIdentityProviderRepo(ctx, entClient)
	userIdentityRepo := data.NewUserIdentityRepo(ctx, entClient)
	federationStateCache := data.NewFederationStateCache(ctx, redisClient)
	scimTokenRepo := data.NewScimTokenRepo(ctx, entClient)
	scimExternalIDRepo := data.NewScimExternalIDRepo(ctx, entClient)

	// ── register:repo ── 新模块仓储在此行后注册(make register 工具锚点,勿删)

	// ═══════════════════════ 三、服务层(internal/service) ═══════════════════════

	loginPolicyService := service.NewLoginPolicyService(ctx, loginPolicyRepo)
	userCredentialService := service.NewUserCredentialService(ctx, userCredentialRepo)
	taskService := service.NewTaskService(ctx, taskRepo, userRepo)
	dictTypeService := service.NewDictTypeService(ctx, dictTypeRepo)
	dictEntryService := service.NewDictEntryService(ctx, dictEntryRepo)
	languageService := service.NewLanguageService(ctx, languageRepo)
	tenantService := service.NewTenantService(ctx, tenantRepo, userRepo, userCredentialRepo, roleRepo)
	userService := service.NewUserService(ctx, userRepo, roleRepo, userCredentialRepo, positionRepo, orgUnitRepo, tenantRepo)
	roleService := service.NewRoleService(ctx, roleRepo, tenantRepo, userRoleRepo)
	positionService := service.NewPositionService(ctx, positionRepo, orgUnitRepo)
	orgUnitService := service.NewOrgUnitService(ctx, orgUnitRepo, userRepo)
	menuService := service.NewMenuService(ctx, menuRepo)
	apiService := service.NewApiService(ctx, apiRepo, permissionRepo)
	permissionService := service.NewPermissionService(ctx, permissionRepo, permissionGroupRepo, menuRepo, apiRepo, roleRepo)
	permissionGroupService := service.NewPermissionGroupService(ctx, permissionGroupRepo, permissionRepo)
	permissionAuditLogService := service.NewPermissionAuditLogService(ctx, permissionAuditLogRepo)
	policyEvaluationLogService := service.NewPolicyEvaluationLogService(ctx, policyEvaluationLogRepo)
	loginAuditLogService := service.NewLoginAuditLogService(ctx, loginAuditLogRepo)
	apiAuditLogService := service.NewApiAuditLogService(ctx, apiAuditLogRepo, apiRepo)
	operationAuditLogService := service.NewOperationAuditLogService(ctx, operationAuditLogRepo)
	dataAccessAuditLogService := service.NewDataAccessAuditLogService(ctx, dataAccessAuditLogRepo)

	applicationService := service.NewApplicationService(ctx, applicationRepo)

	internalMessageService := service.NewInternalMessageService(ctx, internalMessageRepo, internalMessageCategoryRepo, internalMessageRecipientRepo, userRepo)
	internalMessageCategoryService := service.NewInternalMessageCategoryService(ctx, internalMessageCategoryRepo)
	internalMessageRecipientService := service.NewInternalMessageRecipientService(ctx, internalMessageRepo, internalMessageRecipientRepo)

	notificationService := service.NewNotificationService(ctx, notificationDeliveryRepo, notificationRuleRepo, notificationTemplateRepo, nil)
	notificationRuleService := service.NewNotificationRuleService(ctx, notificationRuleRepo, notificationChannelRepo, notificationService)
	notificationTemplateService := service.NewNotificationTemplateService(ctx, notificationTemplateRepo)
	notificationChannelService := service.NewNotificationChannelService(ctx, notificationChannelRepo, notificationService, nil)
	notificationPreferenceService := service.NewNotificationPreferenceService(ctx, notificationPreferenceRepo, internalMessageCategoryRepo)
	notificationService.RegisterTaskEnqueuer(taskService)

	oidcService := service.NewOidcService(ctx,
		applicationRepo, authCodeRepo, oauthConsentRepo,
		userRepo, userCredentialRepo, roleRepo, permissionRepo, mfaFactorRepo,
		redisClient, entClient,
		issuer, tokener)

	// authenticationService 依赖 oidcService(会话管理面读会话域),故置于其后
	transactionalMailer := &service.TransactionMailer{TemplateRepo: notificationTemplateRepo}
	authenticationService := service.NewAuthenticationService(ctx, authenticator, userCredentialRepo, userRepo, roleRepo, mfaChallengeCache, loginLockoutCache, mfaFactorRepo, tenantRepo, permissionRepo, oidcService, verificationCodeCache, notificationChannelRepo, transactionalMailer)
	// WebAuthn 未配置时返回 (nil, nil)：MfaService 对 nil 守卫并回明确错误，
	// 不因缺这段配置挡住整个服务启动
	webauthnService, waErr := service.NewWebauthnService(ctx, mfaChallengeCache, webauthnCredRepo, userRepo, webauthnConfig(authenticatorOption))
	if waErr != nil {
		ctx.NewLoggerHelper("app/wiring").Warnf("init webauthn service failed, passkey disabled: %s", waErr.Error())
	}
	mfaService := service.NewMfaService(ctx, mfaFactorRepo, mfaChallengeCache, authenticator, nil, userRepo, oidcService, backupCodeRepo, webauthnService, webauthnCredRepo)
	federationService := service.NewFederationService(identityProviderRepo, userIdentityRepo, federationStateCache, userRepo, roleRepo, authenticationService, ctx.NewLoggerHelper("federation/service").Logger())
	scimProvisionTargetRepo := data.NewScimProvisionTargetRepo(ctx, entClient)
	scimService := service.NewScimService(scimTokenRepo, scimExternalIDRepo, userRepo, orgUnitRepo, userOrgUnitRepo, scimProvisionTargetRepo, ctx.NewLoggerHelper("scim/service").Logger())
	directorySyncService := service.NewDirectorySyncService(identityProviderRepo, userIdentityRepo, userRepo, orgUnitRepo, roleRepo, ctx.NewLoggerHelper("directory-sync/service").Logger())

	// ── register:service ── 新模块服务在此行后注册(make register 工具锚点,勿删)

	// ═══════════════════════ 四、传输层(internal/server) ═══════════════════════

	grpcMiddlewares := server.NewGrpcMiddleware(ctx)

	grpcServer, err := server.NewGrpcServer(ctx, grpcMiddlewares,
		applicationService,
		internalMessageService,
		internalMessageCategoryService,
		internalMessageRecipientService,
		notificationService,
		notificationRuleService,
		notificationTemplateService,
		notificationChannelService,
		notificationPreferenceService,
		mfaService,
		authenticationService,
		federationService,
		scimService,
		directorySyncService,
		loginPolicyService,
		userCredentialService,
		taskService,
		dictTypeService,
		dictEntryService,
		languageService,
		tenantService,
		userService,
		roleService,
		positionService,
		orgUnitService,
		menuService,
		apiService,
		permissionService,
		permissionGroupService,
		permissionAuditLogService,
		policyEvaluationLogService,
		loginAuditLogService,
		apiAuditLogService,
		operationAuditLogService,
		dataAccessAuditLogService,
		// register:grpc-arg ── 新模块服务实参在此行后追加(make register 工具锚点,勿删)
	)
	if err != nil {
		rollback()
		return nil, nil, err
	}

	asynqServer := server.NewAsynqServer(ctx, taskService, notificationService)

	protocolServer := server.NewProtocolServer(ctx, oidcService)

	return newApp(ctx, grpcServer, asynqServer, protocolServer), rollback, nil
}

// webauthnConfig 从认证配置里摘出 WebAuthn 段并转成服务层结构。
// 未配置返回 nil，NewWebauthnService 据此整体禁用 Passkey。
func webauthnConfig(opt *authenticationV1.AuthenticatorOption) *service.WebAuthnConfig {
	if opt == nil || opt.GetWebauthn() == nil {
		return nil
	}
	w := opt.GetWebauthn()
	return &service.WebAuthnConfig{
		RPID:          w.GetRpId(),
		RPDisplayName: w.GetRpDisplayName(),
		Origins:       w.GetOrigins(),
	}
}
