package app

import (
	"context"
	paginationV1 "github.com/tx7do/go-crud/api/gen/go/pagination/v1"
	"github.com/tx7do/go-utils/trans"
	identityV1 "go-wind-iam/api/gen/go/identity/service/v1"
	appViewer "go-wind-iam/pkg/entgo/viewer"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/go-kratos/kratos/v2"
	appCrypto "github.com/tx7do/go-utils/crypto"
	"github.com/tx7do/kratos-bootstrap/bootstrap"
	"go-wind-iam/app/core/service/internal/data"
	"go-wind-iam/app/core/service/internal/data/channel"
	"go-wind-iam/app/core/service/internal/data/client"
	"go-wind-iam/app/core/service/internal/server"
	"go-wind-iam/app/core/service/internal/service"

	authenticationV1 "go-wind-iam/api/gen/go/authentication/service/v1"
	"go-wind-iam/pkg/captcha"
	"go-wind-iam/pkg/directory"
	"go-wind-iam/pkg/hook"
	"go-wind-iam/pkg/mfaenforcement"
	networkpolicy "go-wind-iam/pkg/networkpolicy"
	oidcLib "go-wind-iam/pkg/oidc"
	"go-wind-iam/pkg/passwordpolicy"
	"go-wind-iam/pkg/risk"
	"go-wind-iam/pkg/task"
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

	authenticatorOption := data.NewAuthenticatorConfig(ctx)

	// 全局凭据加密器（AES-256-GCM）：MFA TOTP secret 等凭据类字段落库加密的
	// 总开关。key 取 configs/authenticator.yaml 的 authenticator.encryption_key
	// （环境变量 ENCRYPTION_KEY 仅作兜底）；未配置时降级明文并告警（生产必须配置）。
	encKey := authenticatorOption.GetEncryptionKey()
	if encKey == "" {
		encKey = os.Getenv("ENCRYPTION_KEY")
	}
	if encKey != "" {
		if err := appCrypto.InitGlobalEncryptor(encKey, true); err != nil {
			rollback()
			return nil, nil, err
		}
	} else {
		ctx.NewLoggerHelper("crypto/wiring").Warnf(
			"credential encryption DISABLED (set authenticator.encryption_key in authenticator.yaml): secrets stored in plaintext")
	}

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
	// issuer 取 configs/authenticator.yaml 的 authenticator.protocol.issuer
	// （环境变量 OIDC_ISSUER 仅作兜底），缺省本地 :7790。
	issuer := authenticatorOption.GetProtocol().GetIssuer()
	if issuer == "" {
		issuer = os.Getenv("OIDC_ISSUER")
	}
	if issuer == "" {
		issuer = "http://localhost:7790"
	}
	// 签名密钥: authenticator.protocol.signing_key_file 指向 PEM（环境变量
	// OIDC_SIGNING_KEY_FILE 仅作兜底）；未配置用内置开发密钥并告警
	// (与 JWT 开发密钥同款约定;私钥随源码分发无保密性,生产必须覆盖)。
	keyFile := authenticatorOption.GetProtocol().GetSigningKeyFile()
	if keyFile == "" {
		keyFile = os.Getenv("OIDC_SIGNING_KEY_FILE")
	}
	var signingKeyPEM []byte
	if keyFile != "" {
		raw, readErr := os.ReadFile(strings.TrimSpace(keyFile))
		if readErr != nil {
			rollback()
			return nil, nil, readErr
		}
		signingKeyPEM = raw
	} else {
		signingKeyPEM = []byte(oidcLib.DevSigningKeyPEM)
		ctx.NewLoggerHelper("oidc/wiring").Warnf(
			"⚠️ authenticator.protocol.signing_key_file not set: using built-in DEV signing key, MUST be replaced in production")
	}
	// 主密钥 kid：signing_key_kid（轮换时新密钥配新 kid）；缺省 iam-signing-key-1
	signingKid := authenticatorOption.GetProtocol().GetSigningKeyKid()
	tokener, tokenerErr := oidcLib.NewTokenIssuer(signingKeyPEM, signingKid, issuer)
	if tokenerErr != nil {
		rollback()
		return nil, nil, tokenerErr
	}
	// 密钥轮换过渡期：signing_key_prev_file 指上一代密钥（签发走主 kid、
	// 验证新旧双验、JWKS 双条目）；过渡期结束清空配置即可。
	if prevFile := authenticatorOption.GetProtocol().GetSigningKeyPrevFile(); strings.TrimSpace(prevFile) != "" {
		prevRaw, prevErr := os.ReadFile(strings.TrimSpace(prevFile))
		if prevErr != nil {
			rollback()
			return nil, nil, prevErr
		}
		if prevErr := tokener.SetPreviousKey(prevRaw, oidcLib.DefaultKeyID); prevErr != nil {
			rollback()
			return nil, nil, prevErr
		}
		ctx.NewLoggerHelper("oidc/wiring").Infof(
			"signing key rotation active: kid=%s (new) + %s (prev, verify-only)", tokener.KeyID(), oidcLib.DefaultKeyID)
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
	permissionPolicyRepo := data.NewPermissionPolicyRepo(ctx, entClient)
	relationTupleRepo := data.NewRelationTupleRepo(ctx, entClient)
	dynamicGroupRepo := data.NewDynamicGroupRepo(ctx, entClient)
	privilegeElevationRepo := data.NewPrivilegeElevationRepo(ctx, entClient)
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
	trustedDeviceCache := data.NewTrustedDeviceCache(ctx, redisClient)
	loginLockoutCache := data.NewLoginLockoutCache(ctx, redisClient)
	loginRiskCache := data.NewLoginRiskCache(ctx, redisClient)
	// 自适应风控：按 configs/authenticator.yaml 的 risk 段装配社区版评分型评估器。
	// 未配置 risk 段（Enabled=false）时不装配，保持 AllowAll 默认行为；
	// 企业版可在进程装配时 SetEvaluator 整体替换。
	if rp := authenticator.RiskPolicy(); rp.Enabled {
		risk.SetEvaluator(risk.NewScoringEvaluator(rp, nil))
	}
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
	// LDAP/AD 密码写回依赖（改密回写目录；身份源未配置 writeback_password 时静默跳过）
	userService.SetLdapPasswordWritebackDeps(userIdentityRepo, identityProviderRepo)
	roleService := service.NewRoleService(ctx, roleRepo, tenantRepo, userRoleRepo, permissionPolicyRepo, relationTupleRepo)
	positionService := service.NewPositionService(ctx, positionRepo, orgUnitRepo)
	orgUnitService := service.NewOrgUnitService(ctx, orgUnitRepo, userRepo)
	menuService := service.NewMenuService(ctx, menuRepo)
	apiService := service.NewApiService(ctx, apiRepo, permissionRepo)
	permissionService := service.NewPermissionService(ctx, permissionRepo, permissionGroupRepo, menuRepo, apiRepo, roleRepo)
	permissionGroupService := service.NewPermissionGroupService(ctx, permissionGroupRepo, permissionRepo)
	permissionAuditLogService := service.NewPermissionAuditLogService(ctx, permissionAuditLogRepo)
	policyEvaluationLogService := service.NewPolicyEvaluationLogService(ctx, policyEvaluationLogRepo)
	permissionPolicyService := service.NewPermissionPolicyService(ctx, permissionPolicyRepo)
	relationTupleService := service.NewRelationTupleService(ctx, relationTupleRepo)
	dynamicGroupService := service.NewDynamicGroupService(ctx, dynamicGroupRepo, userRoleRepo)
	privilegeElevationService := service.NewPrivilegeElevationService(ctx, privilegeElevationRepo, userRoleRepo)
	userService.SetDynamicGroupService(dynamicGroupService)

	// ── 事件钩子（Hook / Action 扩展点）─────────────────────────────
	// 配置来源：configs/authenticator.yaml 的 hooks 段（hooks_json）。
	// fail-open：配置非法时仅记日志，不阻断服务启动。
	hookHandler := buildHookHandler(ctx)
	// 派发历史持久化：每个动作结果落 sys_hook_deliveries（fail-open）。
	hookDeliveryRepo := data.NewHookDeliveryRepo(ctx, entClient.Client())
	hookHandler.SetDeliverySink(hookDeliveryRepo)
	userService.SetHookHandler(hookHandler)
	roleService.SetHookHandler(hookHandler)
	dynamicGroupService.SetHookHandler(hookHandler)
	privilegeElevationService.SetHookHandler(hookHandler)
	loginAuditLogService := service.NewLoginAuditLogService(ctx, loginAuditLogRepo)
	apiAuditLogService := service.NewApiAuditLogService(ctx, apiAuditLogRepo, apiRepo)
	operationAuditLogService := service.NewOperationAuditLogService(ctx, operationAuditLogRepo)
	dataAccessAuditLogService := service.NewDataAccessAuditLogService(ctx, dataAccessAuditLogRepo)

	applicationService := service.NewApplicationService(ctx, applicationRepo)

	internalMessageService := service.NewInternalMessageService(ctx, internalMessageRepo, internalMessageCategoryRepo, internalMessageRecipientRepo, userRepo)
	internalMessageCategoryService := service.NewInternalMessageCategoryService(ctx, internalMessageCategoryRepo)
	internalMessageRecipientService := service.NewInternalMessageRecipientService(ctx, internalMessageRepo, internalMessageRecipientRepo)

	// 通知渠道注册表：邮件 / 短信 / Webhook / 站内信四渠道实现在此注册，
	// SendDirect 才能真正派发（此前 registry 传 nil，任何渠道投递都空指针 panic——
	// 通知规则测试发送 / MONITOR_ALERT 台账链路一直不可用）。见 docs/notification_domain_design.md §3.1。
	notificationChannels := channel.NewRegistry()
	notificationChannels.Register(channel.NewEmailSender(notificationChannelRepo))
	notificationChannels.Register(channel.NewSmsSender(notificationChannelRepo))
	notificationChannels.Register(channel.NewWebhookSender(notificationChannelRepo))
	notificationChannels.Register(service.NewInternalMessageSender(internalMessageService))

	notificationService := service.NewNotificationService(ctx, notificationDeliveryRepo, notificationRuleRepo, notificationTemplateRepo, notificationChannels)
	notificationRuleService := service.NewNotificationRuleService(ctx, notificationRuleRepo, notificationChannelRepo, notificationService)
	notificationTemplateService := service.NewNotificationTemplateService(ctx, notificationTemplateRepo)
	notificationChannelService := service.NewNotificationChannelService(ctx, notificationChannelRepo, notificationService, nil)
	notificationPreferenceService := service.NewNotificationPreferenceService(ctx, notificationPreferenceRepo, internalMessageCategoryRepo)
	notificationService.RegisterTaskEnqueuer(taskService)

	// 监控告警规则服务（规则 CRUD + 指标评估 + 周期扫描）：
	// 周期配置与站内信出口随后注入（periodicStore 在 grpcServer 之后才建）。
	monitorAlertService := service.NewMonitorAlertService(ctx, data.NewMonitorAlertRuleRepo(ctx, entClient), entClient.Client(), redisClient)
	monitorAlertService.SetInternalMessages(internalMessageService, notificationService)

	// 回收站（软删行集中查询 / 恢复 / 彻底删除）
	recycleBinService := service.NewRecycleBinService(ctx, entClient.Client())

	oidcService := service.NewOidcService(ctx,
		applicationRepo, authCodeRepo, oauthConsentRepo,
		userRepo, userCredentialRepo, roleRepo, permissionRepo, mfaFactorRepo,
		redisClient, entClient,
		issuer, tokener)

	applicationService.SetOidcService(oidcService) // OIDC 集成调试器走真实协议链
	// 授权同意自助管理（我的授权应用；依赖 oidcService）
	consentService := service.NewConsentService(ctx, oidcService)
	// authenticationService 依赖 oidcService(会话管理面读会话域),故置于其后
	transactionalMailer := &service.TransactionMailer{TemplateRepo: notificationTemplateRepo}
	authenticationService := service.NewAuthenticationService(ctx, authenticator, userCredentialRepo, userRepo, roleRepo, mfaChallengeCache, trustedDeviceCache, loginLockoutCache, mfaFactorRepo, tenantRepo, permissionRepo, oidcService, verificationCodeCache, notificationChannelRepo, transactionalMailer)
	authenticationService.SetLoginRiskCache(loginRiskCache)
	// 风控判定事件落表（管理面「风控事件」回溯;fail-open,写失败不阻断登录）。
	authenticationService.SetRiskEventRepo(data.NewRiskEventRepo(ctx, entClient))
	authenticationService.SetHookDeliveryRepo(hookDeliveryRepo)
	// WebAuthn 未配置时返回 (nil, nil)：MfaService 对 nil 守卫并回明确错误，
	// 不因缺这段配置挡住整个服务启动
	webauthnService, waErr := service.NewWebauthnService(ctx, mfaChallengeCache, webauthnCredRepo, userRepo, webauthnConfig(authenticatorOption))
	if waErr != nil {
		ctx.NewLoggerHelper("app/wiring").Warnf("init webauthn service failed, passkey disabled: %s", waErr.Error())
	} else {
		authenticationService.SetWebauthnService(webauthnService) // Passkey 优先登录
	}
	// 登录人机校验（authenticator.yaml captcha 段；enabled=false/无段时校验器
	// 恒通过，登录链零开销）。
	authenticationService.SetMfaEnforcement(mfaenforcement.NewCache(mfaenforcement.DefaultConfigPath()))
	captchaStore := captcha.NewConfigStore(captcha.DefaultConfigPath())
	authenticationService.SetCaptchaVerifier(captcha.NewVerifier(captchaStore.Load, ctx.GetLogger()))
	// MFA 挑战限流器：错码计入账号+IP 双维度锁定（审计修复——此前传 nil,
	// 已获 operation_id 的攻击者可对 6 位 TOTP 在线无限试错）。
	mfaRateLimiter := &service.MfaRateLimiter{
		Cache:  loginLockoutCache,
		Policy: authenticator.LockoutPolicy,
	}
	mfaService := service.NewMfaService(ctx, mfaFactorRepo, mfaChallengeCache, authenticator, mfaRateLimiter, userRepo, oidcService, backupCodeRepo, webauthnService, webauthnCredRepo, notificationChannelRepo, verificationCodeCache, userCredentialRepo)
	federationService := service.NewFederationService(identityProviderRepo, userIdentityRepo, federationStateCache, userRepo, roleRepo, authenticationService, authenticatorOption.GetFederation(), ctx.NewLoggerHelper("federation/service").Logger())
	// B2B 组织感知（登录页身份源过滤）
	federationService.SetB2BDeps(tenantRepo, orgUnitRepo)
	scimProvisionTargetRepo := data.NewScimProvisionTargetRepo(ctx, entClient)
	scimService := service.NewScimService(scimTokenRepo, scimExternalIDRepo, userRepo, orgUnitRepo, userOrgUnitRepo, scimProvisionTargetRepo, ctx.NewLoggerHelper("scim/service").Logger())
	// 内置 LDAP/AD 连接器：注册进 directory 接缝，使 ListDirectoryConnectors 可见、
	// 且按名称解析（connector="ldap"）的同步可用；企业版可追加自定义连接器覆盖。
	directory.Register(&directory.LDAPConnector{})
	directorySyncService := service.NewDirectorySyncService(identityProviderRepo, userIdentityRepo, userRepo, orgUnitRepo, roleRepo, ctx.NewLoggerHelper("directory-sync/service").Logger())
	// 目录同步增upports:增量水位（Redis）与结果落操作审计（P20 补强）。
	directorySyncService.SetWatermarkCache(data.NewDirectoryWatermarkCache(ctx, redisClient))
	directorySyncService.SetAuditRepo(data.NewOperationAuditLogRepo(ctx, entClient))

	authenticationService.SetHookHandler(hookHandler)
	// 风控告警（RISK_ALERT）经通知规则路由的渠道派发；未配通知规则时静默跳过。
	authenticationService.SetNotifier(notificationService)
	// JIT 特权激活「即将到期」提醒（PRIVILEGE_EXPIRING，显式走 EMAIL 投递给本人）。
	privilegeElevationService.SetUserRepo(userRepo)
	privilegeElevationService.SetNotifier(notificationService)
	// admin 侧改密后的全端下线依赖（审计#3-3:改密即吊销会话与平台令牌）。
	userService.SetPasswordChangeLogoutDeps(oidcService, authenticator)

	// ── register:service ── 新模块服务在此行后注册(make register 工具锚点,勿删)

	// 租户配置导出 / 导入（realm 快照；导入 upsert 走调用方审计链）
	tenantConfigService := service.NewTenantConfigService(ctx, tenantRepo, orgUnitRepo, positionRepo,
		roleRepo, rolePermissionRepo, permissionRepo, applicationRepo, identityProviderRepo)

	// ═══════════════════════ 四、传输层(internal/server) ═══════════════════════

	grpcMiddlewares := server.NewGrpcMiddleware(ctx)

	apiTokenRepo := data.NewApiTokenRepo(ctx, entClient)
	authenticationService.SetApiTokenRepo(apiTokenRepo)
	apiTokenService := service.NewApiTokenService(ctx, apiTokenRepo)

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
		tenantConfigService,
		userService,
		roleService,
		positionService,
		orgUnitService,
		menuService,
		apiService,
		apiTokenService,
		permissionService,
		permissionGroupService,
		permissionAuditLogService,
		policyEvaluationLogService,
		permissionPolicyService,
		relationTupleService,
		dynamicGroupService,
		privilegeElevationService,
		loginAuditLogService,
		apiAuditLogService,
		operationAuditLogService,
		dataAccessAuditLogService,
		monitorAlertService,
		recycleBinService,
		consentService,
		// register:grpc-arg ── 新模块服务实参在此行后追加(make register 工具锚点,勿删)
	)
	// token.issued 事件钩子（旁路派发；模板化 claims 不经钩子）
	oidcService.SetHookHandler(hookHandler)
	if err != nil {
		rollback()
		return nil, nil, err
	}

	// 周期任务配置：cron / 开关落在 authenticator.periodic 段，管理面可读可停。
	periodicStore := task.NewPeriodicConfigStore(authenticatorConfigPath(ctx))

	// 密码策略（configs/authenticator.yaml 的 password_policy 段）：
	// 数据层密码写入咽喉点每次现读现校验，管理台保存后立即生效。
	passwordpolicy.SetStore(passwordpolicy.NewConfigStore(authenticatorConfigPath(ctx)))
	networkpolicy.SetStore(networkpolicy.NewConfigStore(authenticatorConfigPath(ctx)))
	dynamicGroupService.SetPeriodicStore(periodicStore)
	privilegeElevationService.SetPeriodicStore(periodicStore)
	directorySyncService.SetPeriodicStore(periodicStore)
	monitorAlertService.SetPeriodicStore(periodicStore)

	asynqServer := server.NewAsynqServer(ctx, taskService, notificationService,
		dynamicGroupService, privilegeElevationService, directorySyncService, monitorAlertService, periodicStore)

	brandingService := service.NewBrandingService(ctx, tenantRepo)
	// B2B 组织级品牌覆盖（ResolveFor；nil 时跳过组织层）
	brandingService.SetOrgUnitRepo(orgUnitRepo)

	// 对外 SAML IdP：签名私钥复用 OIDC JWT 签名密钥（同一 PEM），证书未配置时
	// 从该私钥自签派生；应用行 saml_config_json 注册 SP。
	samlIdpService, samlIdpErr := service.NewSamlIdpService(
		ctx.NewLoggerHelper("saml-idp/core-service"),
		oidcService, applicationRepo, issuer, signingKeyPEM, nil)
	if samlIdpErr != nil {
		rollback()
		return nil, nil, samlIdpErr
	}
	samlIdpService.SetRedis(redisClient)
	protocolServer := server.NewProtocolServer(ctx, oidcService, brandingService, samlIdpService, federationService)

	// RADIUS 服务端（VPN/NAS PAP 接入；authenticator.yaml radius 段，默认关闭）。
	// 监听失败只记日志不阻断主服务（fail-open 启动）。
	if raw, ok := ctx.GetCustomConfig("Authenticator"); ok {
		if wrapper, ok2 := raw.(*authenticationV1.AuthenticatorOptionWrapper); ok2 && wrapper.GetAuthenticator() != nil {
			rc := wrapper.GetAuthenticator().GetRadius()
			if rc.GetEnabled() && rc.GetSecret() != "" {
				radiusSrv := server.NewRadiusServer(ctx.NewLoggerHelper("radius/core-service"), rc.GetSecret(), rc.GetListen(), func(vctx context.Context, username, password string) error {
					// RADIUS PAP 携带明文口令，不得走前端 AES 信封解密；协议面无操作者 viewer，须包系统 viewer。
					_, verr := userCredentialService.VerifyCredential(appViewer.NewSystemViewerContext(vctx), &authenticationV1.VerifyCredentialRequest{
						IdentityType: authenticationV1.UserCredential_USERNAME,
						Identifier:   username,
						Credential:   password,
						NeedDecrypt:  false,
					})
					return verr
				})
				go func() {
					if rerr := radiusSrv.Start(ctx.Context()); rerr != nil {
						ctx.NewLoggerHelper("radius/core-service").Warnf("radius server stopped: %v", rerr)
					}
				}()
			}

			// LDAP 服务端（存量系统目录接入；同段守卫形态）
			lc := wrapper.GetAuthenticator().GetLdap()
			if lc.GetEnabled() && lc.GetBaseDn() != "" {
				listen := lc.GetListen()
				if listen == "" {
					listen = ":1389"
				}
				ldapSrv := server.NewLdapServer(ctx.NewLoggerHelper("ldap/core-service"), listen, lc.GetBaseDn(),
					func(vctx context.Context, username, password string) error {
						// LDAP Simple Bind 携带明文口令，不得走前端 AES 信封解密；协议面无操作者 viewer，须包系统 viewer。
						_, verr := userCredentialService.VerifyCredential(appViewer.NewSystemViewerContext(vctx), &authenticationV1.VerifyCredentialRequest{
							IdentityType: authenticationV1.UserCredential_USERNAME,
							Identifier:   username,
							Credential:   password,
							NeedDecrypt:  false,
						})
						return verr
					},
					func() []server.LdapUser {
						users, lerr := userService.List(appViewer.NewSystemViewerContext(ctx.Context()), &paginationV1.PagingRequest{NoPaging: trans.Ptr(true)})
						if lerr != nil {
							return nil
						}
						out := make([]server.LdapUser, 0, len(users.GetItems()))
						for _, u := range users.GetItems() {
							if u.GetStatus() != identityV1.User_NORMAL {
								continue
							}
							out = append(out, server.LdapUser{
								Username:    u.GetUsername(),
								DisplayName: u.GetRealname(),
								Email:       u.GetEmail(),
							})
						}
						return out
					})
				go func() {
					if lerr := ldapSrv.Start(ctx.Context()); lerr != nil {
						ctx.NewLoggerHelper("ldap/core-service").Warnf("ldap server stopped: %v", lerr)
					}
				}()
			}
		}
	}

	// 健康/指标端点（/healthz /readyz /metrics）：挂在协议端口的手写路由上，
	// 不依赖认证，供 K8s 探针与 Prometheus 抓取。
	healthChecker := server.NewHealthChecker(entClient, redisClient)
	healthChecker.Hooks = func() server.HookMetrics {
		m := hookHandler.Metrics()
		return server.HookMetrics{
			Actions:    m.Actions,
			Dispatched: m.Dispatched,
			Succeeded:  m.Succeeded,
			Failed:     m.Failed,
		}
	}
	server.RegisterHealthRoutes(protocolServer, healthChecker)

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

// buildHookHandler 按 configs/authenticator.yaml 的 hooks 段构建事件钩子分发器。
//
// fail-open：配置解析失败时记录警告并返回空注册表（不注册任何钩子），
// 保证钩子配置问题不会导致服务起不来。
func buildHookHandler(ctx *bootstrap.Context) *hook.Handler {
	logger := ctx.NewLoggerHelper("hook/wiring")

	configs, enabled := hookConfigsFromOption(ctx)

	registry, err := hook.BuildRegistry(configs)
	if err != nil {
		logger.Warnf("build hook registry failed, hooks disabled: %s", err.Error())
		return hook.NewHandler(hook.NewRegistry(), 10*time.Second)
	}
	registry.SetEnabled(enabled)

	if len(configs) > 0 {
		logger.Infof("registered %d event hook(s), enabled=%v", len(configs), enabled)
	}

	return hook.NewHandler(registry, 10*time.Second)
}

// hookConfigsFromOption 从认证配置的 hooks 段读出钩子配置列表。
// 未配置或解析失败返回 nil（等同不注册任何钩子）。
func hookConfigsFromOption(ctx *bootstrap.Context) ([]hook.HookConfig, bool) {
	raw, ok := ctx.GetCustomConfig("Authenticator")
	if !ok {
		return nil, true
	}
	wrapper, ok := raw.(*authenticationV1.AuthenticatorOptionWrapper)
	if !ok || wrapper.GetAuthenticator() == nil {
		return nil, true
	}
	hooks := wrapper.GetAuthenticator().GetHooks()
	if hooks == nil {
		return nil, true
	}
	if hooks.GetHooksJson() == "" {
		return nil, hooks.GetEnabled()
	}
	configs, err := hook.LoadConfigs(hooks.GetHooksJson())
	if err != nil {
		ctx.NewLoggerHelper("hook/wiring").Warnf("load hook config failed, hooks disabled: %s", err.Error())
		return nil, hooks.GetEnabled()
	}
	return configs, hooks.GetEnabled()
}

// authenticatorConfigPath 从启动参数定位 configs/authenticator.yaml
// （-c/--conf 指定目录，缺省 ../../configs）；文件不存在返回空串。
// 与 admin 侧同名函数同构（读同一份文件，供 hook/risk/periodic 的配置存储定位）。
func authenticatorConfigPath(_ *bootstrap.Context) string {
	dir := ""
	for i, arg := range os.Args[1:] {
		switch {
		case arg == "-c" || arg == "--conf":
			if i+2 < len(os.Args) {
				dir = os.Args[i+2]
			}
		case strings.HasPrefix(arg, "-c="):
			dir = strings.TrimPrefix(arg, "-c=")
		case strings.HasPrefix(arg, "--conf="):
			dir = strings.TrimPrefix(arg, "--conf=")
		}
	}
	if dir == "" {
		dir = "../../configs"
	}
	path := filepath.Join(dir, "authenticator.yaml")
	if _, err := os.Stat(path); err != nil {
		return ""
	}
	return path
}
