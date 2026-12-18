package app

import (
	"os"

	"github.com/go-kratos/kratos/v2"
	appCrypto "github.com/tx7do/go-utils/crypto"
	"github.com/tx7do/kratos-bootstrap/bootstrap"
	"go-wind-iam/app/admin/service/internal/data"
	"go-wind-iam/app/admin/service/internal/server"
	"go-wind-iam/app/admin/service/internal/service"
	"go-wind-iam/pkg/authorizer"
	"go-wind-iam/pkg/middleware/auth"
)

// initApp 手写装配整个应用,是本服务的依赖注入点(替代原 google/wire 生成)。
// initApp assembles the whole application by hand — the dependency injection point.
//
// 装配严格单向分层,自上而下的阅读顺序即依赖方向:
// The wiring is strictly layered; reading top-down follows the dependency direction:
//
//	基础设施 → 服务客户端(data) → 服务层(service) → 传输层(server)
//
// 本服务是 BFF 网关:不直连数据库,仓储层由对 core-service 的 gRPC 服务客户端替代。
// 约定 / Conventions:
//   - 新增模块:先加服务客户端行,再加服务构造行,并传给 NewRestServer;漏接由编译器在调用处报错。
//     To add a module: append a service-client line, then a service constructor, then pass it to
//     NewRestServer; a missing connection is a compile error at the call site.
//   - 持有 cleanup 的资源创建成功后立即注册进 cleanups;任何一步失败,rollback 逆序执行已注册
//     的清理(shutdown 与中途失败共用同一条 LIFO 路径)。
//     Resources owning a cleanup register it immediately; rollback runs them LIFO both on
//     mid-way failure and on shutdown.
//   - 本文件只做构造与传参,不写业务逻辑。
//     Construction and parameter passing only; no business logic in this file.
func initApp(ctx *bootstrap.Context) (*kratos.App, func(), error) {
	// cleanup 注册表:本服务无持有 cleanup 的资源,rollback 为空实现,保持各服务同构的返回签名。
	// No cleanup-owning resources in this service; rollback is a no-op kept for
	// signature parity across the wiring files.
	var cleanups []func()
	rollback := func() {
		for i := len(cleanups) - 1; i >= 0; i-- {
			cleanups[i]()
		}
	}

	// ═══════════════════════ 一、基础设施 ═══════════════════════

	// 全局凭据加密器（AES-256-GCM）：SMTP 密码等凭据类字段落库加密的总开关。
	// key 从 ENCRYPTION_KEY 环境变量读取；未配置时降级明文并告警（生产必须配置）。
	if encKey := os.Getenv("ENCRYPTION_KEY"); encKey != "" {
		if err := appCrypto.InitGlobalEncryptor(encKey, true); err != nil {
			rollback()
			return nil, nil, err
		}
	} else {
		ctx.NewLoggerHelper("crypto/wiring").Warnf(
			"ENCRYPTION_KEY not set: credential encryption DISABLED (secrets stored in plaintext)")
	}

	discovery := data.NewDiscovery(ctx)
	authenticationServiceClient := data.NewAuthenticationServiceClient(ctx, discovery)
	clientType := data.NewClientType()
	accessTokenChecker := auth.NewTokenChecker(ctx, authenticationServiceClient, clientType)
	sseServer := server.NewSseServer(ctx)

	// 授权引擎:按 authz.type 装载 OPA/Casbin,策略(角色→端点快照)来自 core。
	// 引擎在角色/权限变更后由 RoleService.ResetPolicies 热更新;配置缺失时
	// cfg 为 nil,引擎不初始化(authz 中间件对 nil 引擎直接放行链外)。
	var authorizerCfg *authorizer.EngineConfig
	if bootstrapConf := ctx.GetConfig(); bootstrapConf != nil && bootstrapConf.Authz != nil {
		authorizerCfg = &authorizer.EngineConfig{Type: bootstrapConf.Authz.GetType()}
	}

	// ═══════════════════════ 二、服务客户端(internal/data) ═══════════════════════

	apiAuditLogServiceClient := data.NewApiAuditLogServiceClient(ctx, discovery)
	applicationServiceClient := data.NewApplicationServiceClient(ctx, discovery)
	mfaServiceClient := data.NewMfaServiceClient(ctx, discovery)
	internalMessageServiceClient := data.NewInternalMessageServiceClient(ctx, discovery)
	internalMessageCategoryServiceClient := data.NewInternalMessageCategoryServiceClient(ctx, discovery)
	internalMessageRecipientServiceClient := data.NewInternalMessageRecipientServiceClient(ctx, discovery)
	notificationServiceClient := data.NewNotificationServiceClient(ctx, discovery)
	notificationRuleServiceClient := data.NewNotificationRuleServiceClient(ctx, discovery)
	notificationTemplateServiceClient := data.NewNotificationTemplateServiceClient(ctx, discovery)
	notificationPreferenceServiceClient := data.NewNotificationPreferenceServiceClient(ctx, discovery)
	notificationChannelServiceClient := data.NewNotificationChannelServiceClient(ctx, discovery)
	loginAuditLogServiceClient := data.NewLoginAuditLogServiceClient(ctx, discovery)
	userServiceClient := data.NewUserServiceClient(ctx, discovery)
	tenantServiceClient := data.NewTenantServiceClient(ctx, discovery)
	orgUnitServiceClient := data.NewOrgUnitServiceClient(ctx, discovery)
	positionServiceClient := data.NewPositionServiceClient(ctx, discovery)
	roleServiceClient := data.NewRoleServiceClient(ctx, discovery)
	userCredentialServiceClient := data.NewUserCredentialServiceClient(ctx, discovery)
	menuServiceClient := data.NewMenuServiceClient(ctx, discovery)
	apiServiceClient := data.NewApiServiceClient(ctx, discovery)
	permissionServiceClient := data.NewPermissionServiceClient(ctx, discovery)
	permissionGroupServiceClient := data.NewPermissionGroupServiceClient(ctx, discovery)
	taskServiceClient := data.NewTaskServiceClient(ctx, discovery)
	loginPolicyServiceClient := data.NewLoginPolicyServiceClient(ctx, discovery)
	dictTypeServiceClient := data.NewDictTypeServiceClient(ctx, discovery)
	dictEntryServiceClient := data.NewDictEntryServiceClient(ctx, discovery)
	languageServiceClient := data.NewLanguageServiceClient(ctx, discovery)
	dataAccessAuditLogServiceClient := data.NewDataAccessAuditLogServiceClient(ctx, discovery)
	policyEvaluationLogServiceClient := data.NewPolicyEvaluationLogServiceClient(ctx, discovery)
	operationAuditLogServiceClient := data.NewOperationAuditLogServiceClient(ctx, discovery)
	permissionAuditLogServiceClient := data.NewPermissionAuditLogServiceClient(ctx, discovery)
	federationServiceClient := data.NewFederationServiceClient(ctx, discovery)
	scimServiceClient := data.NewScimServiceClient(ctx, discovery)
	directorySyncServiceClient := data.NewDirectorySyncServiceClient(ctx, discovery)

	// ── register:client ── 新模块服务客户端在此行后注册(make register 工具锚点,勿删)

	// 授权引擎构造(策略装载延后:见服务层末尾的位置约束注释)。
	authorizerProvider := data.NewAuthorizerProvider(ctx, roleServiceClient)
	authorizerEngine := authorizer.NewAuthorizer(ctx.Context(), ctx.GetLogger(), authorizerCfg, authorizerProvider)

	// ═══════════════════════ 三、服务层(internal/service) ═══════════════════════

	userService := service.NewUserService(ctx, userServiceClient, tenantServiceClient, orgUnitServiceClient, positionServiceClient, roleServiceClient, userCredentialServiceClient)
	userProfileService := service.NewUserProfileService(ctx, userServiceClient, tenantServiceClient, orgUnitServiceClient, positionServiceClient, roleServiceClient, userCredentialServiceClient, authenticationServiceClient)
	roleService := service.NewRoleService(ctx, authorizerEngine, roleServiceClient, tenantServiceClient)
	tenantService := service.NewTenantService(ctx, userServiceClient, userCredentialServiceClient, tenantServiceClient, roleServiceClient)
	orgUnitService := service.NewOrgUnitService(ctx, orgUnitServiceClient, userServiceClient)
	positionService := service.NewPositionService(ctx, positionServiceClient, orgUnitServiceClient)
	menuService := service.NewMenuService(ctx, menuServiceClient)
	apiService := service.NewApiService(ctx, apiServiceClient)
	permissionGroupService := service.NewPermissionGroupService(ctx, permissionServiceClient, permissionGroupServiceClient)
	permissionService := service.NewPermissionService(ctx, permissionServiceClient, permissionGroupServiceClient, roleServiceClient, apiServiceClient, menuServiceClient)
	adminPortalService := service.NewRouterService(ctx, menuServiceClient, permissionServiceClient, roleServiceClient, userServiceClient)
	taskService := service.NewTaskService(ctx, taskServiceClient)
	authenticationService := service.NewAuthenticationService(ctx, authenticationServiceClient, userServiceClient)
	sessionService := service.NewSessionService(ctx, authenticationServiceClient)
	loginPolicyService := service.NewLoginPolicyService(ctx, loginPolicyServiceClient)
	dictTypeService := service.NewDictTypeService(ctx, dictTypeServiceClient)
	dictEntryService := service.NewDictEntryService(ctx, dictEntryServiceClient)
	languageService := service.NewLanguageService(ctx, languageServiceClient)
	apiAuditLogService := service.NewApiAuditLogService(ctx, apiAuditLogServiceClient, apiServiceClient)
	dataAccessAuditLogService := service.NewDataAccessAuditLogService(ctx, dataAccessAuditLogServiceClient)
	loginAuditLogService := service.NewLoginAuditLogService(ctx, loginAuditLogServiceClient)
	policyEvaluationLogService := service.NewPolicyEvaluationLogService(ctx, policyEvaluationLogServiceClient)
	operationAuditLogService := service.NewOperationAuditLogService(ctx, operationAuditLogServiceClient)
	permissionAuditLogService := service.NewPermissionAuditLogService(ctx, permissionAuditLogServiceClient)
	applicationService := service.NewApplicationService(ctx, applicationServiceClient)
	mfaBffService := service.NewMfaService(ctx, mfaServiceClient)
	internalMessageService := service.NewInternalMessageService(ctx, internalMessageServiceClient, internalMessageCategoryServiceClient, internalMessageRecipientServiceClient, authenticationServiceClient, userServiceClient, sseServer)
	internalMessageCategoryService := service.NewInternalMessageCategoryService(ctx, internalMessageCategoryServiceClient)
	internalMessageRecipientService := service.NewInternalMessageRecipientService(ctx, internalMessageServiceClient, internalMessageRecipientServiceClient)
	notificationBffService := service.NewNotificationService(ctx, notificationServiceClient)
	notificationRuleBffService := service.NewNotificationRuleService(ctx, notificationRuleServiceClient)
	notificationTemplateBffService := service.NewNotificationTemplateService(ctx, notificationTemplateServiceClient)
	notificationPreferenceBffService := service.NewNotificationPreferenceService(ctx, notificationPreferenceServiceClient)
	notificationChannelBffService := service.NewNotificationChannelService(ctx, notificationChannelServiceClient)
	federationBffService := service.NewFederationService(ctx, federationServiceClient)
	scimBffService := service.NewScimService(ctx, scimServiceClient)
	directorySyncBffService := service.NewDirectorySyncService(ctx, directorySyncServiceClient)

	// 策略装载(位置约束):必须晚于 apiService 构造——apiService.init 启动期
	// 同步 sys_apis(空库首次),core 侧随之收敛模板权限端点绑定;此时装载才能
	// 拿到完整快照,否则 fresh 部署首轮策略为空、全端点 403。此后由 RoleService
	// 在角色变更后热更新。
	if err := authorizerEngine.ResetPolicies(ctx.Context()); err != nil {
		ctx.NewLoggerHelper("authorizer/wiring").Warnf("initial policy load failed: %v", err)
	}

	// ── register:service ── 新模块服务在此行后注册(make register 工具锚点,勿删)

	// ═══════════════════════ 四、传输层(internal/server) ═══════════════════════

	restMiddlewares := server.NewRestMiddleware(ctx, accessTokenChecker, authorizerEngine.Engine(), apiAuditLogServiceClient, loginAuditLogServiceClient)

	httpServer := server.NewRestServer(ctx, restMiddlewares,
		accessTokenChecker,
		userService,
		userProfileService,
		roleService,
		tenantService,
		orgUnitService,
		positionService,
		menuService,
		apiService,
		permissionGroupService,
		permissionService,
		adminPortalService,
		taskService,
		authenticationService,
		loginPolicyService,
		sessionService,
		federationBffService,
		scimBffService,
		directorySyncBffService,
		dictTypeService,
		dictEntryService,
		languageService,
		apiAuditLogService,
		dataAccessAuditLogService,
		loginAuditLogService,
		policyEvaluationLogService,
		operationAuditLogService,
		permissionAuditLogService,
		applicationService,
		mfaBffService,
		internalMessageService,
		internalMessageCategoryService,
		internalMessageRecipientService,
		notificationBffService,
		notificationRuleBffService,
		notificationTemplateBffService,
		notificationPreferenceBffService,
		notificationChannelBffService,
		// register:rest-arg ── 新模块服务实参在此行后追加(make register 工具锚点,勿删)
	)

	return newApp(ctx, httpServer, sseServer), rollback, nil
}
