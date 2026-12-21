package app

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/go-kratos/kratos/v2"
	appCrypto "github.com/tx7do/go-utils/crypto"
	"github.com/tx7do/kratos-bootstrap/bootstrap"
	adminV1 "go-wind-iam/api/gen/go/admin/service/v1"
	authenticationV1 "go-wind-iam/api/gen/go/authentication/service/v1"

	"go-wind-iam/app/admin/service/internal/data"
	"go-wind-iam/app/admin/service/internal/server"
	"go-wind-iam/app/admin/service/internal/service"
	"go-wind-iam/pkg/authorizer"
	"go-wind-iam/pkg/captcha"
	"go-wind-iam/pkg/hook"
	"go-wind-iam/pkg/middleware/auth"
	"go-wind-iam/pkg/passwordpolicy"
	"go-wind-iam/pkg/risk"
	"go-wind-iam/pkg/siemforwarder"
	"go-wind-iam/pkg/task"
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

	// Redis 客户端（admin BFF 侧：成员邀请等短生命周期事实）
	redisClient, cleanupRedis, err := data.NewRedisClient(ctx)
	if err != nil {
		rollback()
		return nil, nil, err
	}
	cleanups = append(cleanups, cleanupRedis)

	invitationCache := data.NewInvitationCache(ctx, redisClient)

	// 事件钩子（Hook / Action 扩展点）：admin BFF 侧做「可观测 + 配置管理」，
	// 实际派发在 core-service（app/core/service/app/wiring.go）。
	// 配置来源：configs/authenticator.yaml 的 hooks 段（hooks_json）。
	hookHandler := buildHookHandler(ctx)
	hookStore := hook.NewConfigStore(authenticatorConfigPath(ctx))
	hookConfigs, hookEnabled, loadErr := hookStore.LoadWithEnabled()
	if loadErr != nil {
		ctx.NewLoggerHelper("hook/wiring").Warnf("load hook config file failed: %s", loadErr.Error())
	}
	if len(hookConfigs) == 0 {
		if fromOption, optEnabled := hookConfigsFromOption(ctx); len(fromOption) > 0 {
			hookConfigs = fromOption
			hookEnabled = optEnabled
		}
	}
	hookConfigMgr := hook.NewConfigManagerWithEnabled(hookConfigs, hookStore, hookEnabled)
	hookHandler.SetEnabled(hookEnabled)
	// 钩子运行时快照源（观测来自本进程 Handler;配置走 ConfigManager）。
	hookSource := &service.HookSource{
		Metrics: func() hook.Metrics { return hookHandler.Metrics() },
		Actions: func() []string {
			if reg := hookHandler.Registry(); reg != nil {
				return reg.Actions()
			}
			return nil
		},
		Stats: func() []hook.ActionStats {
			if reg := hookHandler.Registry(); reg != nil {
				return reg.ActionStats()
			}
			return nil
		},
		History: hookHandler.History,
		Enabled: func() bool {
			if reg := hookHandler.Registry(); reg != nil {
				return reg.Enabled()
			}
			return false
		},
	}
	hookSource.SetEnabled = func(enabled bool) {
		_ = hookConfigMgr.UpdateEnabled(enabled)
		hookHandler.SetEnabled(enabled)
	}
	hookSource.Configs = hookConfigMgr.List
	hookSource.CreateConfig = hookConfigMgr.Create
	hookSource.UpdateConfig = hookConfigMgr.Update
	hookSource.DeleteConfig = hookConfigMgr.Delete
	hookSource.Reload = func() error {
		return hookHandler.ReplaceConfigs(hookConfigMgr.List())
	}
	hookService := service.NewHookService(ctx, hookSource)

	// 风控策略（configs/authenticator.yaml 的 risk 段）：admin 侧读写配置并热更新
	// 本进程的评分型评估器；core-service 重启后读同一份 yaml。
	riskStore := risk.NewConfigStore(authenticatorConfigPath(ctx))
	riskPolicy, riskErr := riskStore.Load()
	if riskErr != nil {
		ctx.NewLoggerHelper("risk/wiring").Warnf("load risk policy failed: %s", riskErr.Error())
	}
	riskConfigMgr := risk.NewConfigManager(riskPolicy, riskStore, func(p risk.ScoringPolicy) {
		risk.ReloadScoringPolicy(p)
	})
	riskPolicyService := service.NewRiskPolicyService(ctx, &service.RiskPolicySource{
		Get:    riskConfigMgr.Get,
		Update: riskConfigMgr.Update,
	})

	// 密码策略（configs/authenticator.yaml 的 password_policy 段）：admin 读改 + core 现读现校验。
	passwordPolicyStore := passwordpolicy.NewConfigStore(authenticatorConfigPath(ctx))
	passwordPolicyService := service.NewPasswordPolicyService(ctx, &service.PasswordPolicySource{
		Load: passwordPolicyStore.Load,
		Save: passwordPolicyStore.Save,
	})

	// 周期任务（configs/authenticator.yaml 的 periodic 段）：admin 侧读清单与停/起；
	// enabled 由 core 的 handler 每次执行前现读现判，下一个 tick 生效。
	periodicStore := task.NewPeriodicConfigStore(authenticatorConfigPath(ctx))
	periodicTaskService := service.NewPeriodicTaskService(ctx, &service.PeriodicTaskSource{
		Load: periodicStore.Load,
		Save: periodicStore.Save,
	})

	discovery := data.NewDiscovery(ctx)
	authenticationServiceClient := data.NewAuthenticationServiceClient(ctx, discovery)
	clientType := data.NewClientType()
	accessTokenChecker := auth.NewTokenChecker(ctx, authenticationServiceClient, clientType)
	// at_ 前缀 Scoped API 令牌拦截：摘要命中注入机器载体（其余走 JWT 链）
	accessTokenChecker = service.WrapTokenCheckerWithApiToken(accessTokenChecker,
		func(ctx context.Context, token string) (*authenticationV1.UserTokenPayload, bool) {
			resp, err := authenticationServiceClient.ValidateApiToken(ctx, &authenticationV1.ValidateApiTokenRequest{Token: token})
			if err != nil || resp == nil || !resp.GetValid() {
				return nil, false
			}
			return resp.GetPayload(), true
		})
	sseServer := server.NewSseServer(ctx)

	// 钩子派发记录（持久化事实在 core 的 sys_hook_deliveries,经 gRPC 拉取;
	// 记录本身已是 proto,直接透传给契约类型）。
	hookSource.Deliveries = func(ctx context.Context, eventType string, page, pageSize int32) (int64, []*adminV1.HookDeliveryItem, error) {
		resp, err := authenticationServiceClient.ListHookDeliveries(ctx, &authenticationV1.ListHookDeliveriesRequest{
			EventType: eventType,
			Page:      page,
			PageSize:  pageSize,
		})
		if err != nil {
			return 0, nil, err
		}
		// core 契约类型 → admin 契约类型（层间解耦,显式映射）。
		items := make([]*adminV1.HookDeliveryItem, 0, len(resp.GetItems()))
		for _, it := range resp.GetItems() {
			items = append(items, &adminV1.HookDeliveryItem{
				Id:         it.GetId(),
				EventType:  it.GetEventType(),
				Action:     it.GetAction(),
				TenantId:   it.GetTenantId(),
				ActorId:    it.GetActorId(),
				SubjectId:  it.GetSubjectId(),
				Success:    it.GetSuccess(),
				Error:      it.GetError(),
				DurationMs: it.GetDurationMs(),
				CreatedAt:  it.GetCreatedAt(),
			})
		}
		return resp.GetTotal(), items, nil
	}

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
	permissionPolicyServiceClient := data.NewPermissionPolicyServiceClient(ctx, discovery)
	relationTupleServiceClient := data.NewRelationTupleServiceClient(ctx, discovery)
	dynamicGroupServiceClient := data.NewDynamicGroupServiceClient(ctx, discovery)
	privilegeElevationServiceClient := data.NewPrivilegeElevationServiceClient(ctx, discovery)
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
	userProfileService := service.NewUserProfileService(ctx, userServiceClient, tenantServiceClient, orgUnitServiceClient, positionServiceClient, roleServiceClient, userCredentialServiceClient, authenticationServiceClient, data.NewConsentServiceClient(ctx, discovery))
	roleService := service.NewRoleService(ctx, authorizerEngine, roleServiceClient, tenantServiceClient)
	apiTokenServiceClient := data.NewApiTokenServiceClient(ctx, discovery)
	apiTokenService := service.NewApiTokenService(ctx, apiTokenServiceClient)
	tenantService := service.NewTenantService(ctx, userServiceClient, userCredentialServiceClient, tenantServiceClient, roleServiceClient, orgUnitServiceClient)
	tenantConfigService := service.NewTenantConfigService(ctx, data.NewTenantConfigServiceClient(ctx, discovery))
	tenantService.SetCaptchaCfgFn(captcha.NewConfigStore(authenticatorConfigPath(ctx)).Load) // 登录页 captcha 配置下发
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
	riskEventService := service.NewRiskEventService(ctx, authenticationServiceClient)
	// 监控告警规则 BFF（平台管理员）：代理 core 的 MonitorAlertRuleService。
	monitorAlertRuleService := service.NewMonitorAlertRuleService(ctx, data.NewMonitorAlertServiceClient(ctx, discovery))
	// 回收站 BFF（平台管理员）：代理 core 的 RecycleBinService。
	recycleBinService := service.NewRecycleBinService(ctx, data.NewRecycleBinServiceClient(ctx, discovery))
	loginPolicyService := service.NewLoginPolicyService(ctx, loginPolicyServiceClient)
	dictTypeService := service.NewDictTypeService(ctx, dictTypeServiceClient)
	dictEntryService := service.NewDictEntryService(ctx, dictEntryServiceClient)
	languageService := service.NewLanguageService(ctx, languageServiceClient)
	apiAuditLogService := service.NewApiAuditLogService(ctx, apiAuditLogServiceClient, apiServiceClient)
	dataAccessAuditLogService := service.NewDataAccessAuditLogService(ctx, dataAccessAuditLogServiceClient)
	loginAuditLogService := service.NewLoginAuditLogService(ctx, loginAuditLogServiceClient)
	policyEvaluationLogService := service.NewPolicyEvaluationLogService(ctx, policyEvaluationLogServiceClient)
	permissionPolicyService := service.NewPermissionPolicyService(ctx, permissionPolicyServiceClient, roleService)
	relationTupleService := service.NewRelationTupleService(ctx, relationTupleServiceClient, roleService)
	dynamicGroupService := service.NewDynamicGroupService(ctx, dynamicGroupServiceClient, roleService)
	privilegeElevationService := service.NewPrivilegeElevationService(ctx, privilegeElevationServiceClient, roleService)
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
	invitationBffService := service.NewInvitationService(ctx, invitationCache, userServiceClient, tenantServiceClient, authenticationServiceClient)

	// 策略装载(位置约束):必须晚于 apiService 构造——apiService.init 启动期
	// 同步 sys_apis(空库首次),core 侧随之收敛模板权限端点绑定;此时装载才能
	// 拿到完整快照,否则 fresh 部署首轮策略为空、全端点 403。此后由 RoleService
	// 在角色变更后热更新。
	if err := authorizerEngine.ResetPolicies(ctx.Context()); err != nil {
		ctx.NewLoggerHelper("authorizer/wiring").Warnf("initial policy load failed: %v", err)
	}

	// 启动竞态自愈（实测场景）：core 的 syncSystemPermissionBindings 与 admin 的
	// ResetPolicies 并发执行——admin 可能加载到「权限-API 重绑完成前」的旧快照，
	// 且该快照会一直用到下次重启。这里延迟复核一次：绑定集已收敛时快照即被
	// 修正；幂等（ResetPolicies 就是全量重建），失败仅记日志。
	go func() {
		time.Sleep(5 * time.Second)
		cctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := authorizerEngine.ResetPolicies(cctx); err != nil {
			ctx.NewLoggerHelper("authorizer/wiring").Warnf("deferred policy reload failed: %v", err)
		} else {
			ctx.NewLoggerHelper("authorizer/wiring").Info("deferred policy reload ok (startup race self-heal)")
		}
	}()

	// ── register:service ── 新模块服务在此行后注册(make register 工具锚点,勿删)

	// ═══════════════════════ 四、传输层(internal/server) ═══════════════════════

	// SIEM 审计外发（authenticator.yaml 的 siem 段；endpoint 空=关闭，Forwarder 为
	// nil 由钩子 nil-safe 跳过）。worker 为进程级常驻 goroutine——不能在 wiring
	// 返回时 defer Stop（wiring 构建完依赖图即返回，Stop 会停掉全部 worker）。
	siemCfg := siemforwarder.NewConfigStore(authenticatorConfigPath(ctx)).Load()
	ctx.NewLoggerHelper("siem/wiring").Infof("siem forwarder load: endpoint=%q path=%s", siemCfg.Endpoint, authenticatorConfigPath(ctx))
	siemForwarder := siemforwarder.New(siemCfg, ctx.GetLogger())
	siemForwarder.Start()

	// at_ 令牌的 scope 判定包装：请求 path 命中 scope 集合即放行（scope 条目
	// 支持 /* 前缀与 * 通配）；非 at_ 请求透传原引擎。
	authzWithApiToken := service.NewApiTokenScopeAuthorizer(authorizerEngine.Engine(),
		func(ctx context.Context, token string) ([]string, bool) {
			resp, err := authenticationServiceClient.ValidateApiToken(ctx, &authenticationV1.ValidateApiTokenRequest{Token: token})
			if err != nil || resp == nil || !resp.GetValid() {
				return nil, false
			}
			return resp.GetScopes(), true
		})
	restMiddlewares := server.NewRestMiddleware(ctx, accessTokenChecker, authzWithApiToken, apiAuditLogServiceClient, loginAuditLogServiceClient, siemForwarder, redisClient)

	httpServer := server.NewRestServer(ctx, restMiddlewares,
		accessTokenChecker,
		userService,
		apiTokenService,
		userProfileService,
		roleService,
		tenantService,
		tenantConfigService,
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
		invitationBffService,
		dictTypeService,
		dictEntryService,
		languageService,
		apiAuditLogService,
		dataAccessAuditLogService,
		loginAuditLogService,
		policyEvaluationLogService,
		riskEventService,
		permissionPolicyService,
		relationTupleService,
		dynamicGroupService,
		privilegeElevationService,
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
		hookService,

		riskPolicyService,
		periodicTaskService,
		passwordPolicyService,
		monitorAlertRuleService,
		recycleBinService,
		// register:rest-arg ── 新模块服务实参在此行后追加(make register 工具锚点,勿删)
	)

	return newApp(ctx, httpServer, sseServer), rollback, nil
}

// buildHookHandler 按 configs/authenticator.yaml 的 hooks 段构建事件钩子分发器
// （admin 侧只读快照源）。
//
// fail-open：配置解析失败时记录警告并返回空注册表，保证钩子配置问题不会导致服务起不来。
func buildHookHandler(ctx *bootstrap.Context) *hook.Handler {
	logger := ctx.NewLoggerHelper("hook/wiring")

	configs, enabled := hookConfigsFromOption(ctx)

	registry, err := hook.BuildRegistry(configs)
	if err != nil {
		logger.Warnf("build hook registry failed, hooks disabled: %s", err.Error())
		return hook.NewHandler(hook.NewRegistry(), 10*time.Second)
	}

	if len(configs) > 0 {
		logger.Infof("registered %d event hook(s), enabled=%v", len(configs), enabled)
	}

	h := hook.NewHandler(registry, 10*time.Second)
	h.SetEnabled(enabled)
	return h
}

// authenticatorConfigPath 返回 configs/authenticator.yaml 的路径。
//
// 依据进程启动参数里的 -c / --conf 定位配置目录；未显式指定时按
// kratos-bootstrap 的默认值（../../configs，相对服务目录）推断。
// admin 自身 configs 目录没有 authenticator.yaml（该文件归 core 所有），
// 此时沿 cwd 与可执行文件目录逐级向上找 backend 根下的
// app/core/service/configs/authenticator.yaml——保证 risk/hook/periodic/
// password-policy 等配置段管理台可写（否则退化内存态，保存静默丢失）。
// 找不到时返回空串（ConfigStore 退化为内存态，不落盘）。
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
	if dir != "" {
		path := filepath.Join(dir, "authenticator.yaml")
		if _, err := os.Stat(path); err == nil {
			return path
		}
	}
	return locateRepoFile(filepath.Join("app", "core", "service", "configs", "authenticator.yaml"))
}

// locateRepoFile 从 cwd 与可执行文件目录起逐级向上找 rel 的第一个存在者。
func locateRepoFile(rel string) string {
	starts := []string{}
	if wd, err := os.Getwd(); err == nil {
		starts = append(starts, wd)
	}
	if exe, err := os.Executable(); err == nil {
		starts = append(starts, filepath.Dir(exe))
	}
	for _, start := range starts {
		for dir := start; ; dir = filepath.Dir(dir) {
			cand := filepath.Join(dir, rel)
			if _, err := os.Stat(cand); err == nil {
				return cand
			}
			if parent := filepath.Dir(dir); parent == dir {
				break
			}
		}
	}
	return ""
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
