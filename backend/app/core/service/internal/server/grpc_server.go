package server

import (
	"github.com/go-kratos/kratos/v2/middleware"
	"github.com/go-kratos/kratos/v2/middleware/logging"
	mmetadata "github.com/go-kratos/kratos/v2/middleware/metadata"
	"github.com/go-kratos/kratos/v2/middleware/recovery"
	"github.com/go-kratos/kratos/v2/transport/grpc"

	"github.com/tx7do/kratos-bootstrap/bootstrap"
	"github.com/tx7do/kratos-bootstrap/rpc"

	"go-wind-iam/app/core/service/internal/service"

	applicationV1 "go-wind-iam/api/gen/go/application/service/v1"
	auditV1 "go-wind-iam/api/gen/go/audit/service/v1"
	authenticationV1 "go-wind-iam/api/gen/go/authentication/service/v1"
	dictV1 "go-wind-iam/api/gen/go/dict/service/v1"
	identityV1 "go-wind-iam/api/gen/go/identity/service/v1"
	internalMessageV1 "go-wind-iam/api/gen/go/internal_message/service/v1"
	monitorV1 "go-wind-iam/api/gen/go/monitor/service/v1"
	notificationV1 "go-wind-iam/api/gen/go/notification/service/v1"
	notificationChannelV1 "go-wind-iam/api/gen/go/notification_channel/service/v1"
	permissionV1 "go-wind-iam/api/gen/go/permission/service/v1"
	resourceV1 "go-wind-iam/api/gen/go/resource/service/v1"
	taskV1 "go-wind-iam/api/gen/go/task/service/v1"

	"go-wind-iam/pkg/middleware/auth"
	"go-wind-iam/pkg/middleware/ent"
)

func NewGrpcMiddleware(ctx *bootstrap.Context) []middleware.Middleware {
	var ms []middleware.Middleware
	// 链首 panic 兜底：任何 handler panic 转 500，而非崩掉请求 goroutine
	ms = append(ms, recovery.Recovery())
	ms = append(ms, logging.Server(ctx.GetLogger()))
	// header metadata → ctx values：BFF 透传的 operator 身份在此可读
	ms = append(ms, mmetadata.Server())
	// 身份桥：operator 元数据重建为 auth claims（auth.FromContext 可用）
	ms = append(ms, auth.MetadataClaimsInjector())
	ms = append(ms, ent.Server())
	return ms
}

// NewGrpcServer new a gRPC server.
func NewGrpcServer(
	ctx *bootstrap.Context,
	middlewares []middleware.Middleware,

	applicationService *service.ApplicationService,

	internalMessageService *service.InternalMessageService,
	internalMessageCategoryService *service.InternalMessageCategoryService,
	internalMessageRecipientService *service.InternalMessageRecipientService,

	notificationService *service.NotificationService,
	notificationRuleService *service.NotificationRuleService,
	notificationTemplateService *service.NotificationTemplateService,
	notificationChannelService *service.NotificationChannelService,
	notificationPreferenceService *service.NotificationPreferenceService,

	mfaService *service.MfaService,
	authenticationService *service.AuthenticationService,
	federationService *service.FederationService,
	scimService *service.ScimService,
	directorySyncService *service.DirectorySyncService,
	loginPolicyService *service.LoginPolicyService,
	userCredentialService *service.UserCredentialService,

	taskService *service.TaskService,

	dictTypeService *service.DictTypeService,
	dictEntryService *service.DictEntryService,
	languageService *service.LanguageService,

	tenantService *service.TenantService,
	tenantConfigService *service.TenantConfigService,
	userService *service.UserService,
	roleService *service.RoleService,
	positionService *service.PositionService,
	orgUnitService *service.OrgUnitService,

	menuService *service.MenuService,
	apiService *service.ApiService,
	apiTokenService *service.ApiTokenService,
	permissionService *service.PermissionService,
	permissionGroupService *service.PermissionGroupService,
	permissionAuditLogService *service.PermissionAuditLogService,
	policyEvaluationLogService *service.PolicyEvaluationLogService,
	permissionPolicyService *service.PermissionPolicyService,
	relationTupleService *service.RelationTupleService,
	dynamicGroupService *service.DynamicGroupService,
	privilegeElevationService *service.PrivilegeElevationService,

	loginAuditLogService *service.LoginAuditLogService,
	apiAuditLogService *service.ApiAuditLogService,
	operationAuditLogService *service.OperationAuditLogService,
	dataAccessAuditLogService *service.DataAccessAuditLogService,
	monitorAlertService *service.MonitorAlertService,
	recycleBinService *service.RecycleBinService,
	consentService *service.ConsentService,

	// register:grpc-param ── 新模块服务形参在此行后追加(make register 工具锚点,勿删)
) (*grpc.Server, error) {
	cfg := ctx.GetConfig()

	if cfg == nil || cfg.Server == nil || cfg.Server.Grpc == nil {
		return nil, nil
	}

	srv, err := rpc.CreateGrpcServer(cfg, middlewares...)
	if err != nil {
		return nil, err
	}

	taskV1.RegisterTaskServiceServer(srv, taskService)
	applicationV1.RegisterApplicationServiceServer(srv, applicationService)

	internalMessageV1.RegisterInternalMessageServiceServer(srv, internalMessageService)
	internalMessageV1.RegisterInternalMessageCategoryServiceServer(srv, internalMessageCategoryService)
	internalMessageV1.RegisterInternalMessageRecipientServiceServer(srv, internalMessageRecipientService)

	notificationV1.RegisterNotificationServiceServer(srv, notificationService)
	notificationV1.RegisterNotificationRuleServiceServer(srv, notificationRuleService)
	notificationV1.RegisterNotificationTemplateServiceServer(srv, notificationTemplateService)
	notificationV1.RegisterNotificationPreferenceServiceServer(srv, notificationPreferenceService)
	notificationChannelV1.RegisterNotificationChannelServiceServer(srv, notificationChannelService)

	authenticationV1.RegisterLoginPolicyServiceServer(srv, loginPolicyService)
	authenticationV1.RegisterAuthenticationServiceServer(srv, authenticationService)
	identityV1.RegisterFederationServiceServer(srv, federationService)
	identityV1.RegisterScimServiceServer(srv, scimService)
	identityV1.RegisterDirectorySyncServiceServer(srv, directorySyncService)
	authenticationV1.RegisterMFAServiceServer(srv, mfaService)
	authenticationV1.RegisterApiTokenServiceServer(srv, apiTokenService)
	authenticationV1.RegisterUserCredentialServiceServer(srv, userCredentialService)

	dictV1.RegisterDictTypeServiceServer(srv, dictTypeService)
	dictV1.RegisterDictEntryServiceServer(srv, dictEntryService)
	dictV1.RegisterLanguageServiceServer(srv, languageService)

	resourceV1.RegisterApiServiceServer(srv, apiService)
	resourceV1.RegisterMenuServiceServer(srv, menuService)

	permissionV1.RegisterPermissionServiceServer(srv, permissionService)
	permissionV1.RegisterPermissionGroupServiceServer(srv, permissionGroupService)
	permissionV1.RegisterPolicyEvaluationLogServiceServer(srv, policyEvaluationLogService)
	permissionV1.RegisterPermissionPolicyServiceServer(srv, permissionPolicyService)
	permissionV1.RegisterRelationTupleServiceServer(srv, relationTupleService)
	permissionV1.RegisterDynamicGroupServiceServer(srv, dynamicGroupService)
	permissionV1.RegisterPrivilegeElevationServiceServer(srv, privilegeElevationService)
	permissionV1.RegisterRoleServiceServer(srv, roleService)

	identityV1.RegisterUserServiceServer(srv, userService)
	identityV1.RegisterOrgUnitServiceServer(srv, orgUnitService)
	identityV1.RegisterPositionServiceServer(srv, positionService)
	identityV1.RegisterTenantServiceServer(srv, tenantService)
	identityV1.RegisterTenantConfigServiceServer(srv, tenantConfigService)

	auditV1.RegisterLoginAuditLogServiceServer(srv, loginAuditLogService)
	auditV1.RegisterApiAuditLogServiceServer(srv, apiAuditLogService)
	auditV1.RegisterOperationAuditLogServiceServer(srv, operationAuditLogService)
	auditV1.RegisterDataAccessAuditLogServiceServer(srv, dataAccessAuditLogService)
	auditV1.RegisterPermissionAuditLogServiceServer(srv, permissionAuditLogService)

	monitorV1.RegisterMonitorAlertRuleServiceServer(srv, monitorAlertService)
	monitorV1.RegisterRecycleBinServiceServer(srv, recycleBinService)
	monitorV1.RegisterConsentServiceServer(srv, consentService)

	// register:grpc-route ── 新模块服务路由在此行后注册(make register 工具锚点,勿删)

	return srv, nil
}
