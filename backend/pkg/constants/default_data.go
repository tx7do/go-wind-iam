package constants

import (
	"strings"

	"time"

	"github.com/tx7do/go-utils/timeutil"
	"github.com/tx7do/go-utils/trans"

	authenticationV1 "go-wind-iam/api/gen/go/authentication/service/v1"
	dictV1 "go-wind-iam/api/gen/go/dict/service/v1"
	identityV1 "go-wind-iam/api/gen/go/identity/service/v1"
	permissionV1 "go-wind-iam/api/gen/go/permission/service/v1"
	resourceV1 "go-wind-iam/api/gen/go/resource/service/v1"
)

const (
	// DefaultAdminUserName 系统初始化默认管理员用户名
	DefaultAdminUserName = "admin"

	// DefaultUserPassword 系统初始化默认密码（管理员与普通用户统一），
	// 必须满足等保口令复杂度策略（≥8 位且含三类字符），否则种子凭证
	// 会被 prepareCredential 静默拒绝，造成空库部署后 admin 永久无法登录。
	DefaultUserPassword = "Abcd@1234"

	// DefaultPasswordMinLen 口令最小长度（等保复杂度校验阈值）
	DefaultPasswordMinLen = 8

	// PlatformTenantID 平台管理员租户ID
	PlatformTenantID = int64(0)
)

// DefaultPermissionGroups 系统初始化默认权限组数据
var DefaultPermissionGroups = []*permissionV1.PermissionGroup{
	{
		//Id:        trans.Ptr(int64(1)),
		Name:      trans.Ptr("系统管理"),
		Path:      trans.Ptr("/"),
		Module:    trans.Ptr(SystemPermissionModule),
		SortOrder: trans.Ptr(uint32(1)),
		Status:    trans.Ptr(permissionV1.PermissionGroup_ON),
	},
	{
		//Id:        trans.Ptr(int64(2)),
		ParentId:  trans.Ptr(int64(1)),
		Name:      trans.Ptr("系统权限"),
		Path:      trans.Ptr("/1/2/"),
		Module:    trans.Ptr(SystemPermissionModule),
		SortOrder: trans.Ptr(uint32(1)),
		Status:    trans.Ptr(permissionV1.PermissionGroup_ON),
	},
	{
		//Id:        trans.Ptr(int64(3)),
		ParentId:  trans.Ptr(int64(1)),
		Name:      trans.Ptr("租户管理"),
		Path:      trans.Ptr("/1/3/"),
		Module:    trans.Ptr(SystemPermissionModule),
		SortOrder: trans.Ptr(uint32(2)),
		Status:    trans.Ptr(permissionV1.PermissionGroup_ON),
	},
	{
		//Id:        trans.Ptr(int64(4)),
		ParentId:  trans.Ptr(int64(1)),
		Name:      trans.Ptr("审计管理"),
		Path:      trans.Ptr("/1/4/"),
		Module:    trans.Ptr(SystemPermissionModule),
		SortOrder: trans.Ptr(uint32(3)),
		Status:    trans.Ptr(permissionV1.PermissionGroup_ON),
	},
	{
		//Id:        trans.Ptr(int64(5)),
		ParentId:  trans.Ptr(int64(1)),
		Name:      trans.Ptr("安全策略"),
		Path:      trans.Ptr("/1/5/"),
		Module:    trans.Ptr(SystemPermissionModule),
		SortOrder: trans.Ptr(uint32(4)),
		Status:    trans.Ptr(permissionV1.PermissionGroup_ON),
	},
}

// TenantManagerDeniedApiPrefixes 租户管理员模板权限的端点黑名单（path 前缀匹配）。
//
// 语义：租户管理员（sys:tenant_manager 模板权限）= 全部端点 − 平台专属端点
// （见 permission_service.createDefaultPermissions）。平台专属新端点务必把前缀加进这里。
var TenantManagerDeniedApiPrefixes = []string{
	"/admin/v1/tenants",                // 租户管理
	"/admin/v1/applications",           // 接入应用(OIDC client)管理
	"/admin/v1/permissions",            // 权限点管理
	"/admin/v1/perm-codes",             // 权限码
	"/admin/v1/permission-groups",      // 权限分组
	"/admin/v1/menus",                  // 菜单管理
	"/admin/v1/apis",                   // 接口管理
	"/admin/v1/login-audit-logs",       // 登录审计
	"/admin/v1/api-audit-logs",         // 接口审计
	"/admin/v1/operation-audit-logs",   // 操作审计
	"/admin/v1/permission-audit-logs",  // 权限审计
	"/admin/v1/data-access-audit-logs", // 数据访问审计
	"/admin/v1/policy-evaluation-logs", // 策略评估日志
	"/admin/v1/dict",                   // 字典管理
	"/admin/v1/login-policies",         // 登录策略
	"/admin/v1/languages",              // 语言管理
}

// IsTenantManagerDeniedApiPath 判定端点是否在租户管理员模板黑名单内（path 前缀匹配）。
func IsTenantManagerDeniedApiPath(path string) bool {
	for _, p := range TenantManagerDeniedApiPrefixes {
		if strings.HasPrefix(path, p) {
			return true
		}
	}
	return false
}

// DefaultPermissions 系统初始化默认权限数据
var DefaultPermissions = []*permissionV1.Permission{
	{
		//Id:          trans.Ptr(int64(1)),
		GroupId:     trans.Ptr(int64(2)),
		Name:        trans.Ptr("访问后台"),
		Description: trans.Ptr("允许用户访问系统后台管理界面"),
		Code:        trans.Ptr(SystemAccessBackendPermissionCode),
		Status:      trans.Ptr(permissionV1.Permission_ON),
	},
	{
		//Id:          trans.Ptr(int64(2)),
		GroupId:     trans.Ptr(int64(2)),
		Name:        trans.Ptr("平台管理员权限"),
		Description: trans.Ptr("拥有系统所有功能的操作权限，可管理租户、用户、角色及所有资源"),
		Code:        trans.Ptr(SystemPlatformAdminPermissionCode),
		Status:      trans.Ptr(permissionV1.Permission_ON),
		MenuIds: []int64{
			1, 2, 3, 4, 5, 6, 7, 8,
			10, 11,
			20, 21, 22, 23, 24,
			30, 31, 32, 33, 34, 35, 36, 37,
			40, 41, 42, 43,
			50, 51, 52, 53, 54, 55,
			60, 61, 66,
			68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79, 80,
			85, 86, 87, 88, 89,
			90, 91,
			95, 96, 97, 98, 99,
		},
		ApiIds: []int64{
			1, 2, 3, 4, 5, 6, 7, 8, 9,
			10, 11, 12, 13, 14, 15, 16, 17, 18, 19,
			20, 21, 22, 23, 24, 25, 26, 27, 28, 29,
			30, 31, 32, 33, 34, 35, 36, 37, 38, 39,
			40, 41, 42, 43, 44, 45, 46, 47, 48, 49,
			50, 51, 52, 53, 54, 55, 56, 57, 58, 59,
			60, 61, 62, 63, 64, 65, 66, 67, 68, 69,
			70, 71, 72, 73, 74, 75, 76, 77, 78, 79,
			80, 81, 82, 83, 84, 85, 86, 87, 88, 89,
			90, 91, 92, 93, 94, 95, 96, 97, 98, 99,
			100, 101, 102, 103, 104, 105, 106, 107, 108, 109,
			110, 111, 112, 113, 114, 115, 116, 117, 118, 119,
			120, 121, 122, 123, 124, 125, 126, 127, 128, 129,
			130, 131, 132, 133, 134, 135, 136,
		},
	},
	{
		//Id:          trans.Ptr(int64(3)),
		GroupId:     trans.Ptr(int64(3)),
		Name:        trans.Ptr("租户管理员权限"),
		Description: trans.Ptr("拥有租户内所有功能的操作权限，可管理用户、角色及租户内所有资源"),
		Code:        trans.Ptr(SystemTenantManagerPermissionCode),
		Status:      trans.Ptr(permissionV1.Permission_ON),
		// 与前端路由 modules 的 authority 映射保持一致：
		// 平台专属（应用/租户/通知各域、权限点、消息分类、菜单管理、登录策略、
		// 周期任务、在线会话、密码策略、监控告警、回收站、API 令牌、API/字典/语言管理）不绑定。
		MenuIds: []int64{
			1, 2,
			7, 8,
			20, 21, 22, 23, 24,
			30, 32, 33, 34, 35, 36, 37,
			40, 41, 43,
			50, 51, 52, 53, 54, 55,
			60, 68, 69, 70, 71, 72, 74, 75,
			85, 88,
		},
		ApiIds: []int64{
			1, 2, 3, 4, 5, 6, 7, 8, 9,
			10, 11, 12, 13, 14, 15, 16, 17, 18, 19,
			20, 21, 22, 23, 24, 25, 26, 27, 28, 29,
			30, 31, 32, 33, 34, 35, 36, 37, 38, 39,
			40, 41, 42, 43, 44, 45, 46, 47, 48, 49,
			50, 51, 52, 53, 54, 55, 56, 57, 58, 59,
			60, 61, 62, 63, 64, 65, 66, 67, 68, 69,
			70, 71, 72, 73, 74, 75, 76, 77, 78, 79,
			80, 81, 82, 83, 84, 85, 86, 87, 88, 89,
			90, 91, 92, 93, 94, 95, 96, 97, 98, 99,
			100, 101, 102, 103, 104, 105, 106, 107, 108, 109,
			110, 111, 112, 113, 114, 115, 116, 117, 118, 119,
			120, 121, 122, 123, 124, 125, 126, 127, 128,
		},
	},

	{
		//Id:          trans.Ptr(int64(4)),
		GroupId:     trans.Ptr(int64(3)),
		Name:        trans.Ptr("管理租户"),
		Description: trans.Ptr("允许创建/修改/删除租户"),
		Code:        trans.Ptr(SystemManageTenantsPermissionCode),
		Status:      trans.Ptr(permissionV1.Permission_ON),
	},
	{
		//Id:          trans.Ptr(int64(5)),
		GroupId:     trans.Ptr(int64(4)),
		Name:        trans.Ptr("查看审计日志"),
		Description: trans.Ptr("允许查看系统操作日志"),
		Code:        trans.Ptr(SystemAuditLogsPermissionCode),
		Status:      trans.Ptr(permissionV1.Permission_ON),
	},
}

// DefaultRoles 系统初始化默认角色数据
var DefaultRoles = []*permissionV1.Role{
	{
		//Id:          trans.Ptr(int64(1)),
		Name:        trans.Ptr(DefaultPlatformAdminRoleName),
		Code:        trans.Ptr(PlatformAdminRoleCode),
		Status:      trans.Ptr(permissionV1.Role_ON),
		Description: trans.Ptr("拥有系统所有功能的操作权限，可管理租户、用户、角色及所有资源"),
		IsProtected: trans.Ptr(true),
		Type:        trans.Ptr(permissionV1.Role_SYSTEM),
		SortOrder:   trans.Ptr(uint32(1)),
		Permissions: []int64{1, 2, 4},
	},
	{
		//Id:          trans.Ptr(int64(2)),
		Name:        trans.Ptr(DefaultTenantManagerRoleName + "模板"),
		Code:        trans.Ptr(TenantAdminTemplateRoleCode),
		Status:      trans.Ptr(permissionV1.Role_ON),
		Description: trans.Ptr("租户管理员角色，拥有租户内所有功能的操作权限，可管理用户、角色及租户内所有资源"),
		IsProtected: trans.Ptr(true),
		Type:        trans.Ptr(permissionV1.Role_TEMPLATE),
		SortOrder:   trans.Ptr(uint32(2)),
		Permissions: []int64{1, 3},
	},
	{
		// 联邦登录（OIDC/OAuth2/SAML）自动建号用户的默认角色。
		// 必须是非模板角色：template:* 不进 OPA 策略装载，联邦用户会 403。
		// 绑定 sys:platform_admin 权限以覆盖后台初始化所需的全部端点
		// （perm-codes / dict 等被租户管理员黑名单排除）。
		Name:        trans.Ptr(DefaultFederationUserRoleName),
		Code:        trans.Ptr(FederationUserRoleCode),
		Status:      trans.Ptr(permissionV1.Role_ON),
		Description: trans.Ptr("联邦登录自动建号用户的默认角色"),
		IsProtected: trans.Ptr(true),
		Type:        trans.Ptr(permissionV1.Role_TENANT),
		SortOrder:   trans.Ptr(uint32(3)),
		Permissions: []int64{1, 2},
	},
}

// DefaultRoleMetadata 系统初始化默认角色元数据
var DefaultRoleMetadata = []*permissionV1.RoleMetadata{
	{
		//Id:              trans.Ptr(int64(1)),
		RoleId:          trans.Ptr(int64(1)),
		IsTemplate:      trans.Ptr(false),
		TemplateVersion: trans.Ptr(int32(1)),
		Scope:           permissionV1.RoleMetadata_PLATFORM.Enum(),
		SyncPolicy:      permissionV1.RoleMetadata_AUTO.Enum(),
	},
	{
		//Id:              trans.Ptr(int64(2)),
		RoleId:          trans.Ptr(int64(2)),
		IsTemplate:      trans.Ptr(true),
		TemplateFor:     trans.Ptr(TenantAdminRoleCode),
		TemplateVersion: trans.Ptr(int32(1)),
		Scope:           permissionV1.RoleMetadata_TENANT.Enum(),
		SyncPolicy:      permissionV1.RoleMetadata_AUTO.Enum(),
	},
	{
		//Id:              trans.Ptr(int64(3)),
		RoleId:          trans.Ptr(int64(3)),
		IsTemplate:      trans.Ptr(false),
		TemplateVersion: trans.Ptr(int32(1)),
		Scope:           permissionV1.RoleMetadata_TENANT.Enum(),
		SyncPolicy:      permissionV1.RoleMetadata_AUTO.Enum(),
	},
}

// DefaultUsers 系统初始化默认用户数据
var DefaultUsers = []*identityV1.User{
	{
		//Id:       trans.Ptr(int64(1)),
		TenantId: trans.Ptr(int64(0)),
		Username: trans.Ptr(DefaultAdminUserName),
		Realname: trans.Ptr("喵个咪"),
		Nickname: trans.Ptr("鹳狸猿"),
		Region:   trans.Ptr("中国"),
		Email:    trans.Ptr("admin@gmail.com"),
	},
}

// DefaultUserCredentials 系统初始化默认用户凭证数据
var DefaultUserCredentials = []*authenticationV1.UserCredential{
	{
		UserId:         trans.Ptr(int64(1)),
		TenantId:       trans.Ptr(int64(0)),
		IdentityType:   authenticationV1.UserCredential_USERNAME.Enum(),
		Identifier:     trans.Ptr(DefaultAdminUserName),
		CredentialType: authenticationV1.UserCredential_PASSWORD_HASH.Enum(),
		Credential:     trans.Ptr(DefaultUserPassword),
		IsPrimary:      trans.Ptr(true),
		Status:         authenticationV1.UserCredential_ENABLED.Enum(),
	},
}

// DefaultUserRoles 系统初始化默认用户角色关系数据
var DefaultUserRoles = []*permissionV1.UserRole{
	{
		UserId:    trans.Ptr(int64(1)),
		TenantId:  trans.Ptr(int64(0)),
		RoleId:    trans.Ptr(int64(1)),
		IsPrimary: trans.Ptr(true),
		Status:    permissionV1.UserRole_ACTIVE.Enum(),
	},
}

// DefaultLanguages 系统初始化默认语言数据
var DefaultLanguages = []*dictV1.Language{
	{LanguageCode: trans.Ptr("zh-CN"), LanguageName: trans.Ptr("中文（简体）"), NativeName: trans.Ptr("简体中文"), IsDefault: trans.Ptr(true), IsEnabled: trans.Ptr(true), SortOrder: trans.Uint32(0)},
	{LanguageCode: trans.Ptr("zh-TW"), LanguageName: trans.Ptr("中文（繁体）"), NativeName: trans.Ptr("繁體中文"), IsDefault: trans.Ptr(false), IsEnabled: trans.Ptr(true), SortOrder: trans.Uint32(100)},
	{LanguageCode: trans.Ptr("en-US"), LanguageName: trans.Ptr("英语"), NativeName: trans.Ptr("English"), IsDefault: trans.Ptr(false), IsEnabled: trans.Ptr(true), SortOrder: trans.Uint32(1)},
	{LanguageCode: trans.Ptr("ja-JP"), LanguageName: trans.Ptr("日语"), NativeName: trans.Ptr("日本語"), IsDefault: trans.Ptr(false), IsEnabled: trans.Ptr(true), SortOrder: trans.Uint32(100)},
	{LanguageCode: trans.Ptr("ko-KR"), LanguageName: trans.Ptr("韩语"), NativeName: trans.Ptr("한국어"), IsDefault: trans.Ptr(false), IsEnabled: trans.Ptr(true), SortOrder: trans.Uint32(100)},
	{LanguageCode: trans.Ptr("es-ES"), LanguageName: trans.Ptr("西班牙语"), NativeName: trans.Ptr("Español"), IsDefault: trans.Ptr(false), IsEnabled: trans.Ptr(true), SortOrder: trans.Uint32(100)},
	{LanguageCode: trans.Ptr("fr-FR"), LanguageName: trans.Ptr("法语"), NativeName: trans.Ptr("Français"), IsDefault: trans.Ptr(false), IsEnabled: trans.Ptr(true), SortOrder: trans.Uint32(100)},
}

// DefaultMenus 系统初始化默认菜单数据
var DefaultMenus = []*resourceV1.Menu{
	{
		Id:        trans.Ptr(int64(1)),
		ParentId:  nil,
		Type:      resourceV1.Menu_CATALOG.Enum(),
		Name:      trans.Ptr("Dashboard"),
		Path:      trans.Ptr("/dashboard"),
		Component: trans.Ptr("BasicLayout"),
		Status:    resourceV1.Menu_ON.Enum(),
		CreatedAt: timeutil.TimeToTimestamppb(trans.Ptr(time.Now())),
		Meta: &resourceV1.MenuMeta{
			Order:     trans.Ptr(int32(-1)),
			Title:     trans.Ptr("page.dashboard.title"),
			Icon:      trans.Ptr("lucide:layout-dashboard"),
			Authority: []string{"sys:platform_admin", "sys:tenant_manager"},
		},
	},
	{
		Id:        trans.Ptr(int64(2)),
		ParentId:  trans.Ptr(int64(1)),
		Type:      resourceV1.Menu_MENU.Enum(),
		Name:      trans.Ptr("Analytics"),
		Path:      trans.Ptr("/analytics"),
		Component: trans.Ptr("dashboard/analytics/index.vue"),
		CreatedAt: timeutil.TimeToTimestamppb(trans.Ptr(time.Now())),
		Meta: &resourceV1.MenuMeta{
			Order:     trans.Ptr(int32(-1)),
			Title:     trans.Ptr("page.dashboard.analytics"),
			Icon:      trans.Ptr("lucide:area-chart"),
			Authority: []string{"sys:platform_admin", "sys:tenant_manager"},
			AffixTab:  trans.Ptr(true),
		},
	},

	{
		Id:        trans.Ptr(int64(3)),
		ParentId:  nil,
		Type:      resourceV1.Menu_CATALOG.Enum(),
		Name:      trans.Ptr("Profile"),
		Path:      trans.Ptr("/profile"),
		Component: trans.Ptr("BasicLayout"),
		CreatedAt: timeutil.TimeToTimestamppb(trans.Ptr(time.Now())),
		Meta: &resourceV1.MenuMeta{
			Title:      trans.Ptr("menu.profile.settings"),
			HideInMenu: trans.Ptr(true),
		},
	},
	{
		Id:        trans.Ptr(int64(4)),
		ParentId:  trans.Ptr(int64(3)),
		Type:      resourceV1.Menu_MENU.Enum(),
		Name:      trans.Ptr("ProfilePage"),
		Path:      trans.Ptr("/profile"),
		Component: trans.Ptr("profile/index.vue"),
		CreatedAt: timeutil.TimeToTimestamppb(trans.Ptr(time.Now())),
		Meta: &resourceV1.MenuMeta{
			Title:      trans.Ptr("menu.profile.settings"),
			Icon:       trans.Ptr("lucide:user-pen"),
			HideInMenu: trans.Ptr(true),
		},
	},

	{
		Id:        trans.Ptr(int64(5)),
		ParentId:  nil,
		Type:      resourceV1.Menu_CATALOG.Enum(),
		Name:      trans.Ptr("Inbox"),
		Path:      trans.Ptr("/inbox"),
		Component: trans.Ptr("BasicLayout"),
		CreatedAt: timeutil.TimeToTimestamppb(trans.Ptr(time.Now())),
		Meta: &resourceV1.MenuMeta{
			Title:      trans.Ptr("menu.profile.internalMessage"),
			HideInMenu: trans.Ptr(true),
		},
	},
	{
		Id:        trans.Ptr(int64(6)),
		ParentId:  trans.Ptr(int64(5)),
		Type:      resourceV1.Menu_MENU.Enum(),
		Name:      trans.Ptr("InboxPage"),
		Path:      trans.Ptr("/inbox"),
		Component: trans.Ptr("app/internal_message/inbox/index.vue"),
		CreatedAt: timeutil.TimeToTimestamppb(trans.Ptr(time.Now())),
		Meta: &resourceV1.MenuMeta{
			Title:      trans.Ptr("menu.profile.internalMessage"),
			Icon:       trans.Ptr("lucide:message-circle-more"),
			HideInMenu: trans.Ptr(true),
		},
	},

	{
		// 个人中心（两步验证等自助安全设置），与前端 modules/user_profile.ts 对齐
		Id:        trans.Ptr(int64(7)),
		ParentId:  nil,
		Type:      resourceV1.Menu_CATALOG.Enum(),
		Name:      trans.Ptr("UserProfile"),
		Path:      trans.Ptr("/user-profile"),
		Component: trans.Ptr("BasicLayout"),
		CreatedAt: timeutil.TimeToTimestamppb(trans.Ptr(time.Now())),
		Meta: &resourceV1.MenuMeta{
			Order: trans.Ptr(int32(850)),
			Title: trans.Ptr("menu.profile.moduleName"),
			Icon:  trans.Ptr("lucide:user-round-cog"),
		},
	},
	{
		Id:        trans.Ptr(int64(8)),
		ParentId:  trans.Ptr(int64(7)),
		Type:      resourceV1.Menu_MENU.Enum(),
		Name:      trans.Ptr("UserProfileIndex"),
		Path:      trans.Ptr("/user-profile"),
		Component: trans.Ptr("app/user-profile/index.vue"),
		CreatedAt: timeutil.TimeToTimestamppb(trans.Ptr(time.Now())),
		Meta: &resourceV1.MenuMeta{
			Title: trans.Ptr("menu.profile.profileMfa"),
			Icon:  trans.Ptr("lucide:user-round-cog"),
		},
	},

	{
		Id:        trans.Ptr(int64(10)),
		ParentId:  nil,
		Type:      resourceV1.Menu_CATALOG.Enum(),
		Name:      trans.Ptr("TenantManagement"),
		Path:      trans.Ptr("/tenant"),
		Redirect:  trans.Ptr("/tenant/tenants"),
		Component: trans.Ptr("BasicLayout"),
		CreatedAt: timeutil.TimeToTimestamppb(trans.Ptr(time.Now())),
		Meta: &resourceV1.MenuMeta{
			Order:     trans.Ptr(int32(2000)),
			Title:     trans.Ptr("menu.tenant.moduleName"),
			Icon:      trans.Ptr("lucide:building-2"),
			Authority: []string{"sys:platform_admin"},
		},
	},
	{
		Id:        trans.Ptr(int64(11)),
		ParentId:  trans.Ptr(int64(10)),
		Type:      resourceV1.Menu_MENU.Enum(),
		Name:      trans.Ptr("TenantList"),
		Path:      trans.Ptr("tenants"),
		Component: trans.Ptr("app/tenant/tenant/index.vue"),
		CreatedAt: timeutil.TimeToTimestamppb(trans.Ptr(time.Now())),
		Meta: &resourceV1.MenuMeta{
			Order:     trans.Ptr(int32(1)),
			Title:     trans.Ptr("menu.tenant.member"),
			Icon:      trans.Ptr("lucide:list"),
			Authority: []string{"sys:platform_admin"},
		},
	},

	{
		Id:        trans.Ptr(int64(20)),
		ParentId:  nil,
		Type:      resourceV1.Menu_CATALOG.Enum(),
		Name:      trans.Ptr("OrganizationalPersonnelManagement"),
		Path:      trans.Ptr("/opm"),
		Redirect:  trans.Ptr("/opm/users"),
		Component: trans.Ptr("BasicLayout"),
		CreatedAt: timeutil.TimeToTimestamppb(trans.Ptr(time.Now())),
		Meta: &resourceV1.MenuMeta{
			Order:     trans.Ptr(int32(2001)),
			Title:     trans.Ptr("menu.opm.moduleName"),
			Icon:      trans.Ptr("lucide:users"),
			KeepAlive: trans.Ptr(true),
			Authority: []string{"sys:platform_admin", "sys:tenant_manager"},
		},
	},
	{
		Id:        trans.Ptr(int64(21)),
		ParentId:  trans.Ptr(int64(20)),
		Type:      resourceV1.Menu_MENU.Enum(),
		Name:      trans.Ptr("OrgUnitManagement"),
		Path:      trans.Ptr("org-units"),
		Component: trans.Ptr("app/opm/org_unit/index.vue"),
		CreatedAt: timeutil.TimeToTimestamppb(trans.Ptr(time.Now())),
		Meta: &resourceV1.MenuMeta{
			Order:     trans.Ptr(int32(1)),
			Title:     trans.Ptr("menu.opm.orgUnit"),
			Icon:      trans.Ptr("lucide:layers"),
			Authority: []string{"sys:platform_admin", "sys:tenant_manager"},
		},
	},
	{
		Id:        trans.Ptr(int64(22)),
		ParentId:  trans.Ptr(int64(20)),
		Type:      resourceV1.Menu_MENU.Enum(),
		Name:      trans.Ptr("PositionManagement"),
		Path:      trans.Ptr("positions"),
		Component: trans.Ptr("app/opm/position/index.vue"),
		CreatedAt: timeutil.TimeToTimestamppb(trans.Ptr(time.Now())),
		Meta: &resourceV1.MenuMeta{
			Order:     trans.Ptr(int32(2)),
			Title:     trans.Ptr("menu.opm.position"),
			Icon:      trans.Ptr("lucide:briefcase"),
			Authority: []string{"sys:platform_admin", "sys:tenant_manager"},
		},
	},
	{
		Id:        trans.Ptr(int64(23)),
		ParentId:  trans.Ptr(int64(20)),
		Type:      resourceV1.Menu_MENU.Enum(),
		Name:      trans.Ptr("UserManagement"),
		Path:      trans.Ptr("users"),
		Component: trans.Ptr("app/opm/user/index.vue"),
		CreatedAt: timeutil.TimeToTimestamppb(trans.Ptr(time.Now())),
		Meta: &resourceV1.MenuMeta{
			Order:     trans.Ptr(int32(3)),
			Title:     trans.Ptr("menu.opm.user"),
			Icon:      trans.Ptr("lucide:user"),
			Authority: []string{"sys:platform_admin", "sys:tenant_manager"},
		},
	},
	{
		Id:        trans.Ptr(int64(24)),
		ParentId:  trans.Ptr(int64(20)),
		Type:      resourceV1.Menu_MENU.Enum(),
		Name:      trans.Ptr("UserDetail"),
		Path:      trans.Ptr("users/detail/:id"),
		Component: trans.Ptr("app/opm/user/detail/index.vue"),
		CreatedAt: timeutil.TimeToTimestamppb(trans.Ptr(time.Now())),
		Meta: &resourceV1.MenuMeta{
			Title:      trans.Ptr("menu.opm.userDetail"),
			Authority:  []string{"sys:platform_admin", "sys:tenant_manager"},
			HideInMenu: trans.Ptr(true),
		},
	},

	{
		Id:        trans.Ptr(int64(30)),
		ParentId:  nil,
		Type:      resourceV1.Menu_CATALOG.Enum(),
		Name:      trans.Ptr("PermissionManagement"),
		Path:      trans.Ptr("/permission"),
		Redirect:  trans.Ptr("/permission/codes"),
		Component: trans.Ptr("BasicLayout"),
		CreatedAt: timeutil.TimeToTimestamppb(trans.Ptr(time.Now())),
		Meta: &resourceV1.MenuMeta{
			Order:     trans.Ptr(int32(2002)),
			Title:     trans.Ptr("menu.permission.moduleName"),
			Icon:      trans.Ptr("lucide:shield-check"),
			KeepAlive: trans.Ptr(true),
			Authority: []string{"sys:platform_admin", "sys:tenant_manager"},
		},
	},
	{
		Id:        trans.Ptr(int64(31)),
		ParentId:  trans.Ptr(int64(30)),
		Type:      resourceV1.Menu_MENU.Enum(),
		Name:      trans.Ptr("PermissionPointManagement"),
		Path:      trans.Ptr("codes"),
		Component: trans.Ptr("app/permission/permission/index.vue"),
		CreatedAt: timeutil.TimeToTimestamppb(trans.Ptr(time.Now())),
		Meta: &resourceV1.MenuMeta{
			Title:     trans.Ptr("menu.permission.permission"),
			Icon:      trans.Ptr("lucide:shield-ellipsis"),
			Order:     trans.Ptr(int32(1)),
			Authority: []string{"sys:platform_admin"},
		},
	},
	{
		Id:        trans.Ptr(int64(32)),
		ParentId:  trans.Ptr(int64(30)),
		Type:      resourceV1.Menu_MENU.Enum(),
		Name:      trans.Ptr("RoleManagement"),
		Path:      trans.Ptr("roles"),
		Component: trans.Ptr("app/permission/role/index.vue"),
		CreatedAt: timeutil.TimeToTimestamppb(trans.Ptr(time.Now())),
		Meta: &resourceV1.MenuMeta{
			Title:     trans.Ptr("menu.permission.role"),
			Icon:      trans.Ptr("lucide:shield-user"),
			Order:     trans.Ptr(int32(2)),
			Authority: []string{"sys:platform_admin", "sys:tenant_manager"},
		},
	},
	{
		Id:        trans.Ptr(int64(33)),
		ParentId:  trans.Ptr(int64(30)),
		Type:      resourceV1.Menu_MENU.Enum(),
		Name:      trans.Ptr("RoleTreeManagement"),
		Path:      trans.Ptr("role-tree"),
		Component: trans.Ptr("app/permission/role/role-tree.vue"),
		CreatedAt: timeutil.TimeToTimestamppb(trans.Ptr(time.Now())),
		Meta: &resourceV1.MenuMeta{
			Title:     trans.Ptr("menu.permission.roleTree"),
			Icon:      trans.Ptr("lucide:network"),
			Order:     trans.Ptr(int32(3)),
			Authority: []string{"sys:platform_admin", "sys:tenant_manager"},
		},
	},
	{
		Id:        trans.Ptr(int64(34)),
		ParentId:  trans.Ptr(int64(30)),
		Type:      resourceV1.Menu_MENU.Enum(),
		Name:      trans.Ptr("PermissionPolicyManagement"),
		Path:      trans.Ptr("permission-policies"),
		Component: trans.Ptr("app/permission/permission-policy/index.vue"),
		CreatedAt: timeutil.TimeToTimestamppb(trans.Ptr(time.Now())),
		Meta: &resourceV1.MenuMeta{
			Title:     trans.Ptr("menu.permission.permissionPolicy"),
			Icon:      trans.Ptr("lucide:file-lock"),
			Order:     trans.Ptr(int32(4)),
			Authority: []string{"sys:platform_admin", "sys:tenant_manager"},
		},
	},
	{
		Id:        trans.Ptr(int64(35)),
		ParentId:  trans.Ptr(int64(30)),
		Type:      resourceV1.Menu_MENU.Enum(),
		Name:      trans.Ptr("RelationTupleManagement"),
		Path:      trans.Ptr("relation-tuples"),
		Component: trans.Ptr("app/permission/relation-tuple/index.vue"),
		CreatedAt: timeutil.TimeToTimestamppb(trans.Ptr(time.Now())),
		Meta: &resourceV1.MenuMeta{
			Title:     trans.Ptr("menu.permission.relationTuple"),
			Icon:      trans.Ptr("lucide:git-branch"),
			Order:     trans.Ptr(int32(5)),
			Authority: []string{"sys:platform_admin", "sys:tenant_manager"},
		},
	},
	{
		Id:        trans.Ptr(int64(36)),
		ParentId:  trans.Ptr(int64(30)),
		Type:      resourceV1.Menu_MENU.Enum(),
		Name:      trans.Ptr("DynamicGroupManagement"),
		Path:      trans.Ptr("dynamic-groups"),
		Component: trans.Ptr("app/permission/dynamic-group/index.vue"),
		CreatedAt: timeutil.TimeToTimestamppb(trans.Ptr(time.Now())),
		Meta: &resourceV1.MenuMeta{
			Title:     trans.Ptr("menu.permission.dynamicGroup"),
			Icon:      trans.Ptr("lucide:users-round"),
			Order:     trans.Ptr(int32(6)),
			Authority: []string{"sys:platform_admin", "sys:tenant_manager"},
		},
	},
	{
		Id:        trans.Ptr(int64(37)),
		ParentId:  trans.Ptr(int64(30)),
		Type:      resourceV1.Menu_MENU.Enum(),
		Name:      trans.Ptr("PrivilegeElevationManagement"),
		Path:      trans.Ptr("privilege-elevations"),
		Component: trans.Ptr("app/permission/privilege-elevation/index.vue"),
		CreatedAt: timeutil.TimeToTimestamppb(trans.Ptr(time.Now())),
		Meta: &resourceV1.MenuMeta{
			Title:     trans.Ptr("menu.permission.privilegeElevation"),
			Icon:      trans.Ptr("lucide:shield-plus"),
			Order:     trans.Ptr(int32(7)),
			Authority: []string{"sys:platform_admin", "sys:tenant_manager"},
		},
	},

	{
		Id:        trans.Ptr(int64(40)),
		ParentId:  nil,
		Type:      resourceV1.Menu_CATALOG.Enum(),
		Name:      trans.Ptr("InternalMessageManagement"),
		Path:      trans.Ptr("/internal-message"),
		Redirect:  trans.Ptr("/internal-message/messages"),
		Component: trans.Ptr("BasicLayout"),
		CreatedAt: timeutil.TimeToTimestamppb(trans.Ptr(time.Now())),
		Meta: &resourceV1.MenuMeta{
			Order:     trans.Ptr(int32(2003)),
			Title:     trans.Ptr("menu.internalMessage.moduleName"),
			Icon:      trans.Ptr("lucide:mail"),
			KeepAlive: trans.Ptr(true),
			Authority: []string{"sys:platform_admin", "sys:tenant_manager"},
		},
	},
	{
		Id:        trans.Ptr(int64(41)),
		ParentId:  trans.Ptr(int64(40)),
		Type:      resourceV1.Menu_MENU.Enum(),
		Name:      trans.Ptr("InternalMessageList"),
		Path:      trans.Ptr("messages"),
		Component: trans.Ptr("app/internal_message/message/index.vue"),
		CreatedAt: timeutil.TimeToTimestamppb(trans.Ptr(time.Now())),
		Meta: &resourceV1.MenuMeta{
			Title:     trans.Ptr("menu.internalMessage.internalMessage"),
			Icon:      trans.Ptr("lucide:message-circle-more"),
			Order:     trans.Ptr(int32(1)),
			Authority: []string{"sys:platform_admin", "sys:tenant_manager"},
		},
	},
	{
		Id:        trans.Ptr(int64(42)),
		ParentId:  trans.Ptr(int64(40)),
		Type:      resourceV1.Menu_MENU.Enum(),
		Name:      trans.Ptr("InternalMessageCategoryManagement"),
		Path:      trans.Ptr("categories"),
		Component: trans.Ptr("app/internal_message/category/index.vue"),
		CreatedAt: timeutil.TimeToTimestamppb(trans.Ptr(time.Now())),
		Meta: &resourceV1.MenuMeta{
			Title:     trans.Ptr("menu.internalMessage.internalMessageCategory"),
			Icon:      trans.Ptr("lucide:calendar-check"),
			Order:     trans.Ptr(int32(2)),
			Authority: []string{"sys:platform_admin"},
		},
	},
	{
		// 收件箱不在侧边菜单展示（hideInMenu），入口为顶栏通知「查看所有消息」
		Id:        trans.Ptr(int64(43)),
		ParentId:  trans.Ptr(int64(40)),
		Type:      resourceV1.Menu_MENU.Enum(),
		Name:      trans.Ptr("InternalMessageInbox"),
		Path:      trans.Ptr("inbox"),
		Component: trans.Ptr("app/internal_message/inbox/index.vue"),
		CreatedAt: timeutil.TimeToTimestamppb(trans.Ptr(time.Now())),
		Meta: &resourceV1.MenuMeta{
			Title:      trans.Ptr("menu.internalMessage.inbox"),
			Icon:       trans.Ptr("lucide:inbox"),
			Order:      trans.Ptr(int32(3)),
			Authority:  []string{"sys:platform_admin", "sys:tenant_manager"},
			HideInMenu: trans.Ptr(true),
		},
	},

	{
		Id:        trans.Ptr(int64(50)),
		ParentId:  nil,
		Type:      resourceV1.Menu_CATALOG.Enum(),
		Name:      trans.Ptr("LogAuditManagement"),
		Path:      trans.Ptr("/log"),
		Redirect:  trans.Ptr("/log/login-audit-logs"),
		Component: trans.Ptr("BasicLayout"),
		CreatedAt: timeutil.TimeToTimestamppb(trans.Ptr(time.Now())),
		Meta: &resourceV1.MenuMeta{
			Order:     trans.Ptr(int32(2004)),
			Title:     trans.Ptr("menu.log.moduleName"),
			Icon:      trans.Ptr("lucide:logs"),
			KeepAlive: trans.Ptr(true),
			Authority: []string{"sys:platform_admin", "sys:tenant_manager"},
		},
	},
	{
		Id:        trans.Ptr(int64(51)),
		ParentId:  trans.Ptr(int64(50)),
		Type:      resourceV1.Menu_MENU.Enum(),
		Name:      trans.Ptr("LoginAuditLog"),
		Path:      trans.Ptr("login-audit-logs"),
		Component: trans.Ptr("app/log/login_audit_log/index.vue"),
		CreatedAt: timeutil.TimeToTimestamppb(trans.Ptr(time.Now())),
		Meta: &resourceV1.MenuMeta{
			Title:     trans.Ptr("menu.log.loginAuditLog"),
			Icon:      trans.Ptr("lucide:user-lock"),
			Order:     trans.Ptr(int32(1)),
			Authority: []string{"sys:platform_admin", "sys:tenant_manager"},
		},
	},
	{
		Id:        trans.Ptr(int64(52)),
		ParentId:  trans.Ptr(int64(50)),
		Type:      resourceV1.Menu_MENU.Enum(),
		Name:      trans.Ptr("ApiAuditLog"),
		Path:      trans.Ptr("api-audit-logs"),
		Component: trans.Ptr("app/log/api_audit_log/index.vue"),
		CreatedAt: timeutil.TimeToTimestamppb(trans.Ptr(time.Now())),
		Meta: &resourceV1.MenuMeta{
			Title:     trans.Ptr("menu.log.apiAuditLog"),
			Icon:      trans.Ptr("lucide:file-clock"),
			Order:     trans.Ptr(int32(2)),
			Authority: []string{"sys:platform_admin", "sys:tenant_manager"},
		},
	},
	{
		Id:        trans.Ptr(int64(53)),
		ParentId:  trans.Ptr(int64(50)),
		Type:      resourceV1.Menu_MENU.Enum(),
		Name:      trans.Ptr("OperationAuditLog"),
		Path:      trans.Ptr("operation-audit-logs"),
		Component: trans.Ptr("app/log/operation_audit_log/index.vue"),
		CreatedAt: timeutil.TimeToTimestamppb(trans.Ptr(time.Now())),
		Meta: &resourceV1.MenuMeta{
			Title:     trans.Ptr("menu.log.operationAuditLog"),
			Icon:      trans.Ptr("lucide:shield-ellipsis"),
			Order:     trans.Ptr(int32(3)),
			Authority: []string{"sys:platform_admin", "sys:tenant_manager"},
		},
	},
	{
		Id:        trans.Ptr(int64(54)),
		ParentId:  trans.Ptr(int64(50)),
		Type:      resourceV1.Menu_MENU.Enum(),
		Name:      trans.Ptr("DataAccessAuditLog"),
		Path:      trans.Ptr("data-access-audit-logs"),
		Component: trans.Ptr("app/log/data_access_audit_log/index.vue"),
		CreatedAt: timeutil.TimeToTimestamppb(trans.Ptr(time.Now())),
		Meta: &resourceV1.MenuMeta{
			Title:     trans.Ptr("menu.log.dataAccessAuditLog"),
			Icon:      trans.Ptr("lucide:shield-check"),
			Order:     trans.Ptr(int32(4)),
			Authority: []string{"sys:platform_admin", "sys:tenant_manager"},
		},
	},
	{
		Id:        trans.Ptr(int64(55)),
		ParentId:  trans.Ptr(int64(50)),
		Type:      resourceV1.Menu_MENU.Enum(),
		Name:      trans.Ptr("PermissionAuditLog"),
		Path:      trans.Ptr("permission-audit-logs"),
		Component: trans.Ptr("app/log/permission_audit_log/index.vue"),
		CreatedAt: timeutil.TimeToTimestamppb(trans.Ptr(time.Now())),
		Meta: &resourceV1.MenuMeta{
			Title:     trans.Ptr("menu.log.permissionAuditLog"),
			Icon:      trans.Ptr("lucide:shield-alert"),
			Order:     trans.Ptr(int32(5)),
			Authority: []string{"sys:platform_admin", "sys:tenant_manager"},
		},
	},

	{
		Id:        trans.Ptr(int64(60)),
		ParentId:  nil,
		Type:      resourceV1.Menu_CATALOG.Enum(),
		Name:      trans.Ptr("System"),
		Path:      trans.Ptr("/system"),
		Redirect:  trans.Ptr("/system/menus"),
		Component: trans.Ptr("BasicLayout"),
		CreatedAt: timeutil.TimeToTimestamppb(trans.Ptr(time.Now())),
		Meta: &resourceV1.MenuMeta{
			Order:     trans.Ptr(int32(2005)),
			Title:     trans.Ptr("menu.system.moduleName"),
			Icon:      trans.Ptr("lucide:settings"),
			KeepAlive: trans.Ptr(true),
		},
	},
	{
		Id:        trans.Ptr(int64(61)),
		ParentId:  trans.Ptr(int64(60)),
		Type:      resourceV1.Menu_MENU.Enum(),
		Name:      trans.Ptr("MenuManagement"),
		Path:      trans.Ptr("menus"),
		Component: trans.Ptr("app/system/menu/index.vue"),
		CreatedAt: timeutil.TimeToTimestamppb(trans.Ptr(time.Now())),
		Meta: &resourceV1.MenuMeta{
			Title:     trans.Ptr("menu.system.menu"),
			Icon:      trans.Ptr("lucide:square-menu"),
			Order:     trans.Ptr(int32(1)),
			Authority: []string{"sys:platform_admin"},
		},
	},
	{
		Id:        trans.Ptr(int64(66)),
		ParentId:  trans.Ptr(int64(60)),
		Type:      resourceV1.Menu_MENU.Enum(),
		Name:      trans.Ptr("LoginPolicyManagement"),
		Path:      trans.Ptr("login-policies"),
		Component: trans.Ptr("app/system/login_policy/index.vue"),
		CreatedAt: timeutil.TimeToTimestamppb(trans.Ptr(time.Now())),
		Meta: &resourceV1.MenuMeta{
			Title:     trans.Ptr("menu.system.loginPolicy"),
			Icon:      trans.Ptr("lucide:shield-x"),
			Order:     trans.Ptr(int32(2)),
			Authority: []string{"sys:platform_admin"},
		},
	},
	{
		Id:        trans.Ptr(int64(72)),
		ParentId:  trans.Ptr(int64(60)),
		Type:      resourceV1.Menu_MENU.Enum(),
		Name:      trans.Ptr("IdentityProviderManagement"),
		Path:      trans.Ptr("identity-providers"),
		Component: trans.Ptr("app/system/identity_provider/index.vue"),
		CreatedAt: timeutil.TimeToTimestamppb(trans.Ptr(time.Now())),
		Meta: &resourceV1.MenuMeta{
			Title:     trans.Ptr("menu.system.identityProvider"),
			Icon:      trans.Ptr("lucide:key-round"),
			Order:     trans.Ptr(int32(3)),
			Authority: []string{"sys:platform_admin", "sys:tenant_manager"},
		},
	},
	// 企业目录同步（SCIM 令牌 / 出向推送目标 / 入向目录同步）
	{
		Id:        trans.Ptr(int64(68)),
		ParentId:  trans.Ptr(int64(60)),
		Type:      resourceV1.Menu_CATALOG.Enum(),
		Name:      trans.Ptr("ScimManagement"),
		Path:      trans.Ptr("scim"),
		Redirect:  trans.Ptr("/system/scim/tokens"),
		CreatedAt: timeutil.TimeToTimestamppb(trans.Ptr(time.Now())),
		Meta: &resourceV1.MenuMeta{
			Title:     trans.Ptr("menu.system.scim"),
			Icon:      trans.Ptr("lucide:scan-line"),
			Order:     trans.Ptr(int32(4)),
			Authority: []string{"sys:platform_admin", "sys:tenant_manager"},
		},
	},
	{
		Id:        trans.Ptr(int64(69)),
		ParentId:  trans.Ptr(int64(68)),
		Type:      resourceV1.Menu_MENU.Enum(),
		Name:      trans.Ptr("ScimTokenManagement"),
		Path:      trans.Ptr("tokens"),
		Component: trans.Ptr("app/system/scim/index.vue"),
		CreatedAt: timeutil.TimeToTimestamppb(trans.Ptr(time.Now())),
		Meta: &resourceV1.MenuMeta{
			Title:     trans.Ptr("menu.system.scimToken"),
			Icon:      trans.Ptr("lucide:key-square"),
			Order:     trans.Ptr(int32(1)),
			Authority: []string{"sys:platform_admin", "sys:tenant_manager"},
		},
	},
	{
		Id:        trans.Ptr(int64(70)),
		ParentId:  trans.Ptr(int64(68)),
		Type:      resourceV1.Menu_MENU.Enum(),
		Name:      trans.Ptr("ScimProvisionTargetManagement"),
		Path:      trans.Ptr("provision-targets"),
		Component: trans.Ptr("app/system/scim/provision-targets.vue"),
		CreatedAt: timeutil.TimeToTimestamppb(trans.Ptr(time.Now())),
		Meta: &resourceV1.MenuMeta{
			Title:     trans.Ptr("menu.system.scimProvisionTarget"),
			Icon:      trans.Ptr("lucide:send"),
			Order:     trans.Ptr(int32(2)),
			Authority: []string{"sys:platform_admin", "sys:tenant_manager"},
		},
	},
	{
		Id:        trans.Ptr(int64(71)),
		ParentId:  trans.Ptr(int64(68)),
		Type:      resourceV1.Menu_MENU.Enum(),
		Name:      trans.Ptr("DirectorySyncManagement"),
		Path:      trans.Ptr("directory-sync"),
		Component: trans.Ptr("app/system/scim/directory-sync.vue"),
		CreatedAt: timeutil.TimeToTimestamppb(trans.Ptr(time.Now())),
		Meta: &resourceV1.MenuMeta{
			Title:     trans.Ptr("menu.system.directorySync"),
			Icon:      trans.Ptr("lucide:refresh-cw"),
			Order:     trans.Ptr(int32(3)),
			Authority: []string{"sys:platform_admin", "sys:tenant_manager"},
		},
	},
	{
		Id:        trans.Ptr(int64(73)),
		ParentId:  trans.Ptr(int64(60)),
		Type:      resourceV1.Menu_MENU.Enum(),
		Name:      trans.Ptr("PeriodicTaskManagement"),
		Path:      trans.Ptr("periodic-tasks"),
		Component: trans.Ptr("app/system/periodic-task/index.vue"),
		CreatedAt: timeutil.TimeToTimestamppb(trans.Ptr(time.Now())),
		Meta: &resourceV1.MenuMeta{
			Title:     trans.Ptr("menu.system.periodicTask"),
			Icon:      trans.Ptr("lucide:timer"),
			Order:     trans.Ptr(int32(5)),
			Authority: []string{"sys:platform_admin"},
		},
	},
	{
		// 事件钩子（Hook/Action 扩展点）：配置 + 运行时可观测
		Id:        trans.Ptr(int64(74)),
		ParentId:  trans.Ptr(int64(60)),
		Type:      resourceV1.Menu_MENU.Enum(),
		Name:      trans.Ptr("HookObservability"),
		Path:      trans.Ptr("hooks"),
		Component: trans.Ptr("app/system/hook/index.vue"),
		CreatedAt: timeutil.TimeToTimestamppb(trans.Ptr(time.Now())),
		Meta: &resourceV1.MenuMeta{
			Title:     trans.Ptr("menu.system.hook"),
			Icon:      trans.Ptr("lucide:webhook"),
			Order:     trans.Ptr(int32(6)),
			Authority: []string{"sys:platform_admin", "sys:tenant_manager"},
		},
	},
	{
		// 自适应风控策略：观察模式 / 租户例外 / 风控事件
		Id:        trans.Ptr(int64(75)),
		ParentId:  trans.Ptr(int64(60)),
		Type:      resourceV1.Menu_MENU.Enum(),
		Name:      trans.Ptr("RiskPolicyManagement"),
		Path:      trans.Ptr("risk-policy"),
		Component: trans.Ptr("app/system/risk/index.vue"),
		CreatedAt: timeutil.TimeToTimestamppb(trans.Ptr(time.Now())),
		Meta: &resourceV1.MenuMeta{
			Title:     trans.Ptr("menu.system.riskPolicy"),
			Icon:      trans.Ptr("lucide:shield-alert"),
			Order:     trans.Ptr(int32(7)),
			Authority: []string{"sys:platform_admin", "sys:tenant_manager"},
		},
	},
	{
		// 在线会话监控：全量在线会话 + 强制下线（平台管理员专属）
		Id:        trans.Ptr(int64(76)),
		ParentId:  trans.Ptr(int64(60)),
		Type:      resourceV1.Menu_MENU.Enum(),
		Name:      trans.Ptr("SessionMonitor"),
		Path:      trans.Ptr("sessions"),
		Component: trans.Ptr("app/system/session_monitor/index.vue"),
		CreatedAt: timeutil.TimeToTimestamppb(trans.Ptr(time.Now())),
		Meta: &resourceV1.MenuMeta{
			Title:     trans.Ptr("menu.system.sessions"),
			Icon:      trans.Ptr("lucide:monitor-check"),
			Order:     trans.Ptr(int32(8)),
			Authority: []string{"sys:platform_admin"},
		},
	},
	{
		// 密码策略：复杂度规则（覆盖创建/修改/重置全部密码写入路径）
		Id:        trans.Ptr(int64(77)),
		ParentId:  trans.Ptr(int64(60)),
		Type:      resourceV1.Menu_MENU.Enum(),
		Name:      trans.Ptr("PasswordPolicyManagement"),
		Path:      trans.Ptr("password-policy"),
		Component: trans.Ptr("app/system/password_policy/index.vue"),
		CreatedAt: timeutil.TimeToTimestamppb(trans.Ptr(time.Now())),
		Meta: &resourceV1.MenuMeta{
			Title:     trans.Ptr("menu.system.passwordPolicy"),
			Icon:      trans.Ptr("lucide:lock-keyhole"),
			Order:     trans.Ptr(int32(9)),
			Authority: []string{"sys:platform_admin"},
		},
	},
	{
		// 监控告警：指标阈值规则 + 实时评估（越限发站内信）
		Id:        trans.Ptr(int64(78)),
		ParentId:  trans.Ptr(int64(60)),
		Type:      resourceV1.Menu_MENU.Enum(),
		Name:      trans.Ptr("MonitorAlertManagement"),
		Path:      trans.Ptr("monitor-alert"),
		Component: trans.Ptr("app/system/monitor_alert/index.vue"),
		CreatedAt: timeutil.TimeToTimestamppb(trans.Ptr(time.Now())),
		Meta: &resourceV1.MenuMeta{
			Title:     trans.Ptr("menu.system.monitorAlert"),
			Icon:      trans.Ptr("lucide:activity"),
			Order:     trans.Ptr(int32(10)),
			Authority: []string{"sys:platform_admin"},
		},
	},
	{
		// 回收站：软删行集中查询 / 恢复 / 彻底删除
		Id:        trans.Ptr(int64(79)),
		ParentId:  trans.Ptr(int64(60)),
		Type:      resourceV1.Menu_MENU.Enum(),
		Name:      trans.Ptr("RecycleBinManagement"),
		Path:      trans.Ptr("recycle-bin"),
		Component: trans.Ptr("app/system/recycle_bin/index.vue"),
		CreatedAt: timeutil.TimeToTimestamppb(trans.Ptr(time.Now())),
		Meta: &resourceV1.MenuMeta{
			Title:     trans.Ptr("menu.system.recycleBin"),
			Icon:      trans.Ptr("lucide:trash-2"),
			Order:     trans.Ptr(int32(11)),
			Authority: []string{"sys:platform_admin"},
		},
	},
	{
		// Scoped 管理 API 令牌：at_ 前缀 Bearer，scope 圈定可访问 API
		Id:        trans.Ptr(int64(80)),
		ParentId:  trans.Ptr(int64(60)),
		Type:      resourceV1.Menu_MENU.Enum(),
		Name:      trans.Ptr("ApiTokenManagement"),
		Path:      trans.Ptr("api-tokens"),
		Component: trans.Ptr("app/system/api_token/index.vue"),
		CreatedAt: timeutil.TimeToTimestamppb(trans.Ptr(time.Now())),
		Meta: &resourceV1.MenuMeta{
			Title:     trans.Ptr("menu.system.apiToken"),
			Icon:      trans.Ptr("lucide:token"),
			Order:     trans.Ptr(int32(12)),
			Authority: []string{"sys:platform_admin"},
		},
	},

	// 开发者域：API 管理 / 数据字典 / 任务调度 / 语言管理（自旧 System 域迁出）
	{
		Id:        trans.Ptr(int64(85)),
		ParentId:  nil,
		Type:      resourceV1.Menu_CATALOG.Enum(),
		Name:      trans.Ptr("Developer"),
		Path:      trans.Ptr("/developer"),
		Redirect:  trans.Ptr("/developer/apis"),
		Component: trans.Ptr("BasicLayout"),
		CreatedAt: timeutil.TimeToTimestamppb(trans.Ptr(time.Now())),
		Meta: &resourceV1.MenuMeta{
			Order:     trans.Ptr(int32(2007)),
			Title:     trans.Ptr("menu.developer.moduleName"),
			Icon:      trans.Ptr("lucide:terminal"),
			KeepAlive: trans.Ptr(true),
			Authority: []string{"sys:platform_admin", "sys:tenant_manager"},
		},
	},
	{
		Id:        trans.Ptr(int64(86)),
		ParentId:  trans.Ptr(int64(85)),
		Type:      resourceV1.Menu_MENU.Enum(),
		Name:      trans.Ptr("APIManagement"),
		Path:      trans.Ptr("apis"),
		Component: trans.Ptr("app/system/api/index.vue"),
		CreatedAt: timeutil.TimeToTimestamppb(trans.Ptr(time.Now())),
		Meta: &resourceV1.MenuMeta{
			Title:     trans.Ptr("menu.developer.api"),
			Icon:      trans.Ptr("lucide:route"),
			Order:     trans.Ptr(int32(1)),
			Authority: []string{"sys:platform_admin"},
		},
	},
	{
		Id:        trans.Ptr(int64(87)),
		ParentId:  trans.Ptr(int64(85)),
		Type:      resourceV1.Menu_MENU.Enum(),
		Name:      trans.Ptr("DictManagement"),
		Path:      trans.Ptr("dict"),
		Component: trans.Ptr("app/system/dict/index.vue"),
		CreatedAt: timeutil.TimeToTimestamppb(trans.Ptr(time.Now())),
		Meta: &resourceV1.MenuMeta{
			Title:     trans.Ptr("menu.developer.dict"),
			Icon:      trans.Ptr("lucide:library-big"),
			Order:     trans.Ptr(int32(2)),
			Authority: []string{"sys:platform_admin"},
		},
	},
	{
		Id:        trans.Ptr(int64(88)),
		ParentId:  trans.Ptr(int64(85)),
		Type:      resourceV1.Menu_MENU.Enum(),
		Name:      trans.Ptr("TaskManagement"),
		Path:      trans.Ptr("tasks"),
		Component: trans.Ptr("app/system/task/index.vue"),
		CreatedAt: timeutil.TimeToTimestamppb(trans.Ptr(time.Now())),
		Meta: &resourceV1.MenuMeta{
			Title:     trans.Ptr("menu.developer.task"),
			Icon:      trans.Ptr("lucide:list-todo"),
			Order:     trans.Ptr(int32(3)),
			Authority: []string{"sys:platform_admin", "sys:tenant_manager"},
		},
	},
	{
		Id:        trans.Ptr(int64(89)),
		ParentId:  trans.Ptr(int64(85)),
		Type:      resourceV1.Menu_MENU.Enum(),
		Name:      trans.Ptr("LanguageManagement"),
		Path:      trans.Ptr("languages"),
		Component: trans.Ptr("app/system/language/index.vue"),
		CreatedAt: timeutil.TimeToTimestamppb(trans.Ptr(time.Now())),
		Meta: &resourceV1.MenuMeta{
			Title:     trans.Ptr("menu.developer.language"),
			Icon:      trans.Ptr("lucide:globe"),
			Order:     trans.Ptr(int32(4)),
			Authority: []string{"sys:platform_admin"},
		},
	},

	// 应用管理域：OIDC 接入应用（client 注册表）的管理面
	{
		Id:        trans.Ptr(int64(90)),
		ParentId:  nil,
		Type:      resourceV1.Menu_CATALOG.Enum(),
		Name:      trans.Ptr("ApplicationManagement"),
		Path:      trans.Ptr("/application"),
		Redirect:  trans.Ptr("/application/applications"),
		Component: trans.Ptr("BasicLayout"),
		CreatedAt: timeutil.TimeToTimestamppb(trans.Ptr(time.Now())),
		Meta: &resourceV1.MenuMeta{
			Order:     trans.Ptr(int32(1999)),
			Title:     trans.Ptr("menu.application.moduleName"),
			Icon:      trans.Ptr("lucide:app-window"),
			Authority: []string{"sys:platform_admin"},
		},
	},
	{
		Id:        trans.Ptr(int64(91)),
		ParentId:  trans.Ptr(int64(90)),
		Type:      resourceV1.Menu_MENU.Enum(),
		Name:      trans.Ptr("ApplicationList"),
		Path:      trans.Ptr("applications"),
		Component: trans.Ptr("app/application/index.vue"),
		CreatedAt: timeutil.TimeToTimestamppb(trans.Ptr(time.Now())),
		Meta: &resourceV1.MenuMeta{
			Order:     trans.Ptr(int32(1)),
			Title:     trans.Ptr("menu.application.applications"),
			Icon:      trans.Ptr("lucide:blocks"),
			Authority: []string{"sys:platform_admin"},
		},
	},

	// 通知管理域：渠道配置、路由规则（事件 → 渠道）、投递台账、通知模板
	{
		Id:        trans.Ptr(int64(95)),
		ParentId:  nil,
		Type:      resourceV1.Menu_CATALOG.Enum(),
		Name:      trans.Ptr("NotificationManagement"),
		Path:      trans.Ptr("/notification"),
		Redirect:  trans.Ptr("/notification/channels"),
		Component: trans.Ptr("BasicLayout"),
		CreatedAt: timeutil.TimeToTimestamppb(trans.Ptr(time.Now())),
		Meta: &resourceV1.MenuMeta{
			Order:     trans.Ptr(int32(2006)),
			Title:     trans.Ptr("menu.notification.moduleName"),
			Icon:      trans.Ptr("lucide:bell-ring"),
			KeepAlive: trans.Ptr(true),
			Authority: []string{"sys:platform_admin", "sys:tenant_manager"},
		},
	},
	{
		Id:        trans.Ptr(int64(96)),
		ParentId:  trans.Ptr(int64(95)),
		Type:      resourceV1.Menu_MENU.Enum(),
		Name:      trans.Ptr("NotificationChannelManagement"),
		Path:      trans.Ptr("channels"),
		Component: trans.Ptr("app/notification/channel/index.vue"),
		CreatedAt: timeutil.TimeToTimestamppb(trans.Ptr(time.Now())),
		Meta: &resourceV1.MenuMeta{
			Order:     trans.Ptr(int32(1)),
			Title:     trans.Ptr("menu.notification.channels"),
			Icon:      trans.Ptr("lucide:mail"),
			Authority: []string{"sys:platform_admin"},
		},
	},
	{
		// 路由规则（事件 → 渠道 + 同步/异步）：投递时的唯一真相，删一行即停一条路由
		Id:        trans.Ptr(int64(97)),
		ParentId:  trans.Ptr(int64(95)),
		Type:      resourceV1.Menu_MENU.Enum(),
		Name:      trans.Ptr("NotificationRuleManagement"),
		Path:      trans.Ptr("rules"),
		Component: trans.Ptr("app/notification/rule/index.vue"),
		CreatedAt: timeutil.TimeToTimestamppb(trans.Ptr(time.Now())),
		Meta: &resourceV1.MenuMeta{
			Order:     trans.Ptr(int32(2)),
			Title:     trans.Ptr("menu.notification.rules"),
			Icon:      trans.Ptr("lucide:git-fork"),
			Authority: []string{"sys:platform_admin"},
		},
	},
	{
		// 投递台账：每次投递一行，是规则 + 渠道配置跑出来的结果，故排在两者之后
		Id:        trans.Ptr(int64(98)),
		ParentId:  trans.Ptr(int64(95)),
		Type:      resourceV1.Menu_MENU.Enum(),
		Name:      trans.Ptr("NotificationDeliveryManagement"),
		Path:      trans.Ptr("deliveries"),
		Component: trans.Ptr("app/notification/delivery/index.vue"),
		CreatedAt: timeutil.TimeToTimestamppb(trans.Ptr(time.Now())),
		Meta: &resourceV1.MenuMeta{
			Order:     trans.Ptr(int32(3)),
			Title:     trans.Ptr("menu.notification.deliveries"),
			Icon:      trans.Ptr("lucide:send"),
			Authority: []string{"sys:platform_admin"},
		},
	},
	{
		// 通知模板：可复用的标题/正文占位模板，发送方以 template_code 引用
		Id:        trans.Ptr(int64(99)),
		ParentId:  trans.Ptr(int64(95)),
		Type:      resourceV1.Menu_MENU.Enum(),
		Name:      trans.Ptr("NotificationTemplateManagement"),
		Path:      trans.Ptr("templates"),
		Component: trans.Ptr("app/notification/template/index.vue"),
		CreatedAt: timeutil.TimeToTimestamppb(trans.Ptr(time.Now())),
		Meta: &resourceV1.MenuMeta{
			Order:     trans.Ptr(int32(4)),
			Title:     trans.Ptr("menu.notification.templates"),
			Icon:      trans.Ptr("lucide:layout-template"),
			Authority: []string{"sys:platform_admin"},
		},
	},
}
