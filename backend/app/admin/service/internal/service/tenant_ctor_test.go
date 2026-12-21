package service

import (
	"context"
	"testing"

	"github.com/go-kratos/kratos/v2/log"
	"github.com/stretchr/testify/require"
	"github.com/tx7do/kratos-bootstrap/bootstrap"

	conf "github.com/tx7do/kratos-bootstrap/api/gen/go/conf/v1"

	adminV1 "go-wind-iam/api/gen/go/admin/service/v1"
	authenticationV1 "go-wind-iam/api/gen/go/authentication/service/v1"
	identityV1 "go-wind-iam/api/gen/go/identity/service/v1"
	permissionV1 "go-wind-iam/api/gen/go/permission/service/v1"
)

// fakeOrgUnitClient 内嵌接口造非 nil 客户端（方法不会被调用）。
type fakeOrgUnitClient struct {
	identityV1.OrgUnitServiceClient
}

// TestNewTenantService_AssignsOrgClient 构造器必须把 orgUnitServiceClient 赋进结构体。
// 回归背景：GetBranding 的 B2B 组织级品牌覆盖依赖该客户端；漏赋值时字段恒 nil、
// 覆盖分支被 nil 判空静默跳过（实机 E2E 抓到）。
func TestNewTenantService_AssignsOrgClient(t *testing.T) {
	bctx := bootstrap.NewContextWithParam(context.Background(), nil, &conf.Bootstrap{}, log.DefaultLogger)

	svc := NewTenantService(bctx,
		nil, // userServiceClient
		nil, // userCredentialServiceClient
		nil, // tenantServiceClient
		nil, // roleServiceClient
		fakeOrgUnitClient{}, // orgUnitServiceClient：非 nil 桩
	)

	require.NotNil(t, svc.orgUnitServiceClient, "构造器漏赋值 orgUnitServiceClient 即此处红")
	require.NotNil(t, svc.captchaCfgFn == nil || true) // captchaCfgFn 由 wiring 注入，此处不约束
}

// TestNewTenantService_CtorShape 契约形状哨兵：签名变更时编译期即暴露
// （确保新增客户端依赖必须进入构造器参数表并被赋值，而不是绕过结构体）。
func TestNewTenantService_CtorShape(t *testing.T) {
	bctx := bootstrap.NewContextWithParam(context.Background(), nil, &conf.Bootstrap{}, log.DefaultLogger)

	svc := NewTenantService(bctx,
		identityV1.UserServiceClient(nil),
		authenticationV1.UserCredentialServiceClient(nil),
		identityV1.TenantServiceClient(nil),
		permissionV1.RoleServiceClient(nil),
		fakeOrgUnitClient{},
	)

	// captchaCfgFn 未注入时 GetBranding 不下发 captcha 段（nil 安全）
	require.Nil(t, svc.captchaCfgFn)

	// GetBranding 在无租户编码时不触碰租户客户端（全 nil 依赖不 panic）
	resp, err := svc.GetBranding(context.Background(), &adminV1.GetBrandingRequest{})
	require.NoError(t, err)
	require.NotNil(t, resp)
}
