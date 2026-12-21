package service

import (
	"context"

	"google.golang.org/protobuf/types/known/emptypb"

	"github.com/go-kratos/kratos/v2/log"

	paginationV1 "github.com/tx7do/go-crud/api/gen/go/pagination/v1"
	"github.com/tx7do/go-utils/trans"
	"github.com/tx7do/kratos-bootstrap/bootstrap"

	adminV1 "go-wind-iam/api/gen/go/admin/service/v1"
	authenticationV1 "go-wind-iam/api/gen/go/authentication/service/v1"
	identityV1 "go-wind-iam/api/gen/go/identity/service/v1"
	permissionV1 "go-wind-iam/api/gen/go/permission/service/v1"

	"go-wind-iam/pkg/authflow"
	"go-wind-iam/pkg/captcha"
	"go-wind-iam/pkg/middleware/auth"
)

type TenantService struct {
	adminV1.TenantServiceHTTPServer

	log *log.Helper

	userServiceClient           identityV1.UserServiceClient
	userCredentialServiceClient authenticationV1.UserCredentialServiceClient
	tenantServiceClient         identityV1.TenantServiceClient
	roleServiceClient           permissionV1.RoleServiceClient
	orgUnitServiceClient        identityV1.OrgUnitServiceClient
	// captchaCfgFn 登录页人机校验配置现读（authenticator.yaml captcha 段；
	// nil 视为未启用）。wiring 构造后注入。
	captchaCfgFn func() captcha.Config
}

func NewTenantService(
	ctx *bootstrap.Context,
	userServiceClient identityV1.UserServiceClient,
	userCredentialServiceClient authenticationV1.UserCredentialServiceClient,
	tenantServiceClient identityV1.TenantServiceClient,
	roleServiceClient permissionV1.RoleServiceClient,
	orgUnitServiceClient identityV1.OrgUnitServiceClient,
) *TenantService {
	svc := &TenantService{
		log:                         ctx.NewLoggerHelper("tenant/service/admin-service"),
		userServiceClient:           userServiceClient,
		userCredentialServiceClient: userCredentialServiceClient,
		tenantServiceClient:         tenantServiceClient,
		roleServiceClient:           roleServiceClient,
		orgUnitServiceClient:        orgUnitServiceClient,
	}

	svc.init()

	return svc
}

func (s *TenantService) init() {
}

func (s *TenantService) List(ctx context.Context, req *paginationV1.PagingRequest) (*identityV1.ListTenantResponse, error) {
	resp, err := s.tenantServiceClient.List(ctx, req)
	if err != nil {
		return nil, err
	}

	return resp, nil
}

func (s *TenantService) Count(ctx context.Context, req *paginationV1.PagingRequest) (*identityV1.CountTenantResponse, error) {
	return s.tenantServiceClient.Count(ctx, req)
}

func (s *TenantService) Get(ctx context.Context, req *identityV1.GetTenantRequest) (*identityV1.Tenant, error) {
	resp, err := s.tenantServiceClient.Get(ctx, req)
	if err != nil {
		return nil, err
	}

	return resp, nil
}

func (s *TenantService) Create(ctx context.Context, req *identityV1.CreateTenantRequest) (*emptypb.Empty, error) {
	if req.Data == nil {
		return nil, adminV1.ErrorBadRequest("invalid parameter")
	}

	// 获取操作人信息
	operator, err := auth.FromContext(ctx)
	if err != nil {
		return nil, err
	}

	req.Data.CreatedBy = trans.Ptr(operator.UserId)

	// 租户管理是平台专用功能：租户与套餐同登记在 MODULE_TENANT（租户自助用量
	// 使其常态在白名单内），闸门缺失时租户操作者可改任意租户的套餐/到期/状态。
	if err = requirePlatformAdmin(ctx, s.log, "tenant management"); err != nil {
		return nil, err
	}

	if _, err = s.tenantServiceClient.Create(ctx, req); err != nil {
		return nil, err
	}

	return &emptypb.Empty{}, nil
}

func (s *TenantService) Update(ctx context.Context, req *identityV1.UpdateTenantRequest) (*emptypb.Empty, error) {
	if req.Data == nil {
		return nil, adminV1.ErrorBadRequest("invalid parameter")
	}

	// 获取操作人信息
	operator, err := auth.FromContext(ctx)
	if err != nil {
		return nil, err
	}

	req.Data.Id = trans.Ptr(req.GetId())

	req.Data.UpdatedBy = trans.Ptr(operator.GetUserId())
	if req.UpdateMask != nil {
		req.UpdateMask.Paths = append(req.UpdateMask.Paths, "updated_by")
	}

	// 租户表没有 tenant_id 列、无法靠数据层隔离挡跨租户篡改，仅平台管理员可改。
	if err = requirePlatformAdmin(ctx, s.log, "tenant management"); err != nil {
		return nil, err
	}

	return s.tenantServiceClient.Update(ctx, req)
}

func (s *TenantService) Delete(ctx context.Context, req *identityV1.DeleteTenantRequest) (*emptypb.Empty, error) {
	if err := requirePlatformAdmin(ctx, s.log, "tenant management"); err != nil {
		return nil, err
	}

	return s.tenantServiceClient.Delete(ctx, req)
}

func (s *TenantService) TenantExists(ctx context.Context, req *identityV1.TenantExistsRequest) (*identityV1.TenantExistsResponse, error) {
	return s.tenantServiceClient.TenantExists(ctx, req)
}

// GetBranding 查询登录页品牌（公开接口；按 ?code=<租户编码> 返回租户的白标
// 主题字段 + 登录页人机校验配置）。
//
// 只暴露展示类字段与 site_key（公开键），不含任何 secret 类敏感配置；
// 租户不存在时返回空对象，前端回退默认主题（不报错，避免登录页白屏）。
func (s *TenantService) GetBranding(ctx context.Context, req *adminV1.GetBrandingRequest) (*adminV1.BrandingResponse, error) {
	resp := &adminV1.BrandingResponse{}

	// 登录页人机校验配置（enabled=false/无段=不渲染 widget；secret 永不外发）。
	// 独立于租户查询——无租户编码（平台默认登录页）同样需要配置。
	if s.captchaCfgFn != nil {
		cfg := s.captchaCfgFn()
		resp.Captcha = &adminV1.CaptchaChallengeConfig{
			Enabled:  cfg.Enabled,
			Provider: cfg.Provider,
			SiteKey:  cfg.SiteKey,
		}
	}

	if req == nil || req.GetCode() == "" {
		return resp, nil
	}

	tenant, err := s.tenantServiceClient.Get(ctx, &identityV1.GetTenantRequest{
		QueryBy: &identityV1.GetTenantRequest_Code{Code: req.GetCode()},
	})
	if err == nil && tenant != nil {
		resp.TenantCode = tenantDeref(tenant.Code)
		resp.DisplayName = tenantDeref(tenant.BrandDisplayName)
		resp.LogoUrl = tenantDeref(tenant.LogoUrl)
		resp.PrimaryColor = tenantDeref(tenant.BrandPrimaryColor)
		resp.LoginDomain = tenantDeref(tenant.BrandLoginDomain)

		// B2B 组织级覆盖（org 编码非空时；组织字段 > 租户字段）
		if orgCode := req.GetOrg(); orgCode != "" && s.orgUnitServiceClient != nil {
			if org, oerr := s.orgUnitServiceClient.GetByCode(ctx, &identityV1.GetOrgUnitByCodeRequest{
				TenantId: tenant.GetId(),
				Code:     orgCode,
			}); oerr == nil && org != nil {
				if v := org.GetBrandDisplayName(); v != "" {
					resp.DisplayName = v
				}
				if v := org.GetBrandPrimaryColor(); v != "" {
					resp.PrimaryColor = v
				}
			}
		}
		// 认证流编排：租户 captcha=off 时不下发 widget（与 core 登录链免校验同口径）
		if authflow.Parse(tenant.GetAuthFlowJson()).CaptchaOff() && resp.Captcha != nil {
			resp.Captcha.Enabled = false
		}
	}

	return resp, nil
}

// SetCaptchaCfgFn 注入 captcha 配置加载函数（wiring 构造完成后调用）。
func (s *TenantService) SetCaptchaCfgFn(fn func() captcha.Config) {
	s.captchaCfgFn = fn
}

func (s *TenantService) CreateTenantWithAdminUser(ctx context.Context, req *identityV1.CreateTenantWithAdminUserRequest) (*emptypb.Empty, error) {
	if err := requirePlatformAdmin(ctx, s.log, "tenant management"); err != nil {
		return nil, err
	}

	if req.Tenant == nil || req.User == nil {
		s.log.Error("invalid parameter: tenant or user is nil", req)
		return nil, adminV1.ErrorBadRequest("invalid parameter")
	}

	// 获取操作人信息
	operator, err := auth.FromContext(ctx)
	if err != nil {
		return nil, err
	}

	req.Tenant.CreatedBy = trans.Ptr(operator.UserId)
	req.User.CreatedBy = trans.Ptr(operator.UserId)

	req.OperatorUserId = trans.Ptr(operator.GetUserId())

	return s.tenantServiceClient.CreateTenantWithAdminUser(ctx, req)
}

// tenantDeref 空指针安全解引用（identity Tenant 的白标字段为 optional string）。
func tenantDeref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}
