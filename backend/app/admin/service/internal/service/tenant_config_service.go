package service

import (
	"context"

	"github.com/go-kratos/kratos/v2/log"
	"github.com/tx7do/kratos-bootstrap/bootstrap"

	adminV1 "go-wind-iam/api/gen/go/admin/service/v1"
	identityV1 "go-wind-iam/api/gen/go/identity/service/v1"
)

// TenantConfigService 租户配置导出 / 导入（BFF 薄代理 core TenantConfigService）。
type TenantConfigService struct {
	adminV1.TenantConfigServiceHTTPServer

	log                      *log.Helper
	tenantConfigServiceClient identityV1.TenantConfigServiceClient
}

func NewTenantConfigService(
	ctx *bootstrap.Context,
	tenantConfigServiceClient identityV1.TenantConfigServiceClient,
) *TenantConfigService {
	return &TenantConfigService{
		log:                       ctx.NewLoggerHelper("tenant-config/admin"),
		tenantConfigServiceClient: tenantConfigServiceClient,
	}
}

// ExportTenantConfig 代理导出（租户管理员经 OPA 端点策略约束 tenant_id）。
func (s *TenantConfigService) ExportTenantConfig(ctx context.Context, req *identityV1.ExportTenantConfigRequest) (*identityV1.TenantConfigExport, error) {
	return s.tenantConfigServiceClient.ExportTenantConfig(ctx, req)
}

// ImportTenantConfig 代理导入（dry_run 校验与全量导入同权限面）。
func (s *TenantConfigService) ImportTenantConfig(ctx context.Context, req *identityV1.ImportTenantConfigRequest) (*identityV1.ImportTenantConfigResponse, error) {
	return s.tenantConfigServiceClient.ImportTenantConfig(ctx, req)
}
