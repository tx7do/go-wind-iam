package service

import (
	"context"
	"strings"

	"github.com/go-kratos/kratos/v2/log"
	"github.com/tx7do/kratos-bootstrap/bootstrap"

	"go-wind-iam/app/core/service/internal/data"
	"go-wind-iam/pkg/branding"
	appViewer "go-wind-iam/pkg/entgo/viewer"
)

// BrandingService 登录页白标（品牌）解析。
//
// 解析顺序（社区版能力面）：
//  1. 租户表自带字段（name / logo_url）—— 开箱即用的最小白标；
//  2. pkg/branding 接缝（企业版进程装配时 SetProvider 注入）覆盖展示名 / Logo / 主色 / 独立域名。
//
// 约定：登录前（未认证态）调用，只允许返回展示类字段，不得携带任何敏感配置。
type BrandingService struct {
	log *log.Helper

	tenantRepo *data.TenantRepo

	// orgUnitRepo 组织单元仓储（B2B 组织级品牌覆盖；nil 时跳过）。
	orgUnitRepo *data.OrgUnitRepo
}

func NewBrandingService(ctx *bootstrap.Context, tenantRepo *data.TenantRepo) *BrandingService {
	return &BrandingService{
		log:        ctx.NewLoggerHelper("branding/service/core-service"),
		tenantRepo: tenantRepo,
	}
}

// Resolve 按租户编码解析登录页品牌。
// 租户不存在或解析失败时返回零值主题（调用方回退默认主题），不阻断登录。
func (s *BrandingService) Resolve(ctx context.Context, tenantCode string) branding.Theme {
	return s.ResolveFor(ctx, tenantCode, "")
}

// ResolveFor 组织感知解析（B2B 白标）：orgCode 非空时在该租户下取组织单元，
// 组织级品牌字段覆盖租户级（org > tenant > 企业版接缝 > 默认）。
// 解析失败静默回退租户主题（不阻断登录页渲染）。
func (s *BrandingService) ResolveFor(ctx context.Context, tenantCode, orgCode string) branding.Theme {
	ctx = appViewer.NewSystemViewerContext(ctx)

	var theme branding.Theme

	// 1) 租户表自带字段（含白标持久化字段：展示名 / 主色 / 独立登录域名）
	if tenantCode != "" && s.tenantRepo != nil {
		if tenant, err := s.tenantRepo.GetByCode(ctx, tenantCode); err == nil && tenant != nil {
			theme.DisplayName = strings.TrimSpace(tenant.GetName())
			theme.LogoURL = strings.TrimSpace(tenant.GetLogoUrl())
			if v := strings.TrimSpace(tenant.GetBrandDisplayName()); v != "" {
				theme.DisplayName = v
			}
			if v := strings.TrimSpace(tenant.GetBrandPrimaryColor()); v != "" {
				theme.PrimaryColor = v
			}
			if v := strings.TrimSpace(tenant.GetBrandLoginDomain()); v != "" {
				theme.LoginDomain = v
			}
		} else if err != nil && s.log != nil {
			s.log.Warnf("resolve branding tenant [%s] failed: %v", tenantCode, err)
		}
	}

	// 1.5) 组织级覆盖（B2B；org > tenant）
	if orgCode != "" && s.orgUnitRepo != nil && theme != (branding.Theme{}) {
		if tenantID := s.tenantIDOf(ctx, tenantCode); tenantID > 0 {
			if org, oerr := s.orgUnitRepo.GetByCode(ctx, tenantID, orgCode); oerr == nil && org != nil {
				if v := strings.TrimSpace(org.GetBrandDisplayName()); v != "" {
					theme.DisplayName = v
				}
				if v := strings.TrimSpace(org.GetBrandPrimaryColor()); v != "" {
					theme.PrimaryColor = v
				}
			}
		}
	}

	// 2) 企业版接缝覆盖（社区版为 Noop，恒返回零值）
	if override, err := branding.Resolve(ctx, tenantCode); err == nil {
		if v := strings.TrimSpace(override.DisplayName); v != "" {
			theme.DisplayName = v
		}
		if v := strings.TrimSpace(override.LogoURL); v != "" {
			theme.LogoURL = v
		}
		if v := strings.TrimSpace(override.PrimaryColor); v != "" {
			theme.PrimaryColor = v
		}
		if v := strings.TrimSpace(override.LoginDomain); v != "" {
			theme.LoginDomain = v
		}
	} else if err != nil && s.log != nil {
		s.log.Warnf("resolve branding provider for [%s] failed: %v", tenantCode, err)
	}

	return theme
}

// SetOrgUnitRepo 注入组织单元仓储（wiring 在构造完成后调用；nil 时跳过组织覆盖）。
func (s *BrandingService) SetOrgUnitRepo(r *data.OrgUnitRepo) { s.orgUnitRepo = r }

// tenantIDOf 由租户编码反查租户 ID（失败/未知返回 0）。
func (s *BrandingService) tenantIDOf(ctx context.Context, tenantCode string) int64 {
	if tenantCode == "" || s.tenantRepo == nil {
		return 0
	}
	t, err := s.tenantRepo.GetByCode(ctx, tenantCode)
	if err != nil || t == nil {
		return 0
	}
	return t.GetId()
}
