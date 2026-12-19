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
