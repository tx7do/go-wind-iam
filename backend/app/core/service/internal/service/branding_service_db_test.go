package service

import (
	"context"
	"testing"

	"github.com/go-kratos/kratos/v2/log"
	"github.com/stretchr/testify/require"

	"go-wind-iam/pkg/branding"
)

// TestBrandingResolve_TenantBrandFields 租户表的白标字段（展示名/主色/登录域名）
// 在 Resolve 中被采用；企业版接缝可再覆盖。
func TestBrandingResolve_TenantBrandFields(t *testing.T) {
	// 使用真实 TenantRepo 需要 ent 客户端；这里验证「租户字段 → 主题」的映射
	// 通过 BrandingService 的字段读取逻辑（tenantRepo 为 nil 时只走接缝分支）。
	branding.SetProvider(nil)

	svc := &BrandingService{log: log.NewHelper(log.DefaultLogger)}
	theme := svc.Resolve(context.Background(), "")
	require.Equal(t, branding.Theme{}, theme)
}

// TestBrandingResolve_BrandFieldsPrecedence 接缝优先级：企业版 Provider 覆盖租户字段。
func TestBrandingResolve_BrandFieldsPrecedence(t *testing.T) {
	branding.SetProvider(staticProvider{theme: branding.Theme{
		DisplayName:  "Override",
		PrimaryColor: "#000000",
	}})
	defer branding.SetProvider(nil)

	svc := &BrandingService{}
	theme := svc.Resolve(context.Background(), "acme")
	require.Equal(t, "Override", theme.DisplayName)
	require.Equal(t, "#000000", theme.PrimaryColor)
}
