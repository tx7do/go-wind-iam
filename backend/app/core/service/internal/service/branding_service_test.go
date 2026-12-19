package service

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"go-wind-iam/pkg/branding"
)

// TestBrandingResolve_NoTenantCode 未指定租户编码时返回空主题（调用方回退默认主题）。
func TestBrandingResolve_NoTenantCode(t *testing.T) {
	svc := &BrandingService{}
	theme := svc.Resolve(context.Background(), "")
	require.Equal(t, branding.Theme{}, theme)
}

// TestBrandingResolve_ProviderOverride 企业版接缝（SetProvider）覆盖租户表字段。
func TestBrandingResolve_ProviderOverride(t *testing.T) {
	branding.SetProvider(staticProvider{theme: branding.Theme{
		DisplayName:  "Acme IDP",
		LogoURL:      "https://cdn.example.com/logo.png",
		PrimaryColor: "#ff6600",
		LoginDomain:  "idp.acme.com",
	}})
	defer branding.SetProvider(nil)

	svc := &BrandingService{}
	theme := svc.Resolve(context.Background(), "acme")

	require.Equal(t, "Acme IDP", theme.DisplayName)
	require.Equal(t, "https://cdn.example.com/logo.png", theme.LogoURL)
	require.Equal(t, "#ff6600", theme.PrimaryColor)
	require.Equal(t, "idp.acme.com", theme.LoginDomain)
}

// TestBrandingResolve_ProviderErrorFallback 接缝报错时静默回退，不阻断登录。
func TestBrandingResolve_ProviderErrorFallback(t *testing.T) {
	branding.SetProvider(staticProvider{err: context.DeadlineExceeded})
	defer branding.SetProvider(nil)

	svc := &BrandingService{}
	theme := svc.Resolve(context.Background(), "acme")
	require.Equal(t, branding.Theme{}, theme)
}

type staticProvider struct {
	theme branding.Theme
	err   error
}

func (p staticProvider) Resolve(context.Context, string) (branding.Theme, error) {
	return p.theme, p.err
}
