package branding

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestNoopProvider 社区默认实现恒返回空主题（全部回退租户自带字段）。
func TestNoopProvider(t *testing.T) {
	theme, err := NoopProvider{}.Resolve(context.Background(), "t1")
	require.NoError(t, err)
	require.Empty(t, theme.DisplayName)
	require.Empty(t, theme.LogoURL)
	require.Empty(t, theme.PrimaryColor)
	require.Empty(t, theme.LoginDomain)
}

type stubBrandingProvider struct {
	theme Theme
}

func (p stubBrandingProvider) Resolve(_ context.Context, _ string) (Theme, error) {
	return p.theme, nil
}

// TestBrandingLifecycle 默认 Noop → 注入后生效 → nil 重置回 Noop。
func TestBrandingLifecycle(t *testing.T) {
	require.False(t, IsConfigured(), "默认 Noop")

	SetProvider(stubBrandingProvider{theme: Theme{DisplayName: "Acme", PrimaryColor: "#000"}})
	require.True(t, IsConfigured())
	theme, err := Resolve(context.Background(), "t1")
	require.NoError(t, err)
	require.Equal(t, "Acme", theme.DisplayName)

	SetProvider(nil)
	require.False(t, IsConfigured())
	theme, err = Resolve(context.Background(), "t1")
	require.NoError(t, err)
	require.Empty(t, theme.DisplayName)
}
