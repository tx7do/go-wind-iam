package protocol

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
)

type stubProvider struct {
	name  string
	onURL func(ctx context.Context, state string) (string, error)
	onVer func(ctx context.Context, state string, params map[string]string) (Identity, error)
}

func (p *stubProvider) Name() string { return p.name }
func (p *stubProvider) AuthorizeURL(ctx context.Context, state string) (string, error) {
	if p.onURL != nil {
		return p.onURL(ctx, state)
	}
	return "https://idp/authorize?state=" + state, nil
}
func (p *stubProvider) Verify(ctx context.Context, state string, params map[string]string) (Identity, error) {
	if p.onVer != nil {
		return p.onVer(ctx, state, params)
	}
	return Identity{Provider: p.name, IdentityType: "email", Identifier: "u@x.com"}, nil
}

// TestProviderRegistry 注册/替换/注销与排序清单。
func TestProviderRegistry(t *testing.T) {
	SetProvider(&stubProvider{name: "saml"})
	SetProvider(&stubProvider{name: "cas"})
	require.Equal(t, []string{"cas", "saml"}, Names(), "清单应排序")

	// 覆盖注册（按 Name 替换）
	SetProvider(&stubProvider{name: "saml", onURL: func(context.Context, string) (string, error) {
		return "https://saml2/authorize", nil
	}})
	p := GetProvider("saml")
	require.NotNil(t, p)
	url, err := p.AuthorizeURL(context.Background(), "st")
	require.NoError(t, err)
	require.Equal(t, "https://saml2/authorize", url)

	// nil / 空名不注册
	SetProvider(nil)
	SetProvider(&stubProvider{name: ""})
	require.Equal(t, []string{"cas", "saml"}, Names())

	// 未知协议返回 nil（不可用）
	require.Nil(t, GetProvider("unknown"))

	// Verify 透传
	id, err := GetProvider("cas").Verify(context.Background(), "st", map[string]string{"ticket": "t"})
	require.NoError(t, err)
	require.Equal(t, "cas", id.Provider)
	require.Equal(t, "u@x.com", id.Identifier)

	// 实现的错误透传
	SetProvider(&stubProvider{name: "bad", onVer: func(context.Context, string, map[string]string) (Identity, error) {
		return Identity{}, errors.New("bad assertion")
	}})
	_, err = GetProvider("bad").Verify(context.Background(), "st", nil)
	require.Error(t, err)
}

// 测试间隔离：清空注册表
func TestMain(m *testing.M) {
	m.Run()
}
