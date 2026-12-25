package service

import (
	"testing"

	"github.com/stretchr/testify/require"

	"go-wind-iam/app/core/service/internal/data"
)

func TestNormalizeDCR(t *testing.T) {
	// 默认 authorization_code 缺 redirect_uris → 拒绝
	_, _, _, _, err := normalizeDCR(&DynamicClientRegistration{})
	require.Error(t, err)

	// 非法 grant_type → 拒绝
	_, _, _, _, err = normalizeDCR(&DynamicClientRegistration{
		GrantTypes:   []string{"password"},
		RedirectUris: []string{"https://app.example/cb"},
	})
	require.Error(t, err)

	// 不支持的 auth method → 拒绝
	_, _, _, _, err = normalizeDCR(&DynamicClientRegistration{
		GrantTypes:              []string{"client_credentials"},
		TokenEndpointAuthMethod: "private_key_jwt",
	})
	require.Error(t, err)

	// M2M client_credentials 无需 redirect_uris，补默认 scope=openid、authMethod=client_secret_basic
	redirects, grants, scopes, authMethod, err := normalizeDCR(&DynamicClientRegistration{
		GrantTypes: []string{"client_credentials"},
	})
	require.NoError(t, err)
	require.Empty(t, redirects)
	require.Equal(t, []string{"client_credentials"}, grants)
	require.Equal(t, []string{"openid"}, scopes)
	require.Equal(t, "client_secret_basic", authMethod)

	// 浏览器流完整规整与排序
	redirects, grants, scopes, authMethod, err = normalizeDCR(&DynamicClientRegistration{
		RedirectUris:            []string{" https://b.example/cb ", "", "https://a.example/cb"},
		GrantTypes:              []string{"refresh_token", "authorization_code"},
		Scope:                   "profile openid email",
		TokenEndpointAuthMethod: "none",
	})
	require.NoError(t, err)
	require.Equal(t, []string{"https://a.example/cb", "https://b.example/cb"}, redirects)
	require.Equal(t, []string{"authorization_code", "refresh_token"}, grants)
	require.Equal(t, []string{"email", "openid", "profile"}, scopes)
	require.Equal(t, "none", authMethod)
}

func TestDCRResultOf(t *testing.T) {
	res := dcrResultOf("https://sso.example", &data.DynamicClientRow{
		ClientID:          "dcr-123",
		ClientName:        "My App",
		RedirectUris:      []string{"https://app.example/cb"},
		GrantTypes:        []string{"authorization_code"},
		Scopes:            []string{"openid", "profile"},
		TokenEndpointAuth: "client_secret_basic",
	})
	require.Equal(t, "dcr-123", res.ClientID)
	require.Equal(t, "https://sso.example/oauth2/v2/register/dcr-123", res.RegistrationClientURI)
	require.Equal(t, "openid profile", res.Scope)
	require.Equal(t, []string{"code"}, res.ResponseTypes)
	require.Empty(t, res.ClientSecret)
	require.Empty(t, res.RegistrationAccessToken)
}
