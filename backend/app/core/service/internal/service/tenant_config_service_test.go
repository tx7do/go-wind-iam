package service

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// TestMaskSensitiveConfig 身份源 config 凭据键脱敏：命中置空、非 JSON 原样、无凭据键不动。
func TestMaskSensitiveConfig(t *testing.T) {
	out, masked := maskSensitiveConfig(`{"url":"ldaps://dc:636","bind_password":"s3cret","client_secret":"xyz"}`)
	require.True(t, masked)
	require.Contains(t, out, `"bind_password":""`)
	require.Contains(t, out, `"client_secret":""`)
	require.Contains(t, out, `ldaps://dc:636`)

	// camelCase 族（federation 身份源实况：E2E 抓过 demo-oidc-secret 漏脱敏）
	out5, masked5 := maskSensitiveConfig(`{"issuer":"https://sso","clientId":"c1","clientSecret":"demo-oidc-secret"}`)
	require.True(t, masked5)
	require.Contains(t, out5, `"clientSecret":""`)
	require.NotContains(t, out5, "demo-oidc-secret")

	// 大小写/下划线混排也命中
	_, masked6 := maskSensitiveConfig(`{"Bind_Password":"p"}`)
	require.True(t, masked6)

	out2, masked2 := maskSensitiveConfig(`{"url":"ldap://x"}`)
	require.False(t, masked2)
	require.Equal(t, `{"url":"ldap://x"}`, out2)

	out3, masked3 := maskSensitiveConfig("not-json")
	require.False(t, masked3)
	require.Equal(t, "not-json", out3)

	out4, masked4 := maskSensitiveConfig("")
	require.False(t, masked4)
	require.Empty(t, out4)
}
