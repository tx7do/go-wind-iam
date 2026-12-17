package iam

import (
	"encoding/base64"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestPKCES256 PKCE S256 变换与 RFC 7636 附录 B 的固定用例对齐。
func TestPKCES256(t *testing.T) {
	// RFC 7636 Appendix B
	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	got := pkceS256(verifier)
	assert.Equal(t, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", got)
}

// TestNewVerifier 生成的串满足 PKCE verifier 语法(43~128,非保留字符)。
func TestNewVerifier(t *testing.T) {
	v, err := newVerifier()
	require.NoError(t, err)
	assert.Len(t, v, 43)
	assert.NotContains(t, v, "=")
	assert.Regexp(t, `^[A-Za-z0-9\-._~]+$`, v)
}

// TestParseRSAJWK JWKS n/e 解析为 RSA 公钥(与 backend/pkg/oidc BuildJWKS 对偶)。
func TestParseRSAJWK(t *testing.T) {
	nB64 := base64.RawURLEncoding.EncodeToString([]byte{0x01, 0x00, 0x01})
	eB64 := base64.RawURLEncoding.EncodeToString([]byte{0x01, 0x00, 0x01})
	pub, err := parseRSAJWK(nB64, eB64)
	require.NoError(t, err)
	assert.Equal(t, 65537, pub.E)
	// n = 0x010001 = 65537 → 17 位
	assert.Equal(t, 17, pub.N.BitLen())
}

// TestAudContains aud 单串/数组两种编码都识别(protojson 与 std json 差异面)。
func TestAudContains(t *testing.T) {
	assert.True(t, audContains("poc-app", "poc-app"))
	assert.True(t, audContains([]string{"a", "poc-app"}, "poc-app"))
	assert.True(t, audContains([]interface{}{"poc-app"}, "poc-app"))
	assert.False(t, audContains("other", "poc-app"))
}

// TestDiscoveryDecode Discovery 文档字段对齐(签发端金样:与 pkg/oidc 一致)。
func TestDiscoveryDecode(t *testing.T) {
	raw := `{
	  "issuer": "https://auth.example.com",
	  "authorization_endpoint": "https://auth.example.com/oauth2/v2/authorize",
	  "token_endpoint": "https://auth.example.com/oauth2/v2/token",
	  "userinfo_endpoint": "https://auth.example.com/userinfo",
	  "jwks_uri": "https://auth.example.com/jwks.json"
	}`
	var doc discoveryDocument
	require.NoError(t, json.Unmarshal([]byte(raw), &doc))
	assert.Equal(t, "https://auth.example.com", doc.Issuer)
	assert.Equal(t, "https://auth.example.com/oauth2/v2/token", doc.TokenEP)
}
