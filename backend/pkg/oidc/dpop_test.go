package oidc

import (
	"crypto/rand"
	"crypto/rsa"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"
)

func TestParseDPoPProof_EC256(t *testing.T) {
	key, err := NewDPoPKey()
	require.NoError(t, err)

	now := time.Now()
	proof, err := SignDPoPProof(key, "POST", "https://auth.example.com/oauth2/v2/token", "jti-1", "", now)
	require.NoError(t, err)

	parsed, err := ParseDPoPProof(proof, "POST", "https://auth.example.com/oauth2/v2/token", now)
	require.NoError(t, err)
	require.Equal(t, "jti-1", parsed.JTI)
	require.Equal(t, "POST", parsed.HTM)
	require.NotEmpty(t, parsed.JKT)
	require.Empty(t, parsed.ATH)

	// 指纹与直接计算一致
	jkt, err := JWKThumbprint(key.Public())
	require.NoError(t, err)
	require.Equal(t, jkt, parsed.JKT)
}

func TestParseDPoPProof_RS256(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	now := time.Now()
	proof, err := SignDPoPProof(key, "GET", "https://api.example.com/thing", "jti-2", "access-token", now)
	require.NoError(t, err)

	parsed, err := ParseDPoPProof(proof, "GET", "https://api.example.com/thing", now)
	require.NoError(t, err)
	require.True(t, VerifyAccessTokenHash(parsed, "access-token"))
	require.False(t, VerifyAccessTokenHash(parsed, "other-token"))
}

func TestParseDPoPProof_Mismatch(t *testing.T) {
	key, err := NewDPoPKey()
	require.NoError(t, err)
	now := time.Now()

	proof, err := SignDPoPProof(key, "POST", "https://auth.example.com/oauth2/v2/token", "jti-3", "", now)
	require.NoError(t, err)

	// 方法不匹配
	_, err = ParseDPoPProof(proof, "GET", "https://auth.example.com/oauth2/v2/token", now)
	require.Error(t, err)

	// URI 不匹配
	_, err = ParseDPoPProof(proof, "POST", "https://auth.example.com/oauth2/v2/other", now)
	require.Error(t, err)

	// 证明过期
	_, err = ParseDPoPProof(proof, "POST", "https://auth.example.com/oauth2/v2/token", now.Add(DPoPProofLifetime+time.Minute))
	require.Error(t, err)

	// 空证明
	_, err = ParseDPoPProof("", "POST", "https://auth.example.com/oauth2/v2/token", now)
	require.Error(t, err)
}

func TestParseDPoPProof_RejectsTampered(t *testing.T) {
	key, err := NewDPoPKey()
	require.NoError(t, err)
	now := time.Now()
	proof, err := SignDPoPProof(key, "POST", "https://auth.example.com/oauth2/v2/token", "jti-4", "", now)
	require.NoError(t, err)

	// 篡改签名段
	tampered := proof[:len(proof)-4] + "AAAA"
	_, err = ParseDPoPProof(tampered, "POST", "https://auth.example.com/oauth2/v2/token", now)
	require.Error(t, err)
}

func TestNormalizeHTU(t *testing.T) {
	require.Equal(t, "https://a.example.com/p", normalizeHTU("https://a.example.com/p?x=1#f"))
	require.Equal(t, "https://a.example.com/p", normalizeHTU("https://a.example.com/p/"))
}

func TestJWKThumbprint_ECAndRSA(t *testing.T) {
	ec, err := NewDPoPKey()
	require.NoError(t, err)
	jkt1, err := JWKThumbprint(ec.Public())
	require.NoError(t, err)
	require.Len(t, jkt1, 43)

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	jkt2, err := JWKThumbprint(rsaKey.Public())
	require.NoError(t, err)
	require.NotEqual(t, jkt1, jkt2)
}

// TestParseDPoPProof_NonceClaim 带 nonce 声明的证明被解析出来（P20 DPoP-Nonce 挑战）。
func TestParseDPoPProof_NonceClaim(t *testing.T) {
	key, err := NewDPoPKey()
	require.NoError(t, err)

	now := time.Now()
	claims := jwt.MapClaims{
		"htm":   "POST",
		"htu":   "https://as.example.com/token",
		"iat":   now.Unix(),
		"jti":   "jti-nonce-1",
		"nonce": "challenge-value",
	}
	token := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	// DPoP 证明的公钥经 jwk 头传递（与 SignDPoPProof 一致）,缺失则验签失败。
	token.Header["typ"] = DPoPJWTType
	token.Header["jwk"] = publicKeyToJWKMap(key.Public())
	signed, err := token.SignedString(key)
	require.NoError(t, err)

	parsed, err := ParseDPoPProof(signed, "POST", "https://as.example.com/token", now)
	require.NoError(t, err)
	require.Equal(t, "challenge-value", parsed.Nonce)
}
