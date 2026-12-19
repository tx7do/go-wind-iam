package oidc

import (
	"testing"
	"time"

	jwt "github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"
)

func testIssuer(t *testing.T) *TokenIssuer {
	t.Helper()
	iss, err := NewTokenIssuer([]byte(DevSigningKeyPEM), "test-kid", "https://auth.example.com")
	require.NoError(t, err)
	return iss
}

func sourceClaims(iss *TokenIssuer) jwt.MapClaims {
	return jwt.MapClaims{
		"iss":       iss.issuer,
		"sub":       "42",
		"aud":       []string{"client-a"},
		"exp":       time.Now().Add(time.Hour).Unix(),
		"iat":       time.Now().Unix(),
		"scope":     "openid profile email",
		"typ":       "access_token",
		"tenant_id": float64(1),
		"roles":     []interface{}{"admin", "ops"},
	}
}

func TestValidateTokenExchangeRequest(t *testing.T) {
	require.NotNil(t, ValidateTokenExchangeRequest(nil))
	require.NotNil(t, ValidateTokenExchangeRequest(&TokenExchangeRequest{}))

	req := &TokenExchangeRequest{SubjectToken: "tok"}
	require.Nil(t, ValidateTokenExchangeRequest(req))
	require.Equal(t, TokenTypeAccessToken, req.SubjectTokenType)
	require.Equal(t, TokenTypeAccessToken, req.RequestedTokenType)

	bad := &TokenExchangeRequest{SubjectToken: "tok", SubjectTokenType: "urn:other"}
	require.NotNil(t, ValidateTokenExchangeRequest(bad))

	bad = &TokenExchangeRequest{SubjectToken: "tok", RequestedTokenType: "urn:other"}
	require.NotNil(t, ValidateTokenExchangeRequest(bad))
}

func TestNarrowScope(t *testing.T) {
	require.Equal(t, "profile", NarrowScope("openid profile email", "profile"))
	require.Equal(t, "openid email", NarrowScope("openid profile email", "openid email"))
	require.Equal(t, "", NarrowScope("openid profile", "admin"))
	require.Equal(t, "", NarrowScope("", "openid"))
}

func TestExchangeAccessToken_Defaults(t *testing.T) {
	iss := testIssuer(t)
	src := sourceClaims(iss)

	resp, err := iss.ExchangeAccessToken(src, &TokenExchangeRequest{
		SubjectToken:     "src",
		SubjectTokenType: TokenTypeAccessToken,
	}, time.Now())
	require.NoError(t, err)
	require.Equal(t, TokenExchangeIssuedType, resp.IssuedTokenType)
	require.Equal(t, "Bearer", resp.TokenType)
	require.Equal(t, "openid profile email", resp.Scope)
	require.NotEmpty(t, resp.AccessToken)

	// 新令牌可被同一签发器验签，身份与角色保持不变
	claims, err := iss.ParseAccessToken(resp.AccessToken)
	require.NoError(t, err)
	require.Equal(t, "42", claims["sub"])
	require.Equal(t, float64(1), claims["tenant_id"])
	require.Equal(t, true, claims["exchange"])
	require.Equal(t, "openid profile email", claims["scope"])

	act, ok := claims["act"].(map[string]interface{})
	require.True(t, ok)
	require.Equal(t, "42", act["sub"])

	// aud 沿用源
	require.Equal(t, []interface{}{"client-a"}, claims["aud"])
}

func TestExchangeAccessToken_NarrowScopeAndAudience(t *testing.T) {
	iss := testIssuer(t)
	src := sourceClaims(iss)

	resp, err := iss.ExchangeAccessToken(src, &TokenExchangeRequest{
		SubjectToken: "src",
		Scope:        "openid email",
		Audience:     "client-b",
		Resource:     "https://api.example.com",
	}, time.Now())
	require.NoError(t, err)
	require.Equal(t, "openid email", resp.Scope)

	claims, err := iss.ParseAccessToken(resp.AccessToken)
	require.NoError(t, err)
	require.Equal(t, []interface{}{"client-b"}, claims["aud"])
	require.Equal(t, "https://api.example.com", claims["resource"])
}

func TestExchangeAccessToken_ScopeEscalationRejected(t *testing.T) {
	iss := testIssuer(t)
	src := sourceClaims(iss)

	_, err := iss.ExchangeAccessToken(src, &TokenExchangeRequest{
		SubjectToken: "src",
		Scope:        "openid admin",
	}, time.Now())
	require.Error(t, err)
}

func TestExchangeAccessToken_NilSourceClaims(t *testing.T) {
	iss := testIssuer(t)
	_, err := iss.ExchangeAccessToken(nil, &TokenExchangeRequest{}, time.Now())
	require.Error(t, err)

	_, err = iss.ExchangeAccessToken(jwt.MapClaims{}, &TokenExchangeRequest{}, time.Now())
	require.Error(t, err)
}

func TestSupportedGrantTypesIncludesTokenExchange(t *testing.T) {
	require.Contains(t, SupportedGrantTypes(), GrantTypeTokenExchange)
}
