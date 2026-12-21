package oidc

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	jwt "github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"
)

// TestNewDiscoveryDocument Discovery 文档端点全部为绝对 URL 且指向 issuer。
func TestNewDiscoveryDocument(t *testing.T) {
	doc := NewDiscoveryDocument("https://auth.example.com")
	require.Equal(t, "https://auth.example.com", doc.Issuer)
	require.True(t, strings.HasPrefix(doc.AuthorizationEndpoint, "https://auth.example.com"))
	require.True(t, strings.HasPrefix(doc.TokenEndpoint, "https://auth.example.com"))
	require.True(t, strings.HasPrefix(doc.UserInfoEndpoint, "https://auth.example.com"))
	require.True(t, strings.HasPrefix(doc.JWKSURI, "https://auth.example.com"))
	require.NotEmpty(t, doc.ResponseTypesSupported)
	require.NotEmpty(t, doc.GrantTypesSupported)

	// RFC 7009:revocation_endpoint 必须在 discovery 声明且为绝对 URL
	require.Equal(t, "https://auth.example.com/oauth2/v2/revoke", doc.RevocationEndpoint)

	// JSON 序列化冒烟
	raw, err := json.Marshal(doc)
	require.NoError(t, err)
	require.Contains(t, string(raw), `"issuer"`)
	require.Contains(t, string(raw), `"revocation_endpoint"`)
}

// TestIssueTokensSidClaim RFC 7009 吊销句柄:SessionID 进 access_token 的 sid,
// 不进 id_token;未设置时不出现 sid 键(令牌形状稳定)。
func TestIssueTokensSidClaim(t *testing.T) {
	iss, err := NewTokenIssuer([]byte(DevSigningKeyPEM), "test-kid", "https://auth.example.com")
	require.NoError(t, err)

	resp, err := iss.IssueTokens("app-1", "openid profile", "", &UserClaims{
		UserID:    42,
		TenantID:  1,
		Username:  "alice",
		RoleCodes: []string{"editor"},
		SessionID: "sess-abc",
	}, time.Now())
	require.NoError(t, err)

	atClaims, err := iss.ParseAccessToken(resp.AccessToken)
	require.NoError(t, err)
	require.Equal(t, "sess-abc", atClaims["sid"])

	idTok, err := jwt.Parse(resp.IDToken, func(tk *jwt.Token) (any, error) { return iss.PublicKey(), nil })
	require.NoError(t, err)
	require.True(t, idTok.Valid)
	idClaims := idTok.Claims.(jwt.MapClaims)
	_, hasSid := idClaims["sid"]
	require.False(t, hasSid, "sid 是 OP 内部吊销句柄,不得进 id_token")

	// 未设置 SessionID:access_token 无 sid 键
	resp2, err := iss.IssueTokens("app-1", "openid", "", &UserClaims{UserID: 42, TenantID: 1}, time.Now())
	require.NoError(t, err)
	at2, err := iss.ParseAccessToken(resp2.AccessToken)
	require.NoError(t, err)
	_, hasSid = at2["sid"]
	require.False(t, hasSid)
}

// TestWriteErrorAndTokenResponse 协议错误/令牌响应的 JSON 形状与 no-store 头。
func TestWriteErrorAndTokenResponse(t *testing.T) {
	rec := httptest.NewRecorder()
	WriteError(rec, NewProtocolError(ErrInvalidGrant, "bad grant", 400))
	require.Equal(t, 400, rec.Code)
	require.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
	var errBody map[string]string
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &errBody))
	require.Equal(t, ErrInvalidGrant, errBody["error"])
	require.Equal(t, "bad grant", errBody["error_description"])

	rec2 := httptest.NewRecorder()
	WriteTokenResponse(rec2, &TokenResponse{AccessToken: "at", TokenType: "bearer", ExpiresIn: 3600})
	require.Equal(t, "no-store", rec2.Header().Get("Cache-Control"))
	var tok map[string]any
	require.NoError(t, json.Unmarshal(rec2.Body.Bytes(), &tok))
	require.Equal(t, "at", tok["access_token"])
}

// TestPKCE S256 challenge 与校验全分支（RFC 7636 附录 B 向量）。
func TestPKCE(t *testing.T) {
	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	challenge := pkceS256Challenge(verifier)
	require.Equal(t, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", challenge)

	require.True(t, VerifyPKCE(challenge, "S256", verifier))
	require.False(t, VerifyPKCE(challenge, "S256", "wrong-verifier-43-chars-aaaaaaaaaaaaaaaaaa"))
	require.False(t, VerifyPKCE(challenge, "plain", verifier), "S256 challenge 与 plain 比对应失败")
	require.False(t, VerifyPKCE("", "S256", verifier))
	require.False(t, VerifyPKCE(challenge, "S256", ""))
	// verifier 语法边界：过短 / 过长
	require.False(t, VerifyPKCE(challenge, "S256", "short"))
	require.False(t, VerifyPKCE(challenge, "S256", strings.Repeat("a", 129)))
	long := strings.Repeat("a", 43)
	require.True(t, VerifyPKCE(pkceS256Challenge(long), "S256", long))
}

// TestKeysGenerateAndJWKS 密钥生成/解析/JWKS 构建回环。
func TestKeysGenerateAndJWKS(t *testing.T) {
	privatePEM, publicPEM, err := GenerateKeyPEM()
	require.NoError(t, err)
	require.Contains(t, privatePEM, "PRIVATE KEY")
	require.Contains(t, publicPEM, "PUBLIC KEY")

	key, err := ParsePrivateKeyPEM([]byte(privatePEM))
	require.NoError(t, err)
	require.NotNil(t, key, "默认生成 RSA 私钥")

	// 坏 PEM 报错
	_, err = ParsePrivateKeyPEM([]byte("not-a-pem"))
	require.Error(t, err)

	jwks, err := BuildJWKS(&key.PublicKey, "test-kid")
	require.NoError(t, err)
	require.Contains(t, string(jwks), `"kty":"RSA"`)
	require.Contains(t, string(jwks), `"kid":"test-kid"`)

	// MarshalJWK（DPoP 证明头用）：EC/RSA 两型
	jwkMap, err := MarshalJWK(&key.PublicKey)
	require.NoError(t, err)
	require.NotEmpty(t, jwkMap)
}

// TestClientCertContext mTLS 证书指纹的 context 注入/回读。
func TestClientCertContext(t *testing.T) {
	ctx := WithClientCertThumbprint(t.Context(), "abc123")
	require.Equal(t, "abc123", ClientCertThumbprintFromContext(ctx))
	require.Empty(t, ClientCertThumbprintFromContext(t.Context()), "未注入返回空")
}
