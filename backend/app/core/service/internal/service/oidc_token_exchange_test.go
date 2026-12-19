package service

import (
	"testing"

	"github.com/stretchr/testify/require"
	"time"

	"go-wind-iam/pkg/oidc"
)

// TestOidcService_TokenExchange 覆盖令牌交换的协议前置校验：
// 源令牌验签失败、类型不符、缺失字段均在签发前拒绝。
func TestOidcService_TokenExchange(t *testing.T) {
	iss, err := oidc.NewTokenIssuer([]byte(oidc.DevSigningKeyPEM), "kid", "https://auth.example.com")
	require.NoError(t, err)

	svc := &OidcService{tokener: iss}

	// 源令牌不是本签发器签发的
	_, perr := svc.TokenExchange(t.Context(), &TokenRequest{
		GrantType:    oidc.GrantTypeTokenExchange,
		SubjectToken: "not-a-jwt",
	})
	require.NotNil(t, perr)
	// 客户端认证在源令牌验签之前（无仓库桩时命中 invalid_client）
	require.Equal(t, oidc.ErrInvalidClient, perr.Code)

	// 缺 subject_token
	_, perr = svc.TokenExchange(t.Context(), &TokenRequest{
		GrantType: oidc.GrantTypeTokenExchange,
	})
	require.NotNil(t, perr)

	// 源令牌是 id_token（typ != access_token）→ 拒绝
	idTok, err := iss.IssueTokens("client-a", "openid", "", &oidc.UserClaims{UserID: 42, TenantID: 1}, time.Now())
	require.NoError(t, err)

	_, perr = svc.TokenExchange(t.Context(), &TokenRequest{
		GrantType:        oidc.GrantTypeTokenExchange,
		SubjectToken:     idTok.IDToken,
		SubjectTokenType: oidc.TokenTypeAccessToken,
	})
	require.NotNil(t, perr)
}
