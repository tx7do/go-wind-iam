package data

import (
	"context"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/go-kratos/kratos/v2/log"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tx7do/go-utils/trans"
	"google.golang.org/protobuf/types/known/durationpb"

	conf "github.com/tx7do/kratos-bootstrap/api/gen/go/conf/v1"
	"github.com/tx7do/kratos-bootstrap/bootstrap"

	authenticationV1 "go-wind-iam/api/gen/go/authentication/service/v1"
	oidcLib "go-wind-iam/pkg/oidc"
)

// newTestAuthenticator 构造带内存 redis 的 Authenticator，供 DPoP 校验测试使用。
func newTestAuthenticator(t *testing.T) (*Authenticator, *miniredis.Miniredis) {
	t.Helper()
	mr, err := miniredis.Run()
	require.NoError(t, err)
	t.Cleanup(mr.Close)

	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	cfg := &conf.Bootstrap{
		Server: &conf.Server{
			Rest: &conf.Server_REST{
				Middleware: &conf.Middleware{
					Auth: &conf.Middleware_Auth{Method: "HS256", Key: "some_api_key"},
				},
			},
		},
		Data: &conf.Data{Redis: &conf.Data_Redis{Addr: mr.Addr()}},
	}
	bctx := bootstrap.NewContextWithParam(context.Background(), &conf.AppInfo{}, cfg, log.DefaultLogger)

	cache := NewUserTokenCache(bctx, rdb)
	authCfg := &authenticationV1.AuthenticatorOption{
		Admin: &authenticationV1.AuthenticatorOption_Auth{
			Method:             "HS256",
			Key:                "test-admin-key",
			AccessTokenExpires: durationpb.New(time.Hour),
		},
		Client: &authenticationV1.AuthenticatorOption_Auth{
			Method:             "HS256",
			Key:                "test-client-key",
			AccessTokenExpires: durationpb.New(time.Hour),
		},
	}
	return NewAuthenticator(bctx, authCfg, cache), mr
}

// 签发的 DPoP 绑定令牌带 cnf.jkt，校验时必须携带匹配的 DPoP 证明。
func TestAuthenticator_DPoPValidate(t *testing.T) {
	a, _ := newTestAuthenticator(t)
	ctx := context.Background()

	key, err := oidcLib.NewDPoPKey()
	require.NoError(t, err)
	jkt, err := oidcLib.JWKThumbprint(key.Public())
	require.NoError(t, err)

	payload := &authenticationV1.UserTokenPayload{
		UserId:   1001,
		Username: trans.Ptr("alice"),
		ClientId: trans.Ptr("web"),
		DpopJkt:  trans.Ptr(jkt),
	}
	accessToken, _, err := a.CreateUserToken(ctx, authenticationV1.ClientType_client, payload)
	require.NoError(t, err)
	require.NotEmpty(t, accessToken)

	// 1) 不带 DPoP 证明 → 拒绝
	_, err = a.Authenticate(ctx, &authenticationV1.ValidateTokenRequest{
		Token:         accessToken,
		TokenCategory: authenticationV1.TokenCategory_ACCESS,
		ClientType:    authenticationV1.ClientType_client,
		SkipRedis:     trans.Ptr(true),
	})
	require.Error(t, err)

	// 2) 带匹配证明 → 通过
	proof, err := oidcLib.SignDPoPProof(key, "GET", "https://api.example.com/v1/users", "jti-1", "", time.Now())
	require.NoError(t, err)
	resp, err := a.Authenticate(ctx, &authenticationV1.ValidateTokenRequest{
		Token:         accessToken,
		TokenCategory: authenticationV1.TokenCategory_ACCESS,
		ClientType:    authenticationV1.ClientType_client,
		SkipRedis:     trans.Ptr(true),
		DpopProof:     trans.Ptr(proof),
		DpopHtm:       trans.Ptr("GET"),
		DpopHtu:       trans.Ptr("https://api.example.com/v1/users"),
	})
	require.NoError(t, err)
	assert.True(t, resp.GetIsValid())
	assert.Equal(t, jkt, resp.GetPayload().GetDpopJkt())

	// 3) 换一把密钥的证明 → 指纹不匹配
	other, err := oidcLib.NewDPoPKey()
	require.NoError(t, err)
	badProof, err := oidcLib.SignDPoPProof(other, "GET", "https://api.example.com/v1/users", "jti-2", "", time.Now())
	require.NoError(t, err)
	_, err = a.Authenticate(ctx, &authenticationV1.ValidateTokenRequest{
		Token:         accessToken,
		TokenCategory: authenticationV1.TokenCategory_ACCESS,
		ClientType:    authenticationV1.ClientType_client,
		SkipRedis:     trans.Ptr(true),
		DpopProof:     trans.Ptr(badProof),
		DpopHtm:       trans.Ptr("GET"),
		DpopHtu:       trans.Ptr("https://api.example.com/v1/users"),
	})
	require.Error(t, err)
}

// 未绑定 DPoP 的令牌在校验时无需 DPoP 证明（保持既有行为）。
func TestAuthenticator_NonDPoPTokenUnchanged(t *testing.T) {
	a, _ := newTestAuthenticator(t)
	ctx := context.Background()

	payload := &authenticationV1.UserTokenPayload{
		UserId:   2002,
		Username: trans.Ptr("bob"),
	}
	accessToken, _, err := a.CreateUserToken(ctx, authenticationV1.ClientType_client, payload)
	require.NoError(t, err)

	resp, err := a.Authenticate(ctx, &authenticationV1.ValidateTokenRequest{
		Token:         accessToken,
		TokenCategory: authenticationV1.TokenCategory_ACCESS,
		ClientType:    authenticationV1.ClientType_client,
		SkipRedis:     trans.Ptr(true),
	})
	require.NoError(t, err)
	assert.True(t, resp.GetIsValid())
	assert.Empty(t, resp.GetPayload().GetDpopJkt())
}

// 证明带 ath 时必须与访问令牌哈希一致，否则拒绝（RFC 9449 §4.3）。
func TestAuthenticator_DPoPProofAthMismatch(t *testing.T) {
	a, _ := newTestAuthenticator(t)
	ctx := context.Background()

	key, err := oidcLib.NewDPoPKey()
	require.NoError(t, err)
	jkt, err := oidcLib.JWKThumbprint(key.Public())
	require.NoError(t, err)

	payload := &authenticationV1.UserTokenPayload{
		UserId:   3003,
		Username: trans.Ptr("carol"),
		DpopJkt:  trans.Ptr(jkt),
	}
	accessToken, _, err := a.CreateUserToken(ctx, authenticationV1.ClientType_client, payload)
	require.NoError(t, err)

	// 证明绑定到另一枚令牌 → ath 校验失败
	proof, err := oidcLib.SignDPoPProof(key, "GET", "https://api.example.com/v1/x", "jti-ath", "another-access-token", time.Now())
	require.NoError(t, err)
	_, err = a.Authenticate(ctx, &authenticationV1.ValidateTokenRequest{
		Token:         accessToken,
		TokenCategory: authenticationV1.TokenCategory_ACCESS,
		ClientType:    authenticationV1.ClientType_client,
		SkipRedis:     trans.Ptr(true),
		DpopProof:     trans.Ptr(proof),
		DpopHtm:       trans.Ptr("GET"),
		DpopHtu:       trans.Ptr("https://api.example.com/v1/x"),
	})
	require.Error(t, err)

	// 正确绑定到当前令牌 → 通过
	proof2, err := oidcLib.SignDPoPProof(key, "GET", "https://api.example.com/v1/x", "jti-ath2", accessToken, time.Now())
	require.NoError(t, err)
	resp, err := a.Authenticate(ctx, &authenticationV1.ValidateTokenRequest{
		Token:         accessToken,
		TokenCategory: authenticationV1.TokenCategory_ACCESS,
		ClientType:    authenticationV1.ClientType_client,
		SkipRedis:     trans.Ptr(true),
		DpopProof:     trans.Ptr(proof2),
		DpopHtm:       trans.Ptr("GET"),
		DpopHtu:       trans.Ptr("https://api.example.com/v1/x"),
	})
	require.NoError(t, err)
	assert.True(t, resp.GetIsValid())
}

// mTLS 证书绑定：签发带 cnf.x5t#S256 的令牌，校验时必须携带一致指纹。
func TestAuthenticator_MTLSValidate(t *testing.T) {
	a, _ := newTestAuthenticator(t)
	ctx := context.Background()

	const thumb = "mtls-thumbprint-abc"
	payload := &authenticationV1.UserTokenPayload{
		UserId:      4004,
		Username:    trans.Ptr("dave"),
		MtlsX5TS256: trans.Ptr(thumb),
	}
	accessToken, _, err := a.CreateUserToken(ctx, authenticationV1.ClientType_client, payload)
	require.NoError(t, err)

	// 不带证书指纹 → 拒绝
	_, err = a.Authenticate(ctx, &authenticationV1.ValidateTokenRequest{
		Token:         accessToken,
		TokenCategory: authenticationV1.TokenCategory_ACCESS,
		ClientType:    authenticationV1.ClientType_client,
		SkipRedis:     trans.Ptr(true),
	})
	require.Error(t, err)

	// 指纹不一致 → 拒绝
	_, err = a.Authenticate(ctx, &authenticationV1.ValidateTokenRequest{
		Token:         accessToken,
		TokenCategory: authenticationV1.TokenCategory_ACCESS,
		ClientType:    authenticationV1.ClientType_client,
		SkipRedis:     trans.Ptr(true),
		MtlsX5TS256:   trans.Ptr("other-thumbprint"),
	})
	require.Error(t, err)

	// 一致 → 通过
	resp, err := a.Authenticate(ctx, &authenticationV1.ValidateTokenRequest{
		Token:         accessToken,
		TokenCategory: authenticationV1.TokenCategory_ACCESS,
		ClientType:    authenticationV1.ClientType_client,
		SkipRedis:     trans.Ptr(true),
		MtlsX5TS256:   trans.Ptr(thumb),
	})
	require.NoError(t, err)
	assert.True(t, resp.GetIsValid())
	assert.Equal(t, thumb, resp.GetPayload().GetMtlsX5TS256())
}
