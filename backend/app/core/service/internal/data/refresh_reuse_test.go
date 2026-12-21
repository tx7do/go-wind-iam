package data

import (
	"context"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/go-kratos/kratos/v2/log"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"

	"github.com/tx7do/kratos-bootstrap/bootstrap"

	conf "github.com/tx7do/kratos-bootstrap/api/gen/go/conf/v1"
	"google.golang.org/protobuf/types/known/durationpb"

	authenticationV1 "go-wind-iam/api/gen/go/authentication/service/v1"
)

func newAuthenticatorForReuseTest(t *testing.T) (*Authenticator, *miniredis.Miniredis) {
	t.Helper()
	mr, err := miniredis.Run()
	require.NoError(t, err)
	t.Cleanup(mr.Close)

	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })

	bctx := bootstrap.NewContextWithParam(context.Background(), nil, &conf.Bootstrap{}, log.DefaultLogger)
	cache := NewUserTokenCache(bctx, rdb)
	cfg := &authenticationV1.AuthenticatorOption{
		Admin: &authenticationV1.AuthenticatorOption_Auth{
			Method:              "HS256",
			Key:                 "reuse-test-key",
			AccessTokenExpires:  durationpb.New(30 * time.Minute),
			RefreshTokenExpires: durationpb.New(2 * time.Hour),
		},
		Client: &authenticationV1.AuthenticatorOption_Auth{
			Method:              "HS256",
			Key:                 "reuse-test-key",
			AccessTokenExpires:  durationpb.New(30 * time.Minute),
			RefreshTokenExpires: durationpb.New(2 * time.Hour),
		},
	}
	return NewAuthenticator(bctx, cfg, cache), mr
}

// TestRefreshTokenReuse_DetectedAndFamilyRevoked 重放链全走一遍：
// 签发 → 第一次刷新（旧 RT 消费，轮换成功）→ 旧 RT 重放 → reuse 检出 + 全家撤销 →
// 新 RT 也不可用（被一起踢下线重新认证）。
func TestRefreshTokenReuse_DetectedAndFamilyRevoked(t *testing.T) {
	auth, _ := newAuthenticatorForReuseTest(t)
	ctx := context.Background()

	payload := &authenticationV1.UserTokenPayload{
		UserId:   200,
		Username: func() *string { s := "reuse-e2e"; return &s }(),
	}
	at1, rt1, err := auth.CreateUserToken(ctx, authenticationV1.ClientType_admin, payload)
	require.NoError(t, err)
	require.NotEmpty(t, rt1)
	jti1 := *payload.Jti

	// 第一次刷新：旧 RT 原子消费（轮换成功），旧 jti 进消费档案
	payload.Jti = nil
	require.NoError(t, auth.VerifyRefreshToken(ctx, authenticationV1.ClientType_admin, 200, jti1, rt1))

	// 旧 RT 重放：检出 reuse → 全部令牌对撤销
	err = auth.VerifyRefreshToken(ctx, authenticationV1.ClientType_admin, 200, jti1, rt1)
	require.Error(t, err)
	require.Contains(t, err.Error(), "reuse detected")

	// 家族撤销生效：轮换出的新对也一并没了（用户被迫重新认证）
	got := auth.GetAccessTokens(ctx, authenticationV1.ClientType_admin, 200)
	require.Empty(t, got)
	_ = at1
}

// TestRefreshTokenReuse_UnknownJtiPlainReject 从未存在的 jti：普通拒绝，
// 不触发全家撤销（不是重放信号）。
func TestRefreshTokenReuse_UnknownJtiPlainReject(t *testing.T) {
	auth, _ := newAuthenticatorForReuseTest(t)
	ctx := context.Background()

	payload := &authenticationV1.UserTokenPayload{
		UserId: 201,
	}
	_, _, err := auth.CreateUserToken(ctx, authenticationV1.ClientType_admin, payload)
	require.NoError(t, err)

	err = auth.VerifyRefreshToken(ctx, authenticationV1.ClientType_admin, 201, "unknown-jti", "at_fake_rt")
	require.Error(t, err)
	require.Contains(t, err.Error(), "invalid refresh token")
	require.NotContains(t, err.Error(), "reuse")

	// 该用户令牌对不被连带撤销
	require.NotEmpty(t, auth.GetAccessTokens(ctx, authenticationV1.ClientType_admin, 201))
}

// TestRefreshTokenReuse_ConsumedArchiveTTL 消费档案与 RT 同生命周期：TTL 过后
// 旧 jti 不再判重（此时 RT 本体也已过期，普通拒绝路径接管）。
func TestRefreshTokenReuse_ConsumedArchiveTTL(t *testing.T) {
	auth, mr := newAuthenticatorForReuseTest(t)
	ctx := context.Background()

	payload := &authenticationV1.UserTokenPayload{
		UserId: 202,
	}
	_, rt, err := auth.CreateUserToken(ctx, authenticationV1.ClientType_admin, payload)
	require.NoError(t, err)
	jti := *payload.Jti

	require.NoError(t, auth.VerifyRefreshToken(ctx, authenticationV1.ClientType_admin, 202, jti, rt))

	// 快进 TTL：miniredis 时间旅行
	mr.FastForward(2 * time.Hour)

	consumed, err := auth.userTokenCache.IsRefreshTokenConsumed(ctx, authenticationV1.ClientType_admin, 202, refreshTokenFingerprint(rt))
	require.NoError(t, err)
	require.False(t, consumed)
}
