package service

import (
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"

	oidcLib "go-wind-iam/pkg/oidc"
)

// newRevocationTestService 构造仅装 Redis + 签发器的 OidcService
// (吊销分派不触碰 ent 仓储,RevokeToken 的 client 认证分支由集成面覆盖)。
func newRevocationTestService(t *testing.T) (*OidcService, *miniredis.Miniredis) {
	t.Helper()
	mr, err := miniredis.Run()
	require.NoError(t, err)
	t.Cleanup(mr.Close)

	iss, err := oidcLib.NewTokenIssuer([]byte(oidcLib.DevSigningKeyPEM), "test-kid", "https://auth.example.com")
	require.NoError(t, err)

	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })

	return &OidcService{tokener: iss, redisClient: rdb}, mr
}

// TestRevokeTokenDispatch_RefreshToken refresh 登记吊销:归属本 client 才删,
// 他人令牌静默跳过(RFC 7009 §2.2 不泄露令牌存在性)。
func TestRevokeTokenDispatch_RefreshToken(t *testing.T) {
	s, mr := newRevocationTestService(t)
	ctx := t.Context()

	require.NoError(t, s.storeRefreshToken(ctx, "rt-mine", "app-1", 42, "openid", "sess-1"))
	require.NoError(t, s.storeRefreshToken(ctx, "rt-other", "app-2", 42, "openid"))

	s.revokeTokenDispatch(ctx, "app-1", "rt-mine", "refresh_token")
	require.False(t, mr.Exists("iam:oidc:rt:rt-mine"), "归属匹配:登记已删")

	s.revokeTokenDispatch(ctx, "app-1", "rt-other", "refresh_token")
	require.True(t, mr.Exists("iam:oidc:rt:rt-other"), "他人令牌:静默不动")

	// 未知令牌:静默 200 语义(不报错、无副作用)
	s.revokeTokenDispatch(ctx, "app-1", "rt-unknown", "refresh_token")
}

// TestRevokeTokenDispatch_AccessTokenSid access_token(JWT)凭 sid 吊销
// 同会话名下全部 refresh 登记(RFC 7009 §2.1 SHOULD:同授权不可续期)。
func TestRevokeTokenDispatch_AccessTokenSid(t *testing.T) {
	s, mr := newRevocationTestService(t)
	ctx := t.Context()

	// 会话 sess-1 名下两枚 RT(模拟旋转链旧值残留)
	s.linkRefreshToSession(ctx, "sess-1", "rt-a")
	require.NoError(t, s.storeRefreshToken(ctx, "rt-a", "app-1", 42, "openid", "sess-1"))
	s.linkRefreshToSession(ctx, "sess-1", "rt-b")
	require.NoError(t, s.storeRefreshToken(ctx, "rt-b", "app-1", 42, "openid", "sess-1"))
	// 另一会话 sess-2 不受影响
	s.linkRefreshToSession(ctx, "sess-2", "rt-c")
	require.NoError(t, s.storeRefreshToken(ctx, "rt-c", "app-1", 42, "openid", "sess-2"))

	resp, err := s.tokener.IssueTokens("app-1", "openid", "", &oidcLib.UserClaims{
		UserID: 42, TenantID: 1, SessionID: "sess-1",
	}, time.Now())
	require.NoError(t, err)

	s.revokeTokenDispatch(ctx, "app-1", resp.AccessToken, "access_token")
	require.False(t, mr.Exists("iam:oidc:rt:rt-a"))
	require.False(t, mr.Exists("iam:oidc:rt:rt-b"))
	require.True(t, mr.Exists("iam:oidc:rt:rt-c"), "无关会话的 RT 不受牵连")
}

// TestRevokeTokenDispatch_InvalidAccessToken 无效 JWT:静默返回,无副作用。
func TestRevokeTokenDispatch_InvalidAccessToken(t *testing.T) {
	s, _ := newRevocationTestService(t)
	ctx := t.Context()

	require.NoError(t, s.storeRefreshToken(ctx, "rt-keep", "app-1", 42, "openid", "sess-1"))
	s.revokeTokenDispatch(ctx, "app-1", "not.a.jwt", "access_token")
	require.True(t, mr_get(t, s, "iam:oidc:rt:rt-keep"), "无效令牌不动任何登记")
}

func mr_get(t *testing.T, s *OidcService, key string) bool {
	t.Helper()
	n, err := s.redisClient.Exists(t.Context(), key).Result()
	require.NoError(t, err)
	return n == 1
}
