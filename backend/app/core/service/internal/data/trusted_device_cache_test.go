package data

import (
	"context"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/go-kratos/kratos/v2/log"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

func newTrustedDeviceCacheForTest(t *testing.T) (*TrustedDeviceCache, *miniredis.Miniredis) {
	t.Helper()
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	return &TrustedDeviceCache{log: log.NewHelper(log.DefaultLogger), rdb: rdb}, mr
}

// TestTrustedDeviceCache_IssueAndMatch 签发后同一主体命中，换主体不命中。
func TestTrustedDeviceCache_IssueAndMatch(t *testing.T) {
	c, _ := newTrustedDeviceCacheForTest(t)
	ctx := context.Background()

	token, err := c.Issue(ctx, 1, 100)
	require.NoError(t, err)
	require.NotEmpty(t, token)

	require.True(t, c.Match(ctx, token, 1, 100), "同主体应命中")
	require.False(t, c.Match(ctx, token, 1, 101), "换用户不命中")
	require.False(t, c.Match(ctx, token, 2, 100), "换租户不命中")
	require.False(t, c.Match(ctx, "bogus", 1, 100), "未知令牌不命中")
	require.False(t, c.Match(ctx, "", 1, 100), "空令牌不命中")
}

// TestTrustedDeviceCache_Revoke 注销后不再命中。
func TestTrustedDeviceCache_Revoke(t *testing.T) {
	c, _ := newTrustedDeviceCacheForTest(t)
	ctx := context.Background()

	token, err := c.Issue(ctx, 1, 100)
	require.NoError(t, err)
	require.True(t, c.Match(ctx, token, 1, 100))

	require.NoError(t, c.Revoke(ctx, token))
	require.False(t, c.Match(ctx, token, 1, 100))
}

// TestTrustedDeviceCache_TTL 令牌带 30 天有效期，过期后失效。
func TestTrustedDeviceCache_TTL(t *testing.T) {
	c, mr := newTrustedDeviceCacheForTest(t)
	ctx := context.Background()

	token, err := c.Issue(ctx, 1, 100)
	require.NoError(t, err)
	require.Equal(t, TrustedDeviceTTL, mr.TTL(trustedDeviceKey(token)))

	mr.FastForward(TrustedDeviceTTL + time.Minute)
	require.False(t, c.Match(ctx, token, 1, 100))
}

// TestTrustedDeviceCache_NilSafe nil 缓存不 panic。
func TestTrustedDeviceCache_NilSafe(t *testing.T) {
	var c *TrustedDeviceCache
	_, err := c.Issue(context.Background(), 1, 1)
	require.Error(t, err)
	require.False(t, c.Match(context.Background(), "x", 1, 1))
	require.NoError(t, c.Revoke(context.Background(), "x"))
}

func trustedDeviceKey(token string) string {
	return "mfa:trusted:" + token
}
