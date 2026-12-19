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

	token, err := c.Issue(ctx, 1, 100, "device-abc", "10.0.0.1")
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

	token, err := c.Issue(ctx, 1, 100, "", "")
	require.NoError(t, err)
	require.True(t, c.Match(ctx, token, 1, 100))

	require.NoError(t, c.Revoke(ctx, token))
	require.False(t, c.Match(ctx, token, 1, 100))
	// 注销后用户索引不再列出该设备。
	items, err := c.ListByUser(ctx, 1, 100)
	require.NoError(t, err)
	require.Empty(t, items)
}

// TestTrustedDeviceCache_TTL 令牌带 30 天有效期，过期后失效。
func TestTrustedDeviceCache_TTL(t *testing.T) {
	c, mr := newTrustedDeviceCacheForTest(t)
	ctx := context.Background()

	token, err := c.Issue(ctx, 1, 100, "", "")
	require.NoError(t, err)
	require.Equal(t, TrustedDeviceTTL, mr.TTL(trustedDeviceKey(token)))

	mr.FastForward(TrustedDeviceTTL + time.Minute)
	require.False(t, c.Match(ctx, token, 1, 100))
}

// TestTrustedDeviceCache_NilSafe nil 缓存不 panic。
func TestTrustedDeviceCache_NilSafe(t *testing.T) {
	var c *TrustedDeviceCache
	_, err := c.Issue(context.Background(), 1, 1, "", "")
	require.Error(t, err)
	require.False(t, c.Match(context.Background(), "x", 1, 1))
	require.NoError(t, c.Revoke(context.Background(), "x"))
}

// TestTrustedDeviceCache_ListByUser 列表带元数据、只列本人设备、惰性清理过期成员。
func TestTrustedDeviceCache_ListByUser(t *testing.T) {
	c, mr := newTrustedDeviceCacheForTest(t)
	ctx := context.Background()

	// tokenA 先签发并随后过期（隐式断言：它不该出现在下面的列表里）。
	_, err := c.Issue(ctx, 1, 100, "phone", "10.0.0.1")
	require.NoError(t, err)
	// 别人的设备、别的租户都不该出现在列表里。
	_, _ = c.Issue(ctx, 1, 101, "other-user", "10.0.0.3")
	require.NoError(t, err)
	_, err = c.Issue(ctx, 2, 100, "other-tenant", "10.0.0.4")
	require.NoError(t, err)

	// 快进到 tokenA 过期后再签发 tokenB（miniredis 的 FastForward 对全部键生效）。
	mr.FastForward(TrustedDeviceTTL + time.Minute)
	tokenB, err := c.Issue(ctx, 1, 100, "laptop", "10.0.0.2")
	require.NoError(t, err)

	items, err := c.ListByUser(ctx, 1, 100)
	require.NoError(t, err)
	require.Len(t, items, 1, "过期的 tokenA 应被惰性清理")
	require.Equal(t, tokenB, items[0].GetToken())
	require.Equal(t, tokenB[:8], items[0].GetTokenPrefix())
	require.Equal(t, "laptop", items[0].GetDeviceId())
	require.Equal(t, "10.0.0.2", items[0].GetIp())
	require.NotEmpty(t, items[0].GetIssuedAt())
	require.NotEmpty(t, items[0].GetExpiresAt())
	require.NotEmpty(t, items[0].GetLastUsedAt())

	// 再签发一台：两台并列，元数据各自正确。
	tokenC, err := c.Issue(ctx, 1, 100, "tablet", "10.0.0.5")
	require.NoError(t, err)
	items, err = c.ListByUser(ctx, 1, 100)
	require.NoError(t, err)
	require.Len(t, items, 2)
	tokens := []string{items[0].GetToken(), items[1].GetToken()}
	require.ElementsMatch(t, []string{tokenB, tokenC}, tokens)
	byToken := map[string]*struct {
		device string
		ip     string
	}{items[0].GetToken(): {items[0].GetDeviceId(), items[0].GetIp()}, items[1].GetToken(): {items[1].GetDeviceId(), items[1].GetIp()}}
	require.Equal(t, "laptop", byToken[tokenB].device)
	require.Equal(t, "10.0.0.5", byToken[tokenC].ip)
}

// TestTrustedDeviceCache_RevokeAllForUser 全量撤销：列表清空且令牌全部失效。
func TestTrustedDeviceCache_RevokeAllForUser(t *testing.T) {
	c, _ := newTrustedDeviceCacheForTest(t)
	ctx := context.Background()

	tokenA, err := c.Issue(ctx, 1, 100, "", "")
	require.NoError(t, err)
	tokenB, err := c.Issue(ctx, 1, 100, "", "")
	require.NoError(t, err)
	_, err = c.Issue(ctx, 1, 101, "", "")
	require.NoError(t, err)

	n, err := c.RevokeAllForUser(ctx, 1, 100)
	require.NoError(t, err)
	require.Equal(t, 2, n)
	require.False(t, c.Match(ctx, tokenA, 1, 100))
	require.False(t, c.Match(ctx, tokenB, 1, 100))

	items, err := c.ListByUser(ctx, 1, 100)
	require.NoError(t, err)
	require.Empty(t, items)
	// 别的用户不受影响。
	require.True(t, c.ListByUserHasUser(ctx, 1, 101))
}

// ListByUserHasUser 测试辅助：某用户是否还有信任设备。
func (c *TrustedDeviceCache) ListByUserHasUser(ctx context.Context, tenantID, userID int64) bool {
	items, err := c.ListByUser(ctx, tenantID, userID)
	return err == nil && len(items) > 0
}

func trustedDeviceKey(token string) string {
	return "mfa:trusted:" + token
}
