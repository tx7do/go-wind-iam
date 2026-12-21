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

func newLoginRiskCacheForTest(t *testing.T) (*LoginRiskCache, *miniredis.Miniredis) {
	t.Helper()
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	return &LoginRiskCache{log: log.NewHelper(log.DefaultLogger), rdb: rdb}, mr
}

// TestLoginRiskCache_RecordIP 来源 IP 集合去重计数 + 过期窗口。
func TestLoginRiskCache_RecordIP(t *testing.T) {
	c, mr := newLoginRiskCacheForTest(t)
	ctx := context.Background()

	require.Equal(t, 1, c.RecordIP(ctx, 1, "alice", "10.0.0.1"))
	require.Equal(t, 1, c.RecordIP(ctx, 1, "alice", "10.0.0.1"), "同一 IP 不重复计数")
	require.Equal(t, 2, c.RecordIP(ctx, 1, "alice", "10.0.0.2"), "不同 IP 累加")
	require.Equal(t, 2, c.DistinctIPCount(ctx, 1, "alice"))

	// 换账号互不影响
	require.Equal(t, 1, c.RecordIP(ctx, 1, "bob", "10.0.0.1"))
	require.Equal(t, 2, c.DistinctIPCount(ctx, 1, "alice"))

	// 窗口过期后自动归零
	mr.FastForward(riskIPWindow + 1)
	require.Equal(t, 0, c.DistinctIPCount(ctx, 1, "alice"))
}

// TestLoginRiskCache_LastLogin 最近登录画像写入 / 读取 / 过期。
func TestLoginRiskCache_LastLogin(t *testing.T) {
	c, mr := newLoginRiskCacheForTest(t)
	ctx := context.Background()

	require.Nil(t, c.LastLogin(ctx, 1, "alice"), "无画像返回 nil")

	c.RecordLogin(ctx, 1, "alice", "10.0.0.1", "Mozilla/5.0 (X11)", "", "")
	last := c.LastLogin(ctx, 1, "alice")
	require.NotNil(t, last)
	require.Equal(t, "10.0.0.1", last.IP)
	require.Equal(t, "Mozilla/5.0 (X11)", last.UserAgent)
	require.False(t, last.At.IsZero())

	// 换账号不串
	require.Nil(t, c.LastLogin(ctx, 1, "bob"))

	// TTL 到期后消失
	mr.FastForward(riskLastLoginTTL + 1)
	require.Nil(t, c.LastLogin(ctx, 1, "alice"))
}

// TestLoginRiskCache_Clear 清空信号。
func TestLoginRiskCache_Clear(t *testing.T) {
	c, _ := newLoginRiskCacheForTest(t)
	ctx := context.Background()

	c.RecordIP(ctx, 1, "alice", "10.0.0.1")
	c.RecordLogin(ctx, 1, "alice", "10.0.0.1", "UA", "", "")

	c.Clear(ctx, 1, "alice")
	require.Equal(t, 0, c.DistinctIPCount(ctx, 1, "alice"))
	require.Nil(t, c.LastLogin(ctx, 1, "alice"))
}

// TestLoginRiskCache_NilSafe nil 缓存 / 空参数不 panic。
func TestLoginRiskCache_NilSafe(t *testing.T) {
	ctx := context.Background()

	c := &LoginRiskCache{}
	require.Equal(t, 0, c.RecordIP(ctx, 1, "alice", "10.0.0.1"))
	require.Equal(t, 0, c.DistinctIPCount(ctx, 1, "alice"))
	require.Nil(t, c.LastLogin(ctx, 1, "alice"))
	c.RecordLogin(ctx, 1, "alice", "10.0.0.1", "UA", "", "")
	c.Clear(ctx, 1, "alice")

	c2, _ := newLoginRiskCacheForTest(t)
	require.Equal(t, 0, c2.RecordIP(ctx, 1, "", "10.0.0.1"), "空用户名不计数")
	require.Equal(t, 0, c2.DistinctIPCount(ctx, 1, ""))
	require.Nil(t, c2.LastLogin(ctx, 1, ""))
}

// TestLoginRiskCache_IPSetCap 集合超过上限时裁剪。
func TestLoginRiskCache_IPSetCap(t *testing.T) {
	c, _ := newLoginRiskCacheForTest(t)
	ctx := context.Background()

	for i := 0; i < riskIPSetMax+5; i++ {
		c.RecordIP(ctx, 1, "alice", "10.0.0."+itoa(i+1))
	}
	require.LessOrEqual(t, c.DistinctIPCount(ctx, 1, "alice"), riskIPSetMax)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [8]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

// TestLoginRiskCache_ProfileCountrySegment 画像五段编解码：国家字段写入可读回；
// 旧三段/四段格式解析兼容（country 为空串，不判速达）。
func TestLoginRiskCache_ProfileCountrySegment(t *testing.T) {
	ctx := context.Background()
	c, _ := newLoginRiskCacheForTest(t)

	c.RecordLogin(ctx, 1, "alice", "10.0.0.1", "UA", "fp-1", "China")
	last := c.LastLogin(ctx, 1, "alice")
	require.NotNil(t, last)
	require.Equal(t, "10.0.0.1", last.IP)
	require.Equal(t, "fp-1", last.DeviceFingerprint)
	require.Equal(t, "China", last.Country)

	// 旧四段（无国家）兼容
	raw := "1.2.3.4" + lastLoginSep + "UA-OLD" + lastLoginSep + "fp-old" + lastLoginSep + "1700000000"
	p2 := &LastLoginProfile{}
	ip, ua, fp, country, at := parseLastLogin(raw)
	p2.IP, p2.UserAgent, p2.DeviceFingerprint, p2.Country = ip, ua, fp, country
	if at > 0 {
		p2.At = time.Unix(at, 0)
	}
	require.Equal(t, "fp-old", p2.DeviceFingerprint)
	require.Empty(t, p2.Country, "旧格式无国家段")
	require.Equal(t, int64(1700000000), p2.At.Unix())

	// 旧三段（无指纹无国家）兼容
	ip3, ua3, fp3, country3, at3 := parseLastLogin("5.6.7.8" + lastLoginSep + "UA3" + lastLoginSep + "1700000001")
	require.Equal(t, "5.6.7.8", ip3)
	require.Equal(t, "UA3", ua3)
	require.Empty(t, fp3)
	require.Empty(t, country3)
	require.Equal(t, int64(1700000001), at3)
}
