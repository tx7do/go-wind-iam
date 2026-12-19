package service

import (
	"context"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/go-kratos/kratos/v2/log"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
	conf "github.com/tx7do/kratos-bootstrap/api/gen/go/conf/v1"
	"github.com/tx7do/kratos-bootstrap/bootstrap"

	"go-wind-iam/app/core/service/internal/data"
)

func newMfaRateLimiterForTest(t *testing.T) *MfaRateLimiter {
	t.Helper()
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	bctx := bootstrap.NewContextWithParam(context.Background(), nil, &conf.Bootstrap{}, log.DefaultLogger)
	cache := data.NewLoginLockoutCache(bctx, rdb)
	policy := data.LockoutPolicy{MaxFailures: 3, Duration: 5 * 60 * 1e9, Window: 5 * 60 * 1e9}
	return &MfaRateLimiter{Cache: cache, Policy: func() data.LockoutPolicy { return policy }}
}

// TestMfaRateLimiter_LocksAfterMaxFailures 连续错码达阈值即锁定（在线 TOTP 爆破防线）。
func TestMfaRateLimiter_LocksAfterMaxFailures(t *testing.T) {
	rl := newMfaRateLimiterForTest(t)
	ctx := context.Background()

	for i := 0; i < 3; i++ {
		locked, _, _, err := rl.CheckAndIncr(ctx, "10.0.0.9", "alice")
		require.NoError(t, err)
		if i < 2 {
			require.False(t, locked, "前两次不应锁定")
		}
	}
	locked, _, _, err := rl.CheckAndIncr(ctx, "10.0.0.9", "alice")
	require.NoError(t, err)
	require.True(t, locked, "第三次错码应触发锁定")

	// 锁定期内快速失败且不再计数
	locked, _, remaining, err := rl.CheckAndIncr(ctx, "10.0.0.9", "alice")
	require.NoError(t, err)
	require.True(t, locked)
	require.Equal(t, 0, remaining, "锁定态 remaining 应为 0")
}

// TestMfaRateLimiter_ResetOnSuccess 挑战通过后 Reset 清零账号维度。
func TestMfaRateLimiter_ResetOnSuccess(t *testing.T) {
	rl := newMfaRateLimiterForTest(t)
	ctx := context.Background()

	_, _, _, _ = rl.CheckAndIncr(ctx, "10.0.0.9", "bob")
	_, _, _, _ = rl.CheckAndIncr(ctx, "10.0.0.9", "bob")
	rl.Reset(ctx, "10.0.0.9", "bob")

	// Reset 只清账号维度（IP 维度语义：同机多账号交替登录,窗口到期自然归零）,
	// 因此换一个未触发 IP 锁定的来源验证账号维度确实清零。
	locked, _, _, err := rl.CheckAndIncr(ctx, "10.1.1.1", "bob")
	require.NoError(t, err)
	require.False(t, locked, "清零后重新计数")
}

// TestMfaRateLimiter_NilSafe 未装配缓存（单测形态）不 panic。
func TestMfaRateLimiter_NilSafe(t *testing.T) {
	var rl *MfaRateLimiter
	locked, _, _, err := rl.CheckAndIncr(context.Background(), "ip", "u")
	require.NoError(t, err)
	require.False(t, locked)
	rl.Reset(context.Background(), "ip", "u")
}
