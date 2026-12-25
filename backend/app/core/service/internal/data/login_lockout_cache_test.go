package data

import (
	"context"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/go-kratos/kratos/v2/log"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
	conf "github.com/tx7do/kratos-bootstrap/api/gen/go/conf/v1"
	"github.com/tx7do/kratos-bootstrap/bootstrap"
)

func TestLoginLockoutCache_NilAndDisabled(t *testing.T) {
	bctx := bootstrap.NewContextWithParam(context.Background(), nil, &conf.Bootstrap{}, log.DefaultLogger)
	nilCache := NewLoginLockoutCache(bctx, nil)
	ctx := context.Background()

	_, locked := nilCache.Locked(ctx, 1, "alice", "1.2.3.4")
	require.False(t, locked)
	require.Equal(t, 0, nilCache.FailureCount(ctx, 1, "alice"))
	require.False(t, nilCache.RecordFailure(ctx, 1, "alice", "1.2.3.4", LockoutPolicy{MaxFailures: 3}))
	nilCache.Reset(ctx, 1, "alice")
	nilCache.Unlock(ctx, 1, "alice")
	nilCache.UnlockIP(ctx, "1.2.3.4")

	// 默认策略归一化
	norm := (LockoutPolicy{MaxFailures: 3}).normalize()
	require.Equal(t, DefaultLockoutDuration, norm.Duration)
	require.Equal(t, DefaultLockoutWindow, norm.Window)
	require.True(t, norm.Enabled())
	require.False(t, (LockoutPolicy{}).Enabled())
}

func TestLoginLockoutCache_AccountAndIP(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })

	bctx := bootstrap.NewContextWithParam(context.Background(), nil, &conf.Bootstrap{}, log.DefaultLogger)
	cache := NewLoginLockoutCache(bctx, rdb)
	ctx := context.Background()
	policy := LockoutPolicy{MaxFailures: 2, Duration: 2 * time.Minute, Window: 2 * time.Minute}

	// 策略关闭时不计数
	require.False(t, cache.RecordFailure(ctx, 1, "alice", "10.0.0.1", LockoutPolicy{}))

	// 第 1 次失败未锁定
	require.False(t, cache.RecordFailure(ctx, 1, "alice", "10.0.0.1", policy))
	require.Equal(t, 1, cache.FailureCount(ctx, 1, "alice"))
	_, locked := cache.Locked(ctx, 1, "alice", "10.0.0.1")
	require.False(t, locked)

	// 第 2 次失败触发账号与 IP 双重锁定，计数清零
	require.True(t, cache.RecordFailure(ctx, 1, "alice", "10.0.0.1", policy))
	require.Equal(t, 0, cache.FailureCount(ctx, 1, "alice"))
	remain, locked := cache.Locked(ctx, 1, "alice", "10.0.0.1")
	require.True(t, locked)
	require.True(t, remain > 0)

	// Reset 只清账号维度，IP 仍锁定
	cache.Reset(ctx, 1, "alice")
	_, acctLocked := cache.Locked(ctx, 1, "alice", "")
	require.False(t, acctLocked)
	_, ipLocked := cache.Locked(ctx, 1, "", "10.0.0.1")
	require.True(t, ipLocked)

	// UnlockIP 解锁 IP
	cache.UnlockIP(ctx, "10.0.0.1")
	_, ipLocked = cache.Locked(ctx, 1, "", "10.0.0.1")
	require.False(t, ipLocked)

	// 账号手动 Unlock
	cache.RecordFailure(ctx, 1, "bob", "", policy)
	cache.RecordFailure(ctx, 1, "bob", "", policy)
	_, locked = cache.Locked(ctx, 1, "bob", "")
	require.True(t, locked)
	cache.Unlock(ctx, 1, "bob")
	_, locked = cache.Locked(ctx, 1, "bob", "")
	require.False(t, locked)
}
