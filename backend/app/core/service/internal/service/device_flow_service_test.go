package service

import (
	"context"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"

	"go-wind-iam/pkg/oidc"
)

func TestDeviceFlow_StatusGuardsAndExpiry(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })

	svc := &OidcService{redisClient: rdb}
	ctx := context.Background()

	seed := func(dc, uc string, rec deviceFlowRecord) {
		require.NoError(t, rdb.Set(ctx, deviceCodeKey(dc), oidc.MustJSON(rec), 5*time.Minute).Err())
		require.NoError(t, rdb.Set(ctx, userCodeKey(uc), dc, 5*time.Minute).Err())
	}

	// pending → deny → 再次 approve 必须被拒绝（防止覆写已拒绝记录）
	seed("dc-1", "AAAA-1111", deviceFlowRecord{
		ClientID:  "cli",
		UserCode:  "AAAA-1111",
		Status:    deviceFlowStatusPending,
		CreatedAt: time.Now(),
		Interval:  5,
	})
	require.NoError(t, svc.DenyDeviceCode(ctx, "AAAA-1111"))
	require.Error(t, svc.ApproveDeviceCode(ctx, "AAAA-1111", 10, 1, nil), "已拒绝记录不得重新 approve")
	require.Error(t, svc.DenyDeviceCode(ctx, "AAAA-1111"), "已处理记录不得重复 deny")

	// Poll denied → 返回 access_denied 并立即清理 Redis 键
	_, perr := svc.PollDeviceFlow(ctx, "dc-1")
	require.NotNil(t, perr)
	require.Equal(t, oidc.ErrAccessDenied, perr.Code)
	exists, _ := rdb.Exists(ctx, deviceCodeKey("dc-1")).Result()
	require.Equal(t, int64(0), exists, "denied 轮询后应立即删除设备记录")

	// pending 首次轮询返回 authorization_pending，立即二次轮询触发 slow_down
	seed("dc-2", "BBBB-2222", deviceFlowRecord{
		ClientID:  "cli",
		UserCode:  "BBBB-2222",
		Status:    deviceFlowStatusPending,
		CreatedAt: time.Now(),
		Interval:  5,
	})
	_, perr = svc.PollDeviceFlow(ctx, "dc-2")
	require.NotNil(t, perr)
	require.Equal(t, oidc.ErrAuthorizationPending, perr.Code)

	_, perr = svc.PollDeviceFlow(ctx, "dc-2")
	require.NotNil(t, perr)
	require.Equal(t, oidc.ErrSlowDown, perr.Code)

	// 已过期边界（remainingTTL <= 0）→ 返回 expired_token 并删除，不得写永久键
	seed("dc-3", "CCCC-3333", deviceFlowRecord{
		ClientID:  "cli",
		UserCode:  "CCCC-3333",
		Status:    deviceFlowStatusPending,
		CreatedAt: time.Now().Add(-deviceFlowTTL - time.Second),
		Interval:  5,
	})
	_, perr = svc.PollDeviceFlow(ctx, "dc-3")
	require.NotNil(t, perr)
	require.Equal(t, oidc.ErrExpiredToken, perr.Code)
	exists, _ = rdb.Exists(ctx, deviceCodeKey("dc-3")).Result()
	require.Equal(t, int64(0), exists)

	// 未知状态 → fail-closed 并清理
	seed("dc-4", "DDDD-4444", deviceFlowRecord{
		ClientID:  "cli",
		UserCode:  "DDDD-4444",
		Status:    "corrupt-state",
		CreatedAt: time.Now(),
		Interval:  5,
	})
	_, perr = svc.PollDeviceFlow(ctx, "dc-4")
	require.NotNil(t, perr)
	require.Equal(t, oidc.ErrExpiredToken, perr.Code)

	// randomUserCode 格式 XXXX-XXXX
	uc, err := randomUserCode()
	require.NoError(t, err)
	require.Len(t, uc, 9)
	require.Equal(t, byte('-'), uc[4])
}
