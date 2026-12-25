package service

import (
	"context"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"

	oidcLib "go-wind-iam/pkg/oidc"
)

func TestCiba_StatusGuardsAndExpiry(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })

	svc := &OidcService{redisClient: rdb}
	ctx := context.Background()

	seed := func(id string, rec cibaRecord) {
		require.NoError(t, rdb.Set(ctx, cibaKey(id), oidcLib.MustJSON(rec), 5*time.Minute).Err())
	}

	// 空 auth_req_id
	_, perr := svc.PollCiba(ctx, "")
	require.NotNil(t, perr)
	require.Equal(t, oidcLib.ErrInvalidRequest, perr.Code)

	// 本人校验 + 状态不可覆写
	seed("req-1", cibaRecord{
		ClientID:  "cli",
		Scope:     "openid",
		UserID:    100,
		Status:    cibaStatusPending,
		CreatedAt: time.Now(),
		Interval:  5,
	})
	require.Error(t, svc.ApproveCiba(ctx, "req-1", 999, 1, nil), "非接收人不得批准")
	require.Error(t, svc.DenyCiba(ctx, "req-1", 999), "非接收人不得拒绝")

	require.NoError(t, svc.DenyCiba(ctx, "req-1", 100))
	require.Error(t, svc.ApproveCiba(ctx, "req-1", 100, 1, nil), "已拒绝 CIBA 请求不得重新批准")
	require.Error(t, svc.DenyCiba(ctx, "req-1", 100), "已处理 CIBA 请求不得重复拒绝")

	// denied 轮询返回 access_denied 并立即删除 Redis 键
	_, perr = svc.PollCiba(ctx, "req-1")
	require.NotNil(t, perr)
	require.Equal(t, oidcLib.ErrAccessDenied, perr.Code)
	exists, _ := rdb.Exists(ctx, cibaKey("req-1")).Result()
	require.Equal(t, int64(0), exists)

	// pending 轮询与 slow_down
	seed("req-2", cibaRecord{
		ClientID:  "cli",
		Scope:     "openid",
		UserID:    100,
		Status:    cibaStatusPending,
		CreatedAt: time.Now(),
		Interval:  5,
	})
	_, perr = svc.PollCiba(ctx, "req-2")
	require.NotNil(t, perr)
	require.Equal(t, oidcLib.ErrAuthorizationPending, perr.Code)

	_, perr = svc.PollCiba(ctx, "req-2")
	require.NotNil(t, perr)
	require.Equal(t, oidcLib.ErrSlowDown, perr.Code)

	// 过期边界（remainingTTL <= 0）→ 清理并返回 expired_token
	seed("req-3", cibaRecord{
		ClientID:  "cli",
		Scope:     "openid",
		UserID:    100,
		Status:    cibaStatusPending,
		CreatedAt: time.Now().Add(-cibaTTL - time.Second),
		Interval:  5,
	})
	_, perr = svc.PollCiba(ctx, "req-3")
	require.NotNil(t, perr)
	require.Equal(t, oidcLib.ErrExpiredToken, perr.Code)
	exists, _ = rdb.Exists(ctx, cibaKey("req-3")).Result()
	require.Equal(t, int64(0), exists)

	// saveCibaRecord 过期边界不得写永久键
	seed("req-4", cibaRecord{
		ClientID:  "cli",
		Scope:     "openid",
		UserID:    100,
		Status:    cibaStatusPending,
		CreatedAt: time.Now().Add(-cibaTTL - time.Second),
		Interval:  5,
	})
	require.Error(t, svc.ApproveCiba(ctx, "req-4", 100, 1, nil))
	exists, _ = rdb.Exists(ctx, cibaKey("req-4")).Result()
	require.Equal(t, int64(0), exists)

	// 未知状态 → fail-closed 并清理
	seed("req-5", cibaRecord{
		ClientID:  "cli",
		Scope:     "openid",
		UserID:    100,
		Status:    "unknown",
		CreatedAt: time.Now(),
		Interval:  5,
	})
	_, perr = svc.PollCiba(ctx, "req-5")
	require.NotNil(t, perr)
	require.Equal(t, oidcLib.ErrExpiredToken, perr.Code)
}
