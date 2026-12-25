package service

import (
	"context"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

func TestCasServiceTicket_LifecycleAndMismatch(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })

	svc := &OidcService{redisClient: rdb}
	ctx := context.Background()

	// 非 ST- 前缀直接拒绝
	_, err := svc.ValidateCasServiceTicket(ctx, "BAD-123", "https://app.example")
	require.ErrorIs(t, err, ErrCasNotExist)

	// 签发 + 正常校验（允许尾斜杠差异）
	ticket, err := svc.CreateCasServiceTicket(ctx, 42, 7, "alice", "https://app.example/cb")
	require.NoError(t, err)
	require.Contains(t, ticket, "ST-")

	rec, err := svc.ValidateCasServiceTicket(ctx, ticket, "https://app.example/cb/")
	require.NoError(t, err)
	require.Equal(t, int64(42), rec.UserID)
	require.Equal(t, int64(7), rec.TenantID)
	require.Equal(t, "alice", rec.Username)

	// 一次性：重放必须失败
	_, err = svc.ValidateCasServiceTicket(ctx, ticket, "https://app.example/cb")
	require.ErrorIs(t, err, ErrCasNotExist)

	// service 不匹配：返回 ErrCasMismatch，且票据已被取即删
	ticket2, err := svc.CreateCasServiceTicket(ctx, 42, 7, "alice", "https://app.example/cb")
	require.NoError(t, err)
	_, err = svc.ValidateCasServiceTicket(ctx, ticket2, "https://evil.example/cb")
	require.ErrorIs(t, err, ErrCasMismatch)
	_, err = svc.ValidateCasServiceTicket(ctx, ticket2, "https://app.example/cb")
	require.ErrorIs(t, err, ErrCasNotExist)
}

func TestTrimTrailingSlash(t *testing.T) {
	require.Equal(t, "https://app.example", trimTrailingSlash(" https://app.example/// "))
}
