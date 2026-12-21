package oidc

import (
	"context"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

// newRedisNonceStoreForTest miniredis 支撑的多副本 nonce 存储。
func newRedisNonceStoreForTest(t *testing.T) (*RedisDPoPNonceStore, *miniredis.Miniredis) {
	t.Helper()
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	kv := NonceKV{
		SetNX: func(ctx context.Context, key string, value any, ttl time.Duration) (bool, error) {
			return rdb.SetNX(ctx, key, value, ttl).Result()
		},
		GetDel: func(ctx context.Context, key string) (string, error) {
			return rdb.GetDel(ctx, key).Result()
		},
	}
	return NewRedisDPoPNonceStore(kv, ""), mr
}

// TestRedisDPoPNonceStore_IssueVerify 多副本语义：任一副本 Issue、
// 任一副本 Verify 均等价；一次性消费，重放取不到。
func TestRedisDPoPNonceStore_IssueVerify(t *testing.T) {
	store, mr := newRedisNonceStoreForTest(t)

	nonce := store.Issue()
	require.NotEmpty(t, nonce)
	require.True(t, mr.Exists("gw:iam:dpopn:"+nonce))

	require.True(t, store.Verify(nonce), "首次校验命中并消费")
	require.False(t, store.Verify(nonce), "重放：GetDel 后已不存在")

	// TTL 兜底过期
	nonce2 := store.Issue()
	mr.FastForward(DPoPNonceTTL + 1)
	require.False(t, store.Verify(nonce2), "过期 nonce 校验失败")
}

// TestRedisDPoPNonceStore_NilSafety nil 存储 / KV 未装配 / 空 nonce 安全返回。
func TestRedisDPoPNonceStore_NilSafety(t *testing.T) {
	var nilStore *RedisDPoPNonceStore
	require.Empty(t, nilStore.Issue())
	require.False(t, nilStore.Verify("x"))

	noKV := &RedisDPoPNonceStore{}
	require.Empty(t, noKV.Issue())
	require.False(t, noKV.Verify("x"))

	store, _ := newRedisNonceStoreForTest(t)
	require.False(t, store.Verify(""))
}
