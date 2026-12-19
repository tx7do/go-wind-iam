package data

import (
	"context"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/go-kratos/kratos/v2/log"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	conf "github.com/tx7do/kratos-bootstrap/api/gen/go/conf/v1"
	"github.com/tx7do/kratos-bootstrap/bootstrap"
)

func newTestInvitationCache(t *testing.T) (*InvitationCache, *miniredis.Miniredis) {
	t.Helper()
	mr, err := miniredis.Run()
	require.NoError(t, err)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	cfg := &conf.Bootstrap{Data: &conf.Data{Redis: &conf.Data_Redis{Addr: mr.Addr()}}}
	bctx := bootstrap.NewContextWithParam(context.Background(), &conf.AppInfo{}, cfg, log.DefaultLogger)
	return NewInvitationCache(bctx, rdb), mr
}

func TestInvitationCache_IssueAndGet(t *testing.T) {
	cache, mr := newTestInvitationCache(t)
	defer mr.Close()
	ctx := context.Background()

	inv := &Invitation{
		TenantID:      12,
		Email:         "a@example.com",
		RoleIDs:       []int64{3, 5},
		OrgUnitIDs:    []int64{9},
		InviterUserID: 7,
		InviterName:   "admin",
	}
	token, err := cache.Issue(ctx, inv)
	require.NoError(t, err)
	require.NotEmpty(t, token)

	got, err := cache.Get(ctx, token)
	require.NoError(t, err)
	require.NotNil(t, got)
	assert.Equal(t, token, got.Token)
	assert.Equal(t, int64(12), got.TenantID)
	assert.Equal(t, "a@example.com", got.Email)
	assert.Equal(t, []int64{3, 5}, got.RoleIDs)
	assert.Equal(t, []int64{9}, got.OrgUnitIDs)
	assert.Equal(t, int64(7), got.InviterUserID)
	assert.Equal(t, "admin", got.InviterName)
	assert.True(t, got.ExpiresAt.After(time.Now()))
}

func TestInvitationCache_ConsumeOnce(t *testing.T) {
	cache, mr := newTestInvitationCache(t)
	defer mr.Close()
	ctx := context.Background()

	token, err := cache.Issue(ctx, &Invitation{Email: "b@example.com"})
	require.NoError(t, err)

	got, err := cache.Consume(ctx, token)
	require.NoError(t, err)
	require.NotNil(t, got)

	// 二次消费应为空（消费即失效，防重放）
	got2, err := cache.Consume(ctx, token)
	require.NoError(t, err)
	assert.Nil(t, got2)
}

func TestInvitationCache_Revoke(t *testing.T) {
	cache, mr := newTestInvitationCache(t)
	defer mr.Close()
	ctx := context.Background()

	token, err := cache.Issue(ctx, &Invitation{Email: "c@example.com"})
	require.NoError(t, err)
	require.NoError(t, cache.Revoke(ctx, token))

	got, err := cache.Get(ctx, token)
	require.NoError(t, err)
	assert.Nil(t, got)
}

func TestInvitationCache_Expired(t *testing.T) {
	cache, mr := newTestInvitationCache(t)
	defer mr.Close()
	ctx := context.Background()

	// 显式过期的邀请直接拒绝
	_, err := cache.Issue(ctx, &Invitation{
		Email:     "d@example.com",
		ExpiresAt: time.Now().Add(-time.Minute),
	})
	require.Error(t, err)

	// 正常写入后让 Redis key 过期
	token, err := cache.Issue(ctx, &Invitation{Email: "e@example.com"})
	require.NoError(t, err)
	mr.FastForward(InvitationTTL + time.Minute)

	got, err := cache.Get(ctx, token)
	require.NoError(t, err)
	assert.Nil(t, got)
}

func TestInvitationCache_EmptyToken(t *testing.T) {
	cache, mr := newTestInvitationCache(t)
	defer mr.Close()
	ctx := context.Background()

	got, err := cache.Get(ctx, "")
	require.NoError(t, err)
	assert.Nil(t, got)

	got, err = cache.Consume(ctx, "")
	require.NoError(t, err)
	assert.Nil(t, got)

	require.NoError(t, cache.Revoke(ctx, ""))
}
