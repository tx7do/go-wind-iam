package data

import (
	"context"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/go-kratos/kratos/v2/log"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
	"github.com/tx7do/go-utils/trans"
	conf "github.com/tx7do/kratos-bootstrap/api/gen/go/conf/v1"
	"github.com/tx7do/kratos-bootstrap/bootstrap"

	authenticationV1 "go-wind-iam/api/gen/go/authentication/service/v1"
)

func newTestMfaChallengeCache(t *testing.T) *MfaChallengeCache {
	t.Helper()
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	bctx := bootstrap.NewContextWithParam(context.Background(), nil, &conf.Bootstrap{}, log.DefaultLogger)
	return NewMfaChallengeCache(bctx, rdb)
}

func TestMfaChallengeCache_LoginChallengeAndAtomicTake(t *testing.T) {
	c := newTestMfaChallengeCache(t)
	ctx := context.Background()

	payload := &authenticationV1.UserTokenPayload{UserId: 7, TenantId: trans.Ptr(int64(1)), Username: trans.Ptr("alice")}
	opID, err := c.SetLoginChallenge(ctx, payload, authenticationV1.ClientType_admin)
	require.NoError(t, err)
	require.NotEmpty(t, opID)

	// Peek 不消费
	peeked, err := c.PeekLoginChallenge(ctx, opID)
	require.NoError(t, err)
	require.Equal(t, int64(7), peeked.Payload.GetUserId())
	require.Equal(t, authenticationV1.ClientType_admin, peeked.ClientType)

	// TakeLoginChallengeAtomic 仅第一次成功（防并发双花）
	require.True(t, c.TakeLoginChallengeAtomic(ctx, opID))
	require.False(t, c.TakeLoginChallengeAtomic(ctx, opID))

	_, err = c.PeekLoginChallenge(ctx, opID)
	require.ErrorIs(t, err, ErrMfaChallengeNotFound)

	// 失败计数达上限自动作废挑战
	opID2, err := c.SetLoginChallenge(ctx, payload, authenticationV1.ClientType_admin)
	require.NoError(t, err)
	require.False(t, c.RecordLoginFailure(ctx, opID2))
	require.False(t, c.RecordLoginFailure(ctx, opID2))
	require.True(t, c.RecordLoginFailure(ctx, opID2))
	_, err = c.PeekLoginChallenge(ctx, opID2)
	require.ErrorIs(t, err, ErrMfaChallengeNotFound)
	c.ConsumeLoginChallenge(ctx, opID2)
}

func TestMfaChallengeCache_ReplayCooldownEnrollWebauthn(t *testing.T) {
	c := newTestMfaChallengeCache(t)
	ctx := context.Background()

	// 同码重放防线
	require.True(t, c.TryAcquireUsedTotpCode(ctx, 7, "123456"))
	require.False(t, c.TryAcquireUsedTotpCode(ctx, 7, "123456"))

	// 注册冷却
	require.True(t, c.TryAcquireEnrollCooldown(ctx, 1, 7))
	require.False(t, c.TryAcquireEnrollCooldown(ctx, 1, 7))

	// 注册上下文
	enOpID, err := c.SetEnrollChallenge(ctx, "SECRET", 1, 7)
	require.NoError(t, err)
	en, err := c.PeekEnrollChallenge(ctx, enOpID)
	require.NoError(t, err)
	require.Equal(t, "SECRET", en.Secret)
	c.DeleteEnrollChallenge(ctx, enOpID)
	_, err = c.PeekEnrollChallenge(ctx, enOpID)
	require.ErrorIs(t, err, ErrMfaChallengeNotFound)

	// WebAuthn ceremony 单次取出
	wOpID, err := c.SetWebauthnCeremony(ctx, WebauthnRegKeyFmt(), []byte(`{"x":1}`))
	require.NoError(t, err)
	raw, err := c.TakeWebauthnCeremony(ctx, WebauthnRegKeyFmt(), wOpID)
	require.NoError(t, err)
	require.Equal(t, `{"x":1}`, string(raw))
	_, err = c.TakeWebauthnCeremony(ctx, WebauthnRegKeyFmt(), wOpID)
	require.ErrorIs(t, err, ErrMfaChallengeNotFound)
	require.NotEmpty(t, WebauthnLogKeyFmt())
}
