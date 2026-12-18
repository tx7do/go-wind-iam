package data

import (
	"context"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/go-kratos/kratos/v2/log"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	conf "github.com/tx7do/kratos-bootstrap/api/gen/go/conf/v1"
	"github.com/tx7do/kratos-bootstrap/bootstrap"
)

func newVerificationCodeCacheForTest(t *testing.T) (*VerificationCodeCache, *miniredis.Miniredis) {
	t.Helper()
	mr, err := miniredis.Run()
	require.NoError(t, err)
	t.Cleanup(mr.Close)

	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })

	cfg := &conf.Bootstrap{
		Data: &conf.Data{Redis: &conf.Data_Redis{Addr: mr.Addr()}},
	}
	bctx := bootstrap.NewContextWithParam(context.Background(), &conf.AppInfo{}, cfg, log.DefaultLogger)
	return NewVerificationCodeCache(bctx, rdb), mr
}

func TestVerificationCodeCache_IssueAndVerify(t *testing.T) {
	c, mr := newVerificationCodeCacheForTest(t)
	ctx := context.Background()

	code, err := c.Issue(ctx, VerificationSceneRegister, "a@example.com", "1.1.1.1")
	require.NoError(t, err)
	require.Len(t, code, VerificationCodeLength)

	// 取即删：校验成功后再校验应失效（防重放）
	require.NoError(t, c.Verify(ctx, VerificationSceneRegister, "a@example.com", code))
	assert.ErrorIs(t, c.Verify(ctx, VerificationSceneRegister, "a@example.com", code), ErrVerificationCodeInvalid)

	// 场景隔离：register 的码不能用于 reset_password
	code2, err := c.Issue(ctx, VerificationSceneRegister, "b@example.com", "1.1.1.1")
	require.NoError(t, err)
	assert.ErrorIs(t, c.Verify(ctx, VerificationSceneResetPassword, "b@example.com", code2), ErrVerificationCodeInvalid)

	_ = mr
}

func TestVerificationCodeCache_ResendThrottle(t *testing.T) {
	c, _ := newVerificationCodeCacheForTest(t)
	ctx := context.Background()

	_, err := c.Issue(ctx, VerificationSceneRegister, "c@example.com", "1.1.1.1")
	require.NoError(t, err)

	// 60s 内重发应被节流
	_, err = c.Issue(ctx, VerificationSceneRegister, "c@example.com", "1.1.1.1")
	assert.ErrorIs(t, err, ErrVerificationCodeTooFrequent)

	// 不同场景互不影响
	_, err = c.Issue(ctx, VerificationSceneResetPassword, "c@example.com", "1.1.1.1")
	assert.NoError(t, err)
}

func TestVerificationCodeCache_MaxAttemptsInvalidates(t *testing.T) {
	c, _ := newVerificationCodeCacheForTest(t)
	ctx := context.Background()

	code, err := c.Issue(ctx, VerificationSceneRegister, "d@example.com", "1.1.1.1")
	require.NoError(t, err)

	// 错误码累加失败计数
	for i := 0; i < VerificationCodeMaxAttempts; i++ {
		err = c.Verify(ctx, VerificationSceneRegister, "d@example.com", "000000")
		assert.ErrorIs(t, err, ErrVerificationCodeMismatch)
	}

	// 达到上限后验证码作废，正确码也无法通过
	err = c.Verify(ctx, VerificationSceneRegister, "d@example.com", code)
	assert.ErrorIs(t, err, ErrVerificationCodeInvalid)
}

func TestVerificationCodeCache_IPRateLimit(t *testing.T) {
	c, _ := newVerificationCodeCacheForTest(t)
	ctx := context.Background()

	for i := 0; i < VerificationCodeIPHourlyLimit; i++ {
		_, err := c.Issue(ctx, VerificationSceneRegister, "ip"+string(rune('a'+i))+"@example.com", "2.2.2.2")
		require.NoError(t, err, "issue #%d", i)
	}

	// 超过每 IP 每小时上限
	_, err := c.Issue(ctx, VerificationSceneRegister, "over@example.com", "2.2.2.2")
	assert.ErrorIs(t, err, ErrVerificationCodeTooFrequent)
}
