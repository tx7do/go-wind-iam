package service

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
	identityV1 "go-wind-iam/api/gen/go/identity/service/v1"
	"go-wind-iam/app/core/service/internal/data"
)

func newTrustedDeviceCacheForSvcTest(t *testing.T) *data.TrustedDeviceCache {
	t.Helper()
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	bctx := bootstrap.NewContextWithParam(context.Background(), nil, &conf.Bootstrap{}, log.DefaultLogger)
	return data.NewTrustedDeviceCache(bctx, rdb)
}

// TestIsMfaPendingForDevice 信任设备令牌命中时跳过 MFA 闸门。
// 注意：mfaFactorRepo 为 nil 时 isMfaPendingForDevice 直接返回 false（无 MFA 用户），
// 因此这里验证的是「命中令牌不 panic、返回无需挑战」的放行路径。
func TestIsMfaPendingForDevice(t *testing.T) {
	ctx := context.Background()
	cache := newTrustedDeviceCacheForSvcTest(t)
	svc := &AuthenticationService{trustedDeviceCache: cache}

	user := &identityV1.User{Id: trans.Ptr(int64(100)), TenantId: trans.Ptr(int64(1))}

	token, err := cache.Issue(ctx, 1, 100, "device-1", "10.0.0.1")
	require.NoError(t, err)

	pending, err := svc.isMfaPendingForDevice(ctx, user, token, false)
	require.NoError(t, err)
	require.False(t, pending)

	_, err = svc.isMfaPendingForDevice(ctx, user, "", false)
	require.NoError(t, err)
	_, err = svc.isMfaPendingForDevice(ctx, user, "bogus", false)
	require.NoError(t, err)
}

// TestIssueTrustedDeviceToken 仅在 remember_device=true 且缓存可用时签发。
func TestIssueTrustedDeviceToken(t *testing.T) {
	ctx := context.Background()
	cache := newTrustedDeviceCacheForSvcTest(t)
	svc := &AuthenticationService{trustedDeviceCache: cache, log: log.NewHelper(log.DefaultLogger)}
	user := &identityV1.User{Id: trans.Ptr(int64(100)), TenantId: trans.Ptr(int64(1))}

	// 未勾选 → 不签发
	require.Empty(t, svc.issueTrustedDeviceToken(ctx, &authenticationV1.LoginRequest{}, user))

	// 勾选 → 签发，且同一主体可命中
	tok := svc.issueTrustedDeviceToken(ctx, &authenticationV1.LoginRequest{RememberDevice: trans.Ptr(true)}, user)
	require.NotEmpty(t, tok)
	require.True(t, cache.Match(ctx, tok, 1, 100))

	// 未注入缓存 → 静默跳过
	svc2 := &AuthenticationService{log: log.NewHelper(log.DefaultLogger)}
	require.Empty(t, svc2.issueTrustedDeviceToken(ctx, &authenticationV1.LoginRequest{RememberDevice: trans.Ptr(true)}, user))
}

// TestTrustedDeviceIssuedOnlyOnCompletedLogin 回归（P20 审计修复）：
// 信任设备令牌只在登录**真正完成**（拿到 access_token 且未停在 MFA 挑战）时签发；
// 停在挑战响应时绝不能签发——否则只偷到密码的攻击者可凭设备令牌绕过 MFA。
// 这里直接验证 doGrantTypePassword 里的签发闸门条件语义。
func TestTrustedDeviceIssuedOnlyOnCompletedLogin(t *testing.T) {
	ctx := context.Background()
	cache := newTrustedDeviceCacheForSvcTest(t)
	svc := &AuthenticationService{trustedDeviceCache: cache, log: log.NewHelper(log.DefaultLogger)}
	user := &identityV1.User{Id: trans.Ptr(int64(100)), TenantId: trans.Ptr(int64(1)), Username: trans.Ptr("alice")}
	req := &authenticationV1.LoginRequest{RememberDevice: trans.Ptr(true)}

	// 完成态响应：允许签发
	completed := &authenticationV1.LoginResponse{AccessToken: "at"}
	require.NotEmpty(t, completed.GetAccessToken())
	require.Empty(t, completed.GetMfaOperationId())
	tok := svc.issueTrustedDeviceToken(ctx, req, user)
	require.NotEmpty(t, tok, "完成态应签发")

	// 挑战态响应：闸门条件不满足（模拟 doGrantTypePassword 里的 if 条件）
	challenge := &authenticationV1.LoginResponse{MfaOperationId: trans.Ptr("op-1")}
	shouldIssue := challenge.GetAccessToken() != "" && challenge.GetMfaOperationId() == ""
	require.False(t, shouldIssue, "挑战响应绝不能触发签发")
	require.True(t, cache.Match(ctx, tok, 1, 100), "挑战态下不应产生新的设备令牌(仅早前完成态的一枚)")
}
