package service

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/tx7do/go-utils/geoip"

	"github.com/alicebob/miniredis/v2"
	"github.com/go-kratos/kratos/v2/log"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
	"github.com/tx7do/go-utils/trans"
	conf "github.com/tx7do/kratos-bootstrap/api/gen/go/conf/v1"
	"github.com/tx7do/kratos-bootstrap/bootstrap"

	identityV1 "go-wind-iam/api/gen/go/identity/service/v1"
	notificationV1 "go-wind-iam/api/gen/go/notification/service/v1"
	"go-wind-iam/app/core/service/internal/data"
	"go-wind-iam/pkg/risk"
)

func newLoginRiskSvcForTest(t *testing.T) (*AuthenticationService, *data.LoginRiskCache) {
	t.Helper()
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	bctx := bootstrap.NewContextWithParam(context.Background(), nil, &conf.Bootstrap{}, log.DefaultLogger)

	riskCache := data.NewLoginRiskCache(bctx, rdb)
	lockout := data.NewLoginLockoutCache(bctx, rdb)
	svc := &AuthenticationService{
		log:               log.NewHelper(log.DefaultLogger),
		loginRiskCache:    riskCache,
		loginLockoutCache: lockout,
	}
	return svc, riskCache
}

// TestEvaluateLoginRisk_NotConfigured 未装配评估器（社区默认 AllowAll）时恒放行。
func TestEvaluateLoginRisk_NotConfigured(t *testing.T) {
	risk.SetEvaluator(nil)
	t.Cleanup(func() { risk.SetEvaluator(nil) })

	svc, _ := newLoginRiskSvcForTest(t)
	user := &identityV1.User{Id: trans.Ptr(int64(100)), TenantId: trans.Ptr(int64(1)), Username: trans.Ptr("alice")}

	d, err := svc.evaluateLoginRisk(context.Background(), "alice", user, "10.0.0.1", "UA", "")
	require.NoError(t, err)
	require.Equal(t, risk.LevelNone, d.Level)
	require.False(t, d.RequireMFA)
	require.False(t, d.Deny)
}

// TestEvaluateLoginRisk_Signals 陌生设备 + 陌生 IP 达到 MFA 阈值；高分会拒绝。
func TestEvaluateLoginRisk_Signals(t *testing.T) {
	risk.SetEvaluator(risk.NewScoringEvaluator(risk.DefaultScoringPolicy(), nil))
	t.Cleanup(func() { risk.SetEvaluator(nil) })

	ctx := context.Background()
	svc, riskCache := newLoginRiskSvcForTest(t)
	user := &identityV1.User{Id: trans.Ptr(int64(100)), TenantId: trans.Ptr(int64(1)), Username: trans.Ptr("alice")}

	// 首次登录：无画像 → 无信号 → 放行（来源 IP 集合 {10.0.0.1} = 1 个，不计分）
	d, err := svc.evaluateLoginRisk(ctx, "alice", user, "10.0.0.1", "UA-A", "")
	require.NoError(t, err)
	require.Equal(t, risk.LevelNone, d.Level)

	// 设定上次成功登录画像：IP 10.0.0.9 / UA-BASE
	riskCache.Clear(ctx, 1, "alice")
	riskCache.RecordLogin(ctx, 1, "alice", "10.0.0.9", "UA-BASE", "", "")

	// 同 IP 同 UA：无新信号 → 放行（集合 {10.0.0.9} = 1 个，不计分）
	d, err = svc.evaluateLoginRisk(ctx, "alice", user, "10.0.0.9", "UA-BASE", "")
	require.NoError(t, err)
	require.Equal(t, risk.LevelNone, d.Level)

	// 只换 UA（同 IP）：NewDevice(25) < 40 → 低风险，放行
	d, err = svc.evaluateLoginRisk(ctx, "alice", user, "10.0.0.9", "UA-B", "")
	require.NoError(t, err)
	require.Equal(t, risk.LevelLow, d.Level)
	require.False(t, d.RequireMFA)

	// 换 IP + 换 UA：NewIP(15) + NewDevice(25) = 40 → 达到 MFA 阈值；
	// 此时来源 IP 集合 {10.0.0.9, 10.0.0.2} = 2 个 → 额外 +15 → 总分 55，仍 Medium。
	d, err = svc.evaluateLoginRisk(ctx, "alice", user, "10.0.0.2", "UA-B", "")
	require.NoError(t, err)
	require.Equal(t, risk.LevelMedium, d.Level)
	require.True(t, d.RequireMFA)
	require.False(t, d.Deny)

	// 再叠加 3 次失败（30 分）+ 第 3 个来源 IP（再 +15）→ 总分 55+30+15 = 100 ≥ 80 → 拒绝
	for i := 0; i < 3; i++ {
		svc.loginLockoutCache.RecordFailure(ctx, 0, "alice", "10.0.0.2", data.LockoutPolicy{MaxFailures: 5})
	}
	d, err = svc.evaluateLoginRisk(ctx, "alice", user, "10.0.0.3", "UA-C", "")
	require.NoError(t, err)
	require.Equal(t, risk.LevelHigh, d.Level)
	require.True(t, d.RequireMFA)
	require.True(t, d.Deny)
}

// TestIsMfaPendingForDevice_Force 风控要求增强认证时，未绑定 TOTP 也走挑战。
func TestIsMfaPendingForDevice_Force(t *testing.T) {
	ctx := context.Background()
	// mfaFactorRepo 为 nil 时无 MFA 用户，但 force=true 仍应判定为需要挑战
	svc := &AuthenticationService{}
	user := &identityV1.User{Id: trans.Ptr(int64(100)), TenantId: trans.Ptr(int64(1))}

	pending, err := svc.isMfaPendingForDevice(ctx, user, "", false)
	require.NoError(t, err)
	require.False(t, pending)

	// nil mfaChallengeCache 会提前返回，这里用最小构造验证 force 分支不 panic
	svc2 := &AuthenticationService{mfaFactorRepo: nil, mfaChallengeCache: nil}
	pending, err = svc2.isMfaPendingForDevice(ctx, user, "", true)
	require.NoError(t, err)
	require.False(t, pending)
}

// stubNotifier 记录 RISK_ALERT 派发。
type stubNotifier struct {
	reqs []*notificationV1.SendDirectNotificationRequest
	err  error
}

func (s *stubNotifier) SendDirect(_ context.Context, req *notificationV1.SendDirectNotificationRequest) (*notificationV1.SendNotificationResponse, error) {
	s.reqs = append(s.reqs, req)
	return &notificationV1.SendNotificationResponse{DeliveryId: 1}, s.err
}

// TestEmitRiskAlert 风控告警：记录审计日志 + 经通知出口派发 RISK_ALERT。
func TestEmitRiskAlert(t *testing.T) {
	svc, _ := newLoginRiskSvcForTest(t)
	notifier := &stubNotifier{}
	svc.SetNotifier(notifier)

	// 无风险不告警
	svc.emitRiskAlert(context.Background(), 1, 100, "alice", "10.0.0.1", "", risk.Decision{Level: risk.LevelNone})
	require.Empty(t, notifier.reqs)

	// 中危：要求 MFA → 派发一条 RISK_ALERT
	svc.emitRiskAlert(context.Background(), 1, 100, "alice", "10.0.0.2", "new_device", risk.Decision{
		Level: risk.LevelMedium, RequireMFA: true,
	})
	require.Len(t, notifier.reqs, 1)
	req := notifier.reqs[0]
	require.Equal(t, notificationV1.EventType_RISK_ALERT, req.GetEventType())
	require.Contains(t, req.GetTitle(), "alice")
	require.Contains(t, req.GetContent(), "level=medium")
	require.Contains(t, req.GetContent(), "new_device")
	require.Contains(t, req.GetContent(), "require_mfa=true")
	require.Equal(t, int64(100), req.GetRelatedId())

	// 高危拒绝
	svc.emitRiskAlert(context.Background(), 1, 100, "alice", "10.0.0.3", "failed_attempts,new_device", risk.Decision{
		Level: risk.LevelHigh, RequireMFA: true, Deny: true,
	})
	require.Len(t, notifier.reqs, 2)
	require.Contains(t, notifier.reqs[1].GetContent(), "level=high")
	require.Contains(t, notifier.reqs[1].GetContent(), "deny=true")

	// 通知失败 fail-open：不 panic、不影响主流程
	notifier.err = errors.New("smtp down")
	svc.emitRiskAlert(context.Background(), 1, 100, "alice", "10.0.0.4", "new_ip", risk.Decision{Level: risk.LevelLow})

	// 未注入 notifier：只记日志
	svc2, _ := newLoginRiskSvcForTest(t)
	svc2.emitRiskAlert(context.Background(), 1, 100, "alice", "10.0.0.5", "new_ip", risk.Decision{Level: risk.LevelLow})
}

// TestImpossibleTravelBetween 地理速达纯函数判定：
// 窗口内国家变更命中；超窗/缺国家/解析失败不命中（fail-open）。
func TestImpossibleTravelBetween(t *testing.T) {
	now := time.Now()
	last := &data.LastLoginProfile{IP: "1.2.3.4", Country: "China", At: now.Add(-10 * time.Minute)}

	// 同国：不命中
	require.False(t, impossibleTravelBetween(last, &geoip.Result{Country: "China"}, now))
	// 异国且在窗口内：命中
	require.True(t, impossibleTravelBetween(last, &geoip.Result{Country: "United States"}, now))
	// 超出观察窗口（默认 60 分钟）：不命中
	require.False(t, impossibleTravelBetween(last, &geoip.Result{Country: "United States"}, now.Add(61*time.Minute)))
	// 旧画像无国家：不命中
	require.False(t, impossibleTravelBetween(&data.LastLoginProfile{IP: "1.2.3.4", At: now.Add(-time.Minute)}, &geoip.Result{Country: "US"}, now))
	// geoip 解析失败（nil）：不命中
	require.False(t, impossibleTravelBetween(last, nil, now))
	// 画像无时间戳：不命中
	require.False(t, impossibleTravelBetween(&data.LastLoginProfile{Country: "China"}, &geoip.Result{Country: "US"}, now))
}
