package risk

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestScoringPolicy_Score 纯评分：各信号按权重累加，失败次数封顶。
func TestScoringPolicy_Score(t *testing.T) {
	p := DefaultScoringPolicy()

	// 无信号 → 0
	require.Equal(t, 0, p.Score(Signals{}))

	// 失败次数：每次 10 分，封顶 3 次
	require.Equal(t, 10, p.Score(Signals{FailedAttempts: 1}))
	require.Equal(t, 30, p.Score(Signals{FailedAttempts: 3}))
	require.Equal(t, 30, p.Score(Signals{FailedAttempts: 9}), "超过 FailCap 不再累加")

	// 额外来源 IP：第 2 个起每个 +15
	require.Equal(t, 15, p.Score(Signals{DistinctIPs: 2}))
	require.Equal(t, 30, p.Score(Signals{DistinctIPs: 3}))

	// 陌生设备 +25、陌生 IP +15
	require.Equal(t, 25, p.Score(Signals{NewDevice: true}))
	require.Equal(t, 15, p.Score(Signals{NewIP: true}))

	// 组合：失败 1 次(10) + 陌生设备(25) + 陌生 IP(15) = 50
	require.Equal(t, 50, p.Score(Signals{FailedAttempts: 1, NewDevice: true, NewIP: true}))
}

// TestScoringPolicy_Decide 分档：低风险放行、中风险要 MFA、高风险拒绝。
func TestScoringPolicy_Decide(t *testing.T) {
	p := DefaultScoringPolicy()

	// 无信号 → LevelNone，不要求 MFA、不拒绝
	d := p.Decide(Signals{})
	require.Equal(t, LevelNone, d.Level)
	require.False(t, d.RequireMFA)
	require.False(t, d.Deny)

	// 只有陌生 IP（15 分）→ LevelLow，仍放行
	d = p.Decide(Signals{NewIP: true})
	require.Equal(t, LevelLow, d.Level)
	require.False(t, d.RequireMFA)
	require.False(t, d.Deny)

	// 陌生设备 + 陌生 IP = 40 ≥ ThresholdMFA(40) → LevelMedium + RequireMFA
	d = p.Decide(Signals{NewDevice: true, NewIP: true})
	require.Equal(t, LevelMedium, d.Level)
	require.True(t, d.RequireMFA)
	require.False(t, d.Deny)
	require.Contains(t, d.Reason, "new_device")
	require.Contains(t, d.Reason, "new_ip")

	// 失败 3 次(30) + 陌生设备(25) + 陌生 IP(15) = 70 → 仍 Medium
	d = p.Decide(Signals{FailedAttempts: 3, NewDevice: true, NewIP: true})
	require.Equal(t, LevelMedium, d.Level)
	require.True(t, d.RequireMFA)
	require.False(t, d.Deny)

	// 失败 3 次(30) + 额外 2 个 IP(30) + 陌生设备(25) + 陌生 IP(15) = 100 ≥ 80 → 拒绝
	d = p.Decide(Signals{FailedAttempts: 3, DistinctIPs: 3, NewDevice: true, NewIP: true})
	require.Equal(t, LevelHigh, d.Level)
	require.True(t, d.RequireMFA)
	require.True(t, d.Deny)
}

// TestScoringPolicy_Disabled 关闭时恒放行。
func TestScoringPolicy_Disabled(t *testing.T) {
	p := DefaultScoringPolicy()
	p.Enabled = false

	d := p.Decide(Signals{FailedAttempts: 9, DistinctIPs: 9, NewDevice: true, NewIP: true})
	require.Equal(t, LevelNone, d.Level)
	require.False(t, d.RequireMFA)
	require.False(t, d.Deny)
}

// TestScoringEvaluator_Evaluate 评估器走注入的 Signals 采集函数。
func TestScoringEvaluator_Evaluate(t *testing.T) {
	ev := NewScoringEvaluator(DefaultScoringPolicy(), func(_ context.Context, a Attempt) Signals {
		return Signals{FailedAttempts: 1, NewDevice: true, NewIP: a.IP == ""}
	})

	d, err := ev.Evaluate(context.Background(), Attempt{IP: "10.0.0.1"})
	require.NoError(t, err)
	// 失败 1 次(10) + 陌生设备(25) = 35 < 40 → Low
	require.Equal(t, LevelLow, d.Level)
	require.False(t, d.RequireMFA)

	// 空 IP 额外触发 NewIP(+15) → 50 ≥ 40 → Medium
	d, err = ev.Evaluate(context.Background(), Attempt{})
	require.NoError(t, err)
	require.Equal(t, LevelMedium, d.Level)
	require.True(t, d.RequireMFA)

	// 未注入 Signals 时恒放行
	ev2 := NewScoringEvaluator(DefaultScoringPolicy(), nil)
	d, err = ev2.Evaluate(context.Background(), Attempt{})
	require.NoError(t, err)
	require.Equal(t, LevelNone, d.Level)
}

// TestScoringEvaluator_SignalsFromContext 登录链路经 WithSignals 传入信号。
func TestScoringEvaluator_SignalsFromContext(t *testing.T) {
	ev := NewScoringEvaluator(DefaultScoringPolicy(), nil)
	ctx := WithSignals(context.Background(), Signals{NewDevice: true, NewIP: true})

	d, err := ev.Evaluate(ctx, Attempt{})
	require.NoError(t, err)
	// NewDevice(25) + NewIP(15) = 40 ≥ ThresholdMFA → 要求 MFA
	require.Equal(t, LevelMedium, d.Level)
	require.True(t, d.RequireMFA)

	// 注入的 Signals 采集函数优先于 context
	ev2 := NewScoringEvaluator(DefaultScoringPolicy(), func(_ context.Context, _ Attempt) Signals {
		return Signals{FailedAttempts: 9}
	})
	d, err = ev2.Evaluate(ctx, Attempt{})
	require.NoError(t, err)
	require.Equal(t, LevelLow, d.Level, "采集函数返回 30 分，覆盖 context 里的 40 分")

	// context 里没有信号 → 零值 → 恒放行
	d, err = ev.Evaluate(context.Background(), Attempt{})
	require.NoError(t, err)
	require.Equal(t, LevelNone, d.Level)
	require.False(t, d.RequireMFA)
}

// TestSignalSnapshot_ToSignals 快照转换。
func TestSignalSnapshot_ToSignals(t *testing.T) {
	s := SignalSnapshot{FailedAttempts: 2, DistinctIPs: 3, NewDevice: true, NewIP: false}
	got := s.ToSignals()
	require.Equal(t, Signals{FailedAttempts: 2, DistinctIPs: 3, NewDevice: true, NewIP: false}, got)
}

// TestDecide_ObserveOnly 仅观察模式：判定命中也放行，仅打标记。
func TestDecide_ObserveOnly(t *testing.T) {
	p := DefaultScoringPolicy()
	p.ObserveOnly = true

	// 阈值会命中 Deny 的信号（失败 3 次 = 30 + 新设备 25 = 55 ≥ 40 MFA；再加 IP 到 80+）
	hot := Signals{FailedAttempts: 3, NewDevice: true, DistinctIPs: 2}
	d := p.Decide(hot)
	require.True(t, d.ObserveOnly, "观察模式应打标记")
	require.False(t, d.Deny, "观察模式不拦截")
	require.False(t, d.RequireMFA, "观察模式不强制 MFA")
	require.NotEqual(t, LevelNone, d.Level, "等级保留供审计")

	// 未命中判定时无标记
	require.False(t, p.Decide(Signals{}).ObserveOnly)

	// 全局关闭观察模式恢复正常拦截
	p.ObserveOnly = false
	require.False(t, p.Decide(hot).ObserveOnly)
}

// TestEffectiveFor 租户例外合成：覆盖 enabled / observe_only，未命中租户用全局。
func TestEffectiveFor(t *testing.T) {
	p := DefaultScoringPolicy()
	off := false
	on := true
	p.TenantOverrides = map[string]TenantRiskOverride{
		"1": {Enabled: &off},
		"2": {ObserveOnly: &on},
	}

	t1 := p.EffectiveFor(1)
	require.False(t, t1.Enabled, "租户 1 关闭风控")
	require.Equal(t, p.ObserveOnly, t1.ObserveOnly)
	require.Nil(t, t1.TenantOverrides, "合成结果不带例外表")

	t2 := p.EffectiveFor(2)
	require.True(t, t2.Enabled)
	require.True(t, t2.ObserveOnly, "租户 2 开观察模式")

	t3 := p.EffectiveFor(3)
	require.Equal(t, p.Enabled, t3.Enabled)
	require.Equal(t, p.ObserveOnly, t3.ObserveOnly)

	// 租户 1 关闭后 Evaluate 恒放行（经评估器路径）
	e := NewScoringEvaluator(p, nil)
	ctx := WithSignals(context.Background(), Signals{FailedAttempts: 3, NewDevice: true, DistinctIPs: 2})
	d, err := e.Evaluate(ctx, Attempt{TenantID: 1})
	require.NoError(t, err)
	require.Equal(t, LevelNone, d.Level)

	// 租户 2 观察模式生效
	d, err = e.Evaluate(ctx, Attempt{TenantID: 2})
	require.NoError(t, err)
	require.True(t, d.ObserveOnly)
	require.False(t, d.Deny)
}

// TestScore_ImpossibleTravel 地理速达信号：命中加分并进 reason；未命中不影响总分。
func TestScore_ImpossibleTravel(t *testing.T) {
	p := DefaultScoringPolicy()

	// 仅速达：50 分 → MFA 档（40 ≤ 50 < 80）
	d := p.Decide(Signals{ImpossibleTravel: true})
	require.Equal(t, LevelMedium, d.Level)
	require.True(t, d.RequireMFA)
	require.False(t, d.Deny)
	require.Contains(t, d.Reason, "impossible_travel")

	// 速达 + 新设备（50+25=75）仍 MFA 档；再加陌生 IP（+15=90）入拒绝档
	require.Equal(t, LevelMedium, p.Decide(Signals{ImpossibleTravel: true, NewDevice: true}).Level)
	require.Equal(t, LevelHigh, p.Decide(Signals{ImpossibleTravel: true, NewDevice: true, NewIP: true}).Level)

	// 无速达时不加分
	require.Equal(t, LevelNone, p.Decide(Signals{}).Level)
	require.NotContains(t, reasonOf(Signals{NewIP: true}), "impossible_travel")
}

// TestCurrentScoringPolicy 包级策略读取：未装配评分器时回默认（含 normalize）。
func TestCurrentScoringPolicy(t *testing.T) {
	p := CurrentScoringPolicy()
	require.Equal(t, 50, p.ImpossibleTravelWeight)
	require.Equal(t, 60, p.ImpossibleTravelWindowMinutes)
}
