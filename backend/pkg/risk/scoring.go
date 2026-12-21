package risk

import (
	"context"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// ────────────────────────── 自适应风控（社区版内置实现） ──────────────────────────
//
// pkg/risk 的接缝（Evaluator）默认是 AllowAllEvaluator，只保证「放行」语义；
// 社区版内置一个可用的评分型评估器，按登录尝试的上下文特征打分并给出
// 「是否要求增强认证 / 是否拒绝」的判定，企业版可整体替换。
//
// 评分是**累加**的：每一项命中加分，总分映射到 RiskLevel，并按阈值决定
// RequireMFA / Deny。所有规则都是「信号」而非「判决」，因此未命中任何规则时
// 恒为 LevelNone（不改变既有登录行为）。
//
// 三条信号：
//  1. 登录失败次数（同账号窗口内连续失败）——撞库/猜密码；
//  2. 同账号并发来源 IP 数（短窗口内）——凭证外泄被多处使用；
//  3. 陌生设备（UserAgent 与最近成功登录的 UA 不一致）——新设备接入。
//
// 三条信号都需要 Redis 缓存支撑（状态由调用方在登录链路里读写），
// 本文件只做纯评分，不碰存储，便于单测。

// Signals 一次登录尝试的上下文信号（由调用方在登录链路里采集）。
type Signals struct {
	// FailedAttempts 同账号在当前窗口内的连续失败次数。
	FailedAttempts int
	// DistinctIPs 同账号在短窗口内出现过的来源 IP 数（含本次）。
	DistinctIPs int
	// NewDevice 本次 UserAgent 与最近一次成功登录的 UserAgent 不一致。
	NewDevice bool
	// NewIP 本次 IP 与最近一次成功登录的 IP 不一致。
	NewIP bool
	// ImpossibleTravel 地理速达：观察窗口内来源国家变更（粗粒度启发式——
	// geoip 只有国家/省市，无经纬度；国家级跨域在窗口内物理不可达）。
	ImpossibleTravel bool
}

// ScoringPolicy 评分型风控的策略（可在配置里调）。
type ScoringPolicy struct {
	// Enabled 是否启用；关闭时恒放行（等同 AllowAll）。
	Enabled bool
	// ThresholdMFA 总分达到该值即要求增强认证。
	ThresholdMFA int
	// ThresholdDeny 总分达到该值即直接拒绝。
	ThresholdDeny int
	// FailWeight 每次失败尝试的分值（按次数累加，封顶）。
	FailWeight int
	// FailCap 失败项最多计多少次（避免分数被无限拉高）。
	FailCap int
	// DistinctIPWeight 每个「额外来源 IP」的分值。
	DistinctIPWeight int
	// NewDeviceWeight 陌生设备的分值。
	NewDeviceWeight int
	// NewIPWeight 陌生 IP 的分值。
	NewIPWeight int
	// ImpossibleTravelWeight 地理速达（impossible travel）的分值。
	ImpossibleTravelWeight int
	// ImpossibleTravelWindowMinutes 地理速达的观察窗口（分钟）：
	// 距上次成功登录超过该时长不判速达（跨时差大的旅行是合法的）。
	ImpossibleTravelWindowMinutes int
	// ObserveOnly 仅观察模式：判定照常打分与告警，但 MFA/Deny 降级为放行
	// （「仅记录不拦截」，用于灰度观察阈值是否误伤）。
	ObserveOnly bool
	// TenantOverrides 按租户的开关/观察模式例外（key = 租户ID 十进制串）。
	// 命中例外的租户用例外的值，未列出的租户用全局值。
	TenantOverrides map[string]TenantRiskOverride
}

// TenantRiskOverride 单个租户的风控例外（nil 字段沿用全局策略）。
type TenantRiskOverride struct {
	// Enabled 为该租户单独启停风控（false = 该租户恒放行）。
	Enabled *bool
	// ObserveOnly 为该租户单独开关观察模式。
	ObserveOnly *bool
}

// EffectiveFor 返回对指定租户生效的策略（全局值 + 租户例外合成）。
// 返回副本，调用方改动不影响当前策略。
func (p ScoringPolicy) EffectiveFor(tenantID int64) ScoringPolicy {
	if len(p.TenantOverrides) == 0 || tenantID <= 0 {
		return p
	}
	ov, ok := p.TenantOverrides[strconv.FormatInt(tenantID, 10)]
	if !ok {
		return p
	}
	out := p
	if ov.Enabled != nil {
		out.Enabled = *ov.Enabled
	}
	if ov.ObserveOnly != nil {
		out.ObserveOnly = *ov.ObserveOnly
	}
	// 副本不带例外表：EffectiveFor 的结果就是「这一租户的最终策略」。
	out.TenantOverrides = nil
	return out
}

// DefaultScoringPolicy 社区版默认策略：保守，只有明显异常才升级到 MFA。
func DefaultScoringPolicy() ScoringPolicy {
	return ScoringPolicy{
		Enabled:          true,
		ThresholdMFA:     40,
		ThresholdDeny:    80,
		FailWeight:       10,
		FailCap:          3,
		DistinctIPWeight: 15,
		NewDeviceWeight:  25,
		NewIPWeight:      15,
		// 地理速达默认开（仅在 risk.enabled 主开关下生效）：单信号 50 分
		// 落在 MFA 档（40）与拒绝档（80）之间——要求第二因子而不至于拒登。
		ImpossibleTravelWeight:        50,
		ImpossibleTravelWindowMinutes: 60,
	}
}

// normalize 补齐零值（阈值类为 0 时回落到默认值；权重类为 0 表示「不计分」）。
func (p ScoringPolicy) normalize() ScoringPolicy {
	d := DefaultScoringPolicy()
	if p.ThresholdMFA <= 0 {
		p.ThresholdMFA = d.ThresholdMFA
	}
	if p.ThresholdDeny <= 0 {
		p.ThresholdDeny = d.ThresholdDeny
	}
	if p.FailCap <= 0 {
		p.FailCap = d.FailCap
	}
	if p.FailWeight == 0 {
		p.FailWeight = d.FailWeight
	}
	if p.DistinctIPWeight == 0 {
		p.DistinctIPWeight = d.DistinctIPWeight
	}
	if p.NewDeviceWeight == 0 {
		p.NewDeviceWeight = d.NewDeviceWeight
	}
	if p.NewIPWeight == 0 {
		p.NewIPWeight = d.NewIPWeight
	}
	if p.ImpossibleTravelWeight == 0 {
		p.ImpossibleTravelWeight = d.ImpossibleTravelWeight
	}
	if p.ImpossibleTravelWindowMinutes <= 0 {
		p.ImpossibleTravelWindowMinutes = d.ImpossibleTravelWindowMinutes
	}
	return p
}

// Score 把信号折算成分值（纯函数，不读写存储）。
func (p ScoringPolicy) Score(s Signals) int {
	p = p.normalize()

	score := 0

	if s.FailedAttempts > 0 {
		n := s.FailedAttempts
		if n > p.FailCap {
			n = p.FailCap
		}
		score += n * p.FailWeight
	}
	if s.DistinctIPs > 1 {
		score += (s.DistinctIPs - 1) * p.DistinctIPWeight
	}
	if s.NewDevice {
		score += p.NewDeviceWeight
	}
	if s.NewIP {
		score += p.NewIPWeight
	}
	if s.ImpossibleTravel {
		score += p.ImpossibleTravelWeight
	}

	return score
}

// Decide 按分值给出判定（纯函数）。
func (p ScoringPolicy) Decide(s Signals) Decision {
	p = p.normalize()
	if !p.Enabled {
		return Decision{Level: LevelNone}
	}

	score := p.Score(s)
	if score <= 0 {
		return Decision{Level: LevelNone}
	}

	d := Decision{Reason: reasonOf(s)}
	switch {
	case score >= p.ThresholdDeny:
		d.Level = LevelHigh
		d.RequireMFA = true
		d.Deny = true
	case score >= p.ThresholdMFA:
		d.Level = LevelMedium
		d.RequireMFA = true
	default:
		d.Level = LevelLow
	}

	// 仅观察模式：MFA/Deny 降级为放行，Level 与标记保留供审计告警。
	if p.ObserveOnly && (d.Deny || d.RequireMFA) {
		d.ObserveOnly = true
		d.Deny = false
		d.RequireMFA = false
	}
	return d
}

// reasonOf 把命中的信号拼成可读原因（日志 / 审计用）。
func reasonOf(s Signals) string {
	var parts []string
	if s.FailedAttempts > 0 {
		parts = append(parts, "failed_attempts")
	}
	if s.DistinctIPs > 1 {
		parts = append(parts, "distinct_ips")
	}
	if s.NewDevice {
		parts = append(parts, "new_device")
	}
	if s.NewIP {
		parts = append(parts, "new_ip")
	}
	if s.ImpossibleTravel {
		parts = append(parts, "impossible_travel")
	}
	return strings.Join(parts, ",")
}

// ScoringEvaluator 用 ScoringPolicy 实现的 Evaluator。
// 它本身不读信号（Signals 需调用方采集后经 SetSignals 注入），
// 因此实际使用时由 AuthenticationService 直接调 Policy.Decide。
//
// 策略支持运行时热更新：Policy 可用原子指针整体替换（管理台改风控策略后调用
// SetPolicy），正在进行的判定读到旧值或新值均可，不会撕裂。
type ScoringEvaluator struct {
	// policy 原子保存当前策略（未设置时回落到 Policy 字段）。
	policyMu atomic.Pointer[ScoringPolicy]
	// Policy 初始策略（仅构造时写入，运行期用 SetPolicy 替换）。
	Policy ScoringPolicy
	// Signals 采集函数：由装配方提供（读 Redis 信号快照）。
	Signals func(ctx context.Context, a Attempt) Signals
}

// Evaluate 实现 Evaluator。
func (e *ScoringEvaluator) Evaluate(ctx context.Context, a Attempt) (Decision, error) {
	// 租户例外优先：命中租户覆盖时用合成后的策略（enabled / observe_only 可单独翻转）。
	policy := e.CurrentPolicy().EffectiveFor(a.TenantID)
	if !policy.normalize().Enabled {
		return Decision{Level: LevelNone}, nil
	}
	// 信号来源优先级：装配方注入的 Signals 采集函数 > context 里已采集的快照
	// （登录链路走 WithSignals 传入）> 零值（恒放行）。
	s := SignalsFromContext(ctx)
	if e.Signals != nil {
		s = e.Signals(ctx, a)
	}
	return policy.Decide(s), nil
}

// CurrentPolicy 返回当前生效的策略（原子指针优先）。
func (e *ScoringEvaluator) CurrentPolicy() ScoringPolicy {
	if p := e.policyMu.Load(); p != nil {
		return *p
	}
	return e.Policy
}

// SetPolicy 热替换策略（并发安全）。
func (e *ScoringEvaluator) SetPolicy(p ScoringPolicy) {
	e.policyMu.Store(&p)
}

var _ Evaluator = (*ScoringEvaluator)(nil)

// NewScoringEvaluator 构造评分型评估器（Signals 为空时恒放行）。
func NewScoringEvaluator(policy ScoringPolicy, signals func(context.Context, Attempt) Signals) *ScoringEvaluator {
	return &ScoringEvaluator{Policy: policy, Signals: signals}
}

// ────────────────────────── 信号快照（Redis 支撑） ──────────────────────────

// Signals 采集函数放进 context 的键（未导出，避免外部依赖）。
type signalsKey struct{}

// WithSignals 把已采集的信号快照放进 context，供 ScoringEvaluator.Evaluate 读取。
// 登录链路（AuthenticationService.evaluateLoginRisk）采集完 Redis 信号后调用。
func WithSignals(ctx context.Context, s Signals) context.Context {
	return context.WithValue(ctx, signalsKey{}, s)
}

// SignalsFromContext 从 context 取回信号快照（未放回零值）。
func SignalsFromContext(ctx context.Context) Signals {
	if s, ok := ctx.Value(signalsKey{}).(Signals); ok {
		return s
	}
	return Signals{}
}

// SignalSnapshot 登录链路的信号采集结果（一次登录尝试的上下文）。
type SignalSnapshot struct {
	FailedAttempts int
	DistinctIPs    int
	NewDevice      bool
	NewIP          bool
	// ImpossibleTravel 地理速达（采集侧按最近画像国家 + 观察窗口判定后置入）。
	ImpossibleTravel bool
	AuthAt           time.Time
	// DeviceFingerprint 本次登录上报的设备指纹（device_id）；采集侧优先用它
	// 与最近成功登录的指纹比较（稳定），缺失时回退比较 UserAgent。
	DeviceFingerprint string
}

// ToSignals 转成评分用的 Signals。
func (s SignalSnapshot) ToSignals() Signals {
	return Signals{
		FailedAttempts:   s.FailedAttempts,
		DistinctIPs:      s.DistinctIPs,
		NewDevice:        s.NewDevice,
		NewIP:            s.NewIP,
		ImpossibleTravel: s.ImpossibleTravel,
	}
}
