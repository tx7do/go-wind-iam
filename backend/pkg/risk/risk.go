// Package risk 是认证风险判定的接缝(seam)。
//
// 开源社区版使用默认的 AllowAllEvaluator:所有登录尝试恒放行、不要求增强认证。
// 企业版构建(go-wind-iam-enterprise 私有仓库)在进程装配时通过 SetEvaluator
// 注入真实实现(自适应风控、设备指纹识别)。
//
// 约定:登录链路在凭证校验通过后调用 Evaluate,按判定决定是否要求 MFA
// 或拒绝;本包不感知具体风控规则与判定算法,避免企业特性反向牵引开源代码。
package risk

import (
	"context"
	"sync"
	"time"
)

// RiskLevel 风险等级。
type RiskLevel int

const (
	LevelNone   RiskLevel = iota // 无风险
	LevelLow                     // 低
	LevelMedium                  // 中(建议增强认证)
	LevelHigh                    // 高(建议拒绝)
)

// String 风险等级的可读名（审计表 / 日志用）。
func (l RiskLevel) String() string {
	switch l {
	case LevelLow:
		return "low"
	case LevelMedium:
		return "medium"
	case LevelHigh:
		return "high"
	default:
		return "none"
	}
}

// Attempt 一次登录尝试的上下文快照。
type Attempt struct {
	// TenantID/UserID 凭证校验通过后的主体;预认证探测(如未知用户名)时为零值。
	TenantID int64
	UserID   int64
	Username string
	// IP/UserAgent/DeviceFingerprint 客户端环境;指纹由企业版实现提供,
	// 社区版恒为空串。
	IP                string
	UserAgent         string
	DeviceFingerprint string
	// AuthAt 登录发生时间。
	AuthAt time.Time
}

// Decision 风险判定结论。
type Decision struct {
	Level  RiskLevel
	Reason string
	// RequireMFA 要求在密码之外追加 MFA 挑战。
	RequireMFA bool
	// Deny 直接拒绝本次登录(高危)。
	Deny bool
	// ObserveOnly 仅观察模式:判定本身命中了 MFA/Deny,但策略配置为
	// 「只记录不拦截」,Deny/RequireMFA 已被降级为 false,Level 保留原值。
	// 审计与告警照常,登录放行。社区版评分型评估器设置;企业版可自行复用。
	ObserveOnly bool
}

// Evaluator 风险判定器。实现必须保证并发安全。
type Evaluator interface {
	// Evaluate 对一次登录尝试给出判定;实现不得返回 error 以外的放行信号,
	// 判定失败应按 fail-closed 语义由调用方处理。
	Evaluate(ctx context.Context, attempt Attempt) (Decision, error)
}

// AllowAllEvaluator 社区构建的默认实现:恒放行、不要求增强认证。
type AllowAllEvaluator struct{}

func (AllowAllEvaluator) Evaluate(context.Context, Attempt) (Decision, error) {
	return Decision{Level: LevelNone}, nil
}

var (
	mu           sync.RWMutex
	current      Evaluator = AllowAllEvaluator{}
	evaluatorSet bool
)

// SetEvaluator 注入风险判定器;企业版入口进程在启动装配时调用一次。
// 传 nil 重置回社区默认。
func SetEvaluator(e Evaluator) {
	mu.Lock()
	defer mu.Unlock()
	if e == nil {
		current = AllowAllEvaluator{}
		evaluatorSet = false
		return
	}
	current = e
	evaluatorSet = true
}

// Current 返回当前判定器。
func Current() Evaluator {
	mu.RLock()
	defer mu.RUnlock()
	return current
}

// IsConfigured 是否已装配真实判定器(企业构建)。
func IsConfigured() bool {
	mu.RLock()
	defer mu.RUnlock()
	return evaluatorSet
}

// Evaluate 快捷判定:按当前判定器评估一次登录尝试。
func Evaluate(ctx context.Context, attempt Attempt) (Decision, error) {
	return Current().Evaluate(ctx, attempt)
}

// ReloadScoringPolicy 热更新当前评分型评估器的策略。
//
// 返回 true 表示当前判定器是 *ScoringEvaluator 且策略已替换；
// 返回 false 表示当前判定器是其它实现（如企业版）或未装配，由调用方决定是否重置。
func ReloadScoringPolicy(p ScoringPolicy) bool {
	mu.RLock()
	cur := current
	mu.RUnlock()

	se, ok := cur.(*ScoringEvaluator)
	if !ok {
		return false
	}
	se.SetPolicy(p)
	return true
}

// CurrentScoringPolicy 返回当前评分型评估器的生效策略（对社区默认评估器
// 返回默认策略）。登录链路采集侧（如地理速达的观察窗口）据此取参，
// 不必自己维护一份配置副本。
func CurrentScoringPolicy() ScoringPolicy {
	mu.RLock()
	cur := current
	mu.RUnlock()

	if se, ok := cur.(*ScoringEvaluator); ok {
		return se.CurrentPolicy().normalize()
	}
	return DefaultScoringPolicy().normalize()
}
