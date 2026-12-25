package service

import (
	"context"
	"sync/atomic"
	"testing"

	"github.com/go-kratos/kratos/v2/log"
	"github.com/stretchr/testify/require"
	"github.com/tx7do/go-utils/trans"

	identityV1 "go-wind-iam/api/gen/go/identity/service/v1"
	"go-wind-iam/pkg/authflow"
	"go-wind-iam/pkg/risk"
)

type stubRiskEvaluator struct {
	called   atomic.Int32
	decision risk.Decision
	err      error
}

func (e *stubRiskEvaluator) Evaluate(context.Context, risk.Attempt) (risk.Decision, error) {
	e.called.Add(1)
	return e.decision, e.err
}

// TestLoginFlow_AuthFlowRiskOffAndObserve 回归：evaluateRisk 必须先 applyRiskMode 再落 f.decision，
// 且 risk=off 时跳过风险评估；否则 risk=off / risk=observe 无法抑制 finalize 里的 RequireMFA。
func TestLoginFlow_AuthFlowRiskOffAndObserve(t *testing.T) {
	eval := &stubRiskEvaluator{
		decision: risk.Decision{Level: risk.LevelHigh, RequireMFA: true, Deny: true, Reason: "high_risk"},
	}
	risk.SetEvaluator(eval)
	t.Cleanup(func() { risk.SetEvaluator(nil) })

	svc := &AuthenticationService{log: log.NewHelper(log.DefaultLogger)}
	user := &identityV1.User{Id: trans.Ptr(int64(1)), TenantId: trans.Ptr(int64(1)), Username: trans.Ptr("alice")}

	// risk=off：不调用评估器，f.decision 置 None（Deny/RequireMFA 均 false）
	flowOff := newLoginFlow(svc, context.Background(), user)
	flowOff.authFlow = authflow.Config{Risk: authflow.ModeOff}
	require.NoError(t, flowOff.evaluateRisk())
	require.Equal(t, int32(0), eval.called.Load(), "risk=off 必须跳过 evaluateLoginRisk")
	require.Equal(t, risk.LevelNone, flowOff.decision.Level)
	require.False(t, flowOff.decision.RequireMFA)
	require.False(t, flowOff.decision.Deny)
	require.Equal(t, flowStateRiskEvaluated, flowOff.state)

	// risk=observe：照常评估，但落进 f.decision 的结论必须降级（Deny/RequireMFA 均 false，ObserveOnly=true）
	flowObs := newLoginFlow(svc, context.Background(), user)
	flowObs.authFlow = authflow.Config{Risk: authflow.ModeObserve}
	require.NoError(t, flowObs.evaluateRisk())
	require.Equal(t, int32(1), eval.called.Load(), "risk=observe 应正常调用评估器")
	require.True(t, flowObs.decision.ObserveOnly)
	require.Equal(t, risk.LevelHigh, flowObs.decision.Level)
	require.False(t, flowObs.decision.RequireMFA, "observe 必须抑制 f.decision.RequireMFA")
	require.False(t, flowObs.decision.Deny, "observe 必须抑制 f.decision.Deny")
	require.Equal(t, flowStateRiskEvaluated, flowObs.state)

	// risk=on/inherit：拒绝流程并保留原判定
	flowDeny := newLoginFlow(svc, context.Background(), user)
	require.Error(t, flowDeny.evaluateRisk())
	require.True(t, flowDeny.decision.Deny)
	require.True(t, flowDeny.decision.RequireMFA)
}

// TestLoginFlow_InvalidStateTransitions 状态机只接受合法推进序列：
// CredentialVerified → evaluateRisk → RiskEvaluated → finalize → Completed。
func TestLoginFlow_InvalidStateTransitions(t *testing.T) {
	svc := &AuthenticationService{log: log.NewHelper(log.DefaultLogger)}
	user := &identityV1.User{Id: trans.Ptr(int64(1)), TenantId: trans.Ptr(int64(1)), Username: trans.Ptr("alice")}

	// finalize 在 CredentialVerified 状态直接调用 → 拒绝（必须先过风控）
	flow := newLoginFlow(svc, context.Background(), user)
	_, err := flow.finalize(finalizeParams{GrantType: "password"})
	require.Error(t, err, "跳过风控直接 finalize 必须被状态机拒绝")

	// evaluateRisk 重复推进（已完成 finalize 后再评估）→ 拒绝
	flow2 := newLoginFlow(svc, context.Background(), user)
	flow2.state = flowStateCompleted
	require.Error(t, flow2.evaluateRisk(), "Completed 状态不能再评估")

	// 合法推进到 RiskEvaluated 后 finalize 通过状态检查（其内部依赖为 nil 时会再报错,但不是状态错误）
	flow3 := newLoginFlow(svc, context.Background(), user)
	// 无风险判定器（risk.IsConfigured=false）→ 判定恒 None → 放行
	require.NoError(t, flow3.evaluateRisk())
	require.Equal(t, flowStateRiskEvaluated, flow3.state)
}

// TestLoginFlowState_String 状态可读名（日志用）。
func TestLoginFlowState_String(t *testing.T) {
	require.Equal(t, "credential_verified", flowStateCredentialVerified.String())
	require.Equal(t, "risk_evaluated", flowStateRiskEvaluated.String())
	require.Equal(t, "completed", flowStateCompleted.String())
	require.Equal(t, "unknown", loginFlowState(99).String())
}
