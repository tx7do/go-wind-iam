package service

import (
	"context"
	"testing"

	"github.com/go-kratos/kratos/v2/log"
	"github.com/stretchr/testify/require"
	"github.com/tx7do/go-utils/trans"

	identityV1 "go-wind-iam/api/gen/go/identity/service/v1"
)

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
