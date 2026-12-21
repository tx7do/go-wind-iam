package service

import (
	"testing"

	"github.com/stretchr/testify/require"

	"go-wind-iam/pkg/authflow"
	"go-wind-iam/pkg/risk"
)

// TestApplyRiskMode 认证流 risk 步骤生效：off 放行 / observe 降级仅观察 / inherit 原样。
func TestApplyRiskMode(t *testing.T) {
	hot := risk.Decision{Level: risk.LevelHigh, RequireMFA: true, Deny: true, Reason: "test"}

	// off：跳过判定直接放行
	got := applyRiskMode(hot, authflow.Config{Risk: "off"})
	require.Equal(t, risk.LevelNone, got.Level)
	require.False(t, got.Deny)
	require.False(t, got.RequireMFA)

	// observe：命中降级为仅观察（标记保留，MFA/Deny 降级）
	got = applyRiskMode(hot, authflow.Config{Risk: "observe"})
	require.True(t, got.ObserveOnly)
	require.False(t, got.Deny)
	require.False(t, got.RequireMFA)
	require.Equal(t, risk.LevelHigh, got.Level, "Level 保留供审计")

	// inherit/on：原样透传
	got = applyRiskMode(hot, authflow.Config{})
	require.True(t, got.Deny)
	require.True(t, got.RequireMFA)
	require.False(t, got.ObserveOnly)

	// 低风险命中 + observe：无 MFA/Deny 可降级，原样
	low := risk.Decision{Level: risk.LevelLow}
	got = applyRiskMode(low, authflow.Config{Risk: "observe"})
	require.False(t, got.ObserveOnly)
	require.Equal(t, risk.LevelLow, got.Level)
}

// TestTenantAuthFlow_NilRepo 仓储未装配时全 inherit（fail-open）。
func TestTenantAuthFlow_NilRepo(t *testing.T) {
	s := &AuthenticationService{}
	require.Equal(t, authflow.Config{}, s.tenantAuthFlow(t.Context(), 1))
	require.False(t, s.tenantAuthFlow(t.Context(), 0).RiskOff())
}
