package data

import (
	"testing"

	"github.com/stretchr/testify/require"

	authenticationV1 "go-wind-iam/api/gen/go/authentication/service/v1"
	"go-wind-iam/pkg/risk"
)

// TestAuthenticator_RiskPolicy 读取 risk 配置段；缺省返回关闭策略。
func TestAuthenticator_RiskPolicy(t *testing.T) {
	// nil 安全
	require.False(t, (&Authenticator{}).RiskPolicy().Enabled)

	// 未配置 risk 段 → 关闭
	a := &Authenticator{cfg: &authenticationV1.AuthenticatorOption{}}
	require.False(t, a.RiskPolicy().Enabled)

	// 完整配置 → 映射到 ScoringPolicy
	a2 := &Authenticator{cfg: &authenticationV1.AuthenticatorOption{
		Risk: &authenticationV1.RiskPolicy{
			Enabled:          true,
			ThresholdMfa:     35,
			ThresholdDeny:    70,
			FailWeight:       12,
			FailCap:          4,
			DistinctIpWeight: 20,
			NewDeviceWeight:  30,
			NewIpWeight:      10,
		},
	}}
	p := a2.RiskPolicy()
	require.Equal(t, risk.ScoringPolicy{
		Enabled:          true,
		ThresholdMFA:     35,
		ThresholdDeny:    70,
		FailWeight:       12,
		FailCap:          4,
		DistinctIPWeight: 20,
		NewDeviceWeight:  30,
		NewIPWeight:      10,
	}, p)
}

// TestAuthenticator_RiskPolicy_Defaults 只写 enabled: true 时用默认策略补齐。
func TestAuthenticator_RiskPolicy_Defaults(t *testing.T) {
	a := &Authenticator{cfg: &authenticationV1.AuthenticatorOption{
		Risk: &authenticationV1.RiskPolicy{Enabled: true},
	}}
	p := a.RiskPolicy()
	require.True(t, p.Enabled)

	// 零值阈值/权重由 Decide 的 normalize 回落到默认值：陌生设备 25 分 < 默认 MFA 40 → Low
	d := p.Decide(risk.Signals{NewDevice: true})
	require.Equal(t, risk.LevelLow, d.Level)
	require.False(t, d.RequireMFA)

	// 陌生设备 + 陌生 IP = 25 + 15 = 40 ≥ 默认 40 → Medium
	d = p.Decide(risk.Signals{NewDevice: true, NewIP: true})
	require.Equal(t, risk.LevelMedium, d.Level)
	require.True(t, d.RequireMFA)
}
