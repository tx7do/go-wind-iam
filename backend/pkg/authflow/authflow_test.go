package authflow

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// TestParse 解析：合法值收录、非法值/缺省键回 inherit、坏 JSON 全 inherit。
func TestParse(t *testing.T) {
	c := Parse(`{"captcha":"off","risk":"observe","mfa":"enforce"}`)
	require.Equal(t, "off", c.Captcha)
	require.Equal(t, "observe", c.Risk)
	require.Equal(t, "enforce", c.MFA)
	require.True(t, c.CaptchaOff())
	require.True(t, c.RiskObserve())
	require.True(t, c.MFAEnforced())

	// 非法值回退 inherit
	c2 := Parse(`{"captcha":"maybe","risk":"banana"}`)
	require.Equal(t, ModeInherit, c2.Captcha)
	require.Equal(t, ModeInherit, c2.Risk)
	require.False(t, c2.RiskOff())

	// 坏 JSON / 空串：全 inherit
	require.Equal(t, Config{}, Parse("not-json"))
	require.Equal(t, Config{}, Parse(""))
	require.False(t, Config{}.RiskOff())
}

// TestEffectiveCaptcha 生效语义：全局开 + 租户 off = 关；租户 on 不能越过全局关。
func TestEffectiveCaptcha(t *testing.T) {
	require.True(t, EffectiveCaptcha(true, Parse(`{}`)))
	require.False(t, EffectiveCaptcha(true, Parse(`{"captcha":"off"}`)), "租户收敛关闭")
	require.False(t, EffectiveCaptcha(false, Parse(`{"captcha":"on"}`)), "租户不能越过全局打开")
	require.False(t, EffectiveCaptcha(false, Parse(`{}`)))
}

// TestApplyRiskMode helper 在 service 包——此处仅锁包级语义常量。
func TestModeConstants(t *testing.T) {
	require.Equal(t, "inherit", ModeInherit)
	require.Equal(t, "observe", ModeObserve)
}
