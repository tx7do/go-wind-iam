// Package authflow 租户级认证流编排配置的解析与生效语义。
//
// 配置存 sys_tenants.auth_flow_json（JSON 文本），三个步骤键：
//
//	{"captcha":"inherit|on|off","risk":"inherit|on|observe|off","mfa":"inherit|enforce"}
//
// 语义约定：
//   - 缺省键 / 非法值 / 解析失败一律 inherit（沿用全局策略，fail-open）；
//   - captcha：租户只能「收敛」——off 在全局开启时对本租户关闭；
//     租户 on 不能越过全局打开（前端 widget 由全局 branding 下发渲染，
//     越过全局会造成前端无 widget 而后端强校验的死锁）；
//   - risk：off=本租户跳过风控评估；observe=照常评估但 MFA/Deny 降级放行
//     （打 ObserveOnly 标记供审计）；on/inherit=全局策略原样生效；
//   - mfa：enforce=本租户未绑定第二因子的用户按强制注册引导处理（复用
//     mfa_enforcement 语义）；刻意不提供「 outright 关闭 MFA」（安全反模式）。
package authflow

import "encoding/json"

// 步骤模式常量。
const (
	ModeInherit  = "inherit"
	ModeOn       = "on"
	ModeOff      = "off"
	ModeObserve  = "observe"
	ModeEnforce  = "enforce"
)

// Config 认证流配置（Parse 失败时为零值 = 全 inherit）。
type Config struct {
	Captcha string `json:"captcha,omitempty"`
	Risk    string `json:"risk,omitempty"`
	MFA     string `json:"mfa,omitempty"`
}

// Parse 解析租户 auth_flow_json；空串 / 非法 JSON / 非对象一律零值（全 inherit）。
func Parse(raw string) Config {
	var c Config
	if raw == "" {
		return c
	}
	var m map[string]string
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		return Config{}
	}
	c.Captcha = normalizeMode(m["captcha"], ModeInherit, ModeOn, ModeOff)
	c.Risk = normalizeMode(m["risk"], ModeInherit, ModeOn, ModeObserve, ModeOff)
	c.MFA = normalizeMode(m["mfa"], ModeInherit, ModeEnforce)
	return c
}

// normalizeMode 取合法值；不在白名单（含空串）回退 def。
func normalizeMode(v, def string, allowed ...string) string {
	for _, a := range allowed {
		if v == a {
			return v
		}
	}
	return def
}

// CaptchaOff 租户显式关闭 captcha。
func (c Config) CaptchaOff() bool { return c.Captcha == ModeOff }

// RiskOff 租户跳过风控评估。
func (c Config) RiskOff() bool { return c.Risk == ModeOff }

// RiskObserve 租户风控仅观察（判定命中也放行，保留标记供审计）。
func (c Config) RiskObserve() bool { return c.Risk == ModeObserve }

// MFAEnforced 租户强制未绑定用户注册第二因子。
func (c Config) MFAEnforced() bool { return c.MFA == ModeEnforce }

// EffectiveCaptcha captcha 生效值：全局开启 且 租户未显式关闭。
// 租户 on 不能越过全局打开（渲染由全局 branding 驱动，见包注释）。
func EffectiveCaptcha(globalEnabled bool, c Config) bool {
	return globalEnabled && !c.CaptchaOff()
}
