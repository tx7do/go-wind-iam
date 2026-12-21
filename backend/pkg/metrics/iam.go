// iam 业务指标：登录尝试 / 登录耗时 / OIDC 令牌签发 / 令牌吊销。
// 插桩点：core 登录流程状态机（loginFlow）与 OIDC 令牌端点（oidc_service）。
package metrics

import "time"

// 登录尝试的 method 标签取值：password / sso / passkey / impersonated。
// result 标签取值：success / mfa_pending / failed / locked / denied / risk_denied。
var (
	// LoginAttempts 登录尝试计数（按登录方式 × 结果）。
	LoginAttempts = NewCounterVec("iam_login_attempts_total",
		"Login attempts by method and result.", "method", "result")
	// LoginDuration 密码登录全链路耗时（网络策略→凭据→风控→签发）。
	LoginDuration = NewHistogram("iam_login_duration_seconds",
		"Password login duration in seconds.")
)

// OidcTokens OIDC 令牌端点签发计数（grant 标签：authorization_code /
// refresh_token / client_credentials / token-exchange / ciba / device_code）。
var OidcTokens = NewCounterVec("iam_oidc_tokens_total",
	"OIDC tokens issued by grant type.", "grant")

// OidcTokenDuration OIDC 令牌端点处理耗时（含兑换/刷新/交换全部分派）。
var OidcTokenDuration = NewHistogram("iam_oidc_token_duration_seconds",
	"OIDC token endpoint duration in seconds.", .005, .01, .025, .05, .1, .25, .5, 1, 2.5)

// OidcRevocations RFC 7009 吊销计数（kind 标签：refresh_token / access_token）。
var OidcRevocations = NewCounterVec("iam_oidc_token_revocations_total",
	"Tokens revoked via RFC 7009 endpoint by kind.", "kind")

// TimeIt 测量 fn 耗时（秒）并记录到直方图（旁路观测，不改变返回值）。
func TimeIt(h *Histogram, fn func()) {
	if h == nil {
		fn()
		return
	}
	start := time.Now()
	fn()
	h.Observe(time.Since(start).Seconds())
}
