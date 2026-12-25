package service

import (
	"context"

	"go-wind-iam/pkg/netutil"

	authenticationV1 "go-wind-iam/api/gen/go/authentication/service/v1"
	identityV1 "go-wind-iam/api/gen/go/identity/service/v1"

	"go-wind-iam/pkg/authflow"
	"go-wind-iam/pkg/hook"
	"go-wind-iam/pkg/metrics"
	"go-wind-iam/pkg/risk"
)

// 登录流程状态机（P20 重构收尾）。
//
// 此前「凭据验证之后的收尾链路」散在 doGrantTypePassword / SsoLogin 两处：
// 风控判定落地（Deny/告警/观察降级）、MFA 闸门、信任设备签发、mTLS 回显、
// 登录画像、成功钩子——两条路径各有细微不一致（如 SSO 漏了低风险告警）。
//
// loginFlow 把这条链路收拢为显式状态机：
//
//	CredentialVerified ──evaluateRisk──▶ RiskEvaluated ──finalize──▶ Completed
//
// 每一步只在合法的前驱状态上执行（非法推进返回错误并记日志），新增登录
// 入口（未来的 WebAuthn/通行密钥、联邦登录增强）直接复用同一收尾链路。
type loginFlowState int

const (
	// flowStateCredentialVerified 凭据已验证（密码校验通过,或外部 IdP 可信）。
	flowStateCredentialVerified loginFlowState = iota
	// flowStateRiskEvaluated 风控已判定且放行（Deny 在此步即终结流程）。
	flowStateRiskEvaluated
	// flowStateCompleted 令牌已签发（或已进入 MFA 挑战兑换流程）。
	flowStateCompleted
)

// String 状态可读名（日志用）。
func (s loginFlowState) String() string {
	switch s {
	case flowStateCredentialVerified:
		return "credential_verified"
	case flowStateRiskEvaluated:
		return "risk_evaluated"
	case flowStateCompleted:
		return "completed"
	default:
		return "unknown"
	}
}

// loginFlow 一次登录尝试的上下文与推进器。
type loginFlow struct {
	svc  *AuthenticationService
	ctx  context.Context
	user *identityV1.User

	username          string
	clientIP          string
	userAgent         string
	deviceFingerprint string
	// method 登录方式（指标标签；密码=sso=passkey 等入口在构造后设置）。
	method string
	// authFlow 租户级认证流编排（构造时解析；nil 仓储/解析失败=全 inherit）。
	authFlow authflow.Config

	decision risk.Decision
	state    loginFlowState
}

// newLoginFlow 从「凭据已验证」状态开始一条登录流程。
func newLoginFlow(svc *AuthenticationService, ctx context.Context, user *identityV1.User) *loginFlow {
	username := user.GetUsername()
	return &loginFlow{
		svc:               svc,
		ctx:               ctx,
		user:              user,
		username:          username,
		clientIP:          netutil.ClientIPFromContext(ctx),
		userAgent:         clientUserAgentFromContext(ctx),
		deviceFingerprint: "",
		authFlow:          svc.tenantAuthFlow(ctx, user.GetTenantId()),
		state:             flowStateCredentialVerified,
	}
}

// applyRiskMode 认证流编排的 risk 步骤生效（纯函数）：
// off=直接放行（跳过评估结果置 None）；observe=判定命中降级为仅观察；on/inherit=原样。
func applyRiskMode(d risk.Decision, flow authflow.Config) risk.Decision {
	if flow.RiskOff() {
		return risk.Decision{Level: risk.LevelNone}
	}
	if flow.RiskObserve() && (d.Deny || d.RequireMFA) {
		d.ObserveOnly = true
		d.Deny = false
		d.RequireMFA = false
	}
	return d
}

// evaluateRisk 推进风控阶段：评估、fail-closed、Deny 终结、统一告警。
// 返回 nil 表示放行（流程进入 RiskEvaluated）;返回错误即流程终结
// （拒绝/内部错误），调用方直接透传——不存在「false 但无错误」的歧义态。
func (f *loginFlow) evaluateRisk() error {
	if f.state != flowStateCredentialVerified {
		f.svc.log.Errorf("login flow: evaluateRisk on invalid state %s", f.state)
		return authenticationV1.ErrorInternalServerError("invalid login flow state")
	}

	var decision risk.Decision
	if !f.authFlow.RiskOff() {
		var rerr error
		decision, rerr = f.svc.evaluateLoginRisk(f.ctx, f.username, f.user, f.clientIP, f.userAgent, f.deviceFingerprint)
		if rerr != nil {
			f.svc.log.Warnf("evaluate login risk failed: %v", rerr)
			// 判定失败 fail-closed：按「要求增强认证」处理，不放行可疑登录。
			decision = risk.Decision{Level: risk.LevelMedium, RequireMFA: true, Reason: "evaluator_error"}
		}
	}

	decision = applyRiskMode(decision, f.authFlow)
	// 必须先 applyRiskMode 再落 f.decision，否则 risk=off / risk=observe 无法在 finalize 抑制 RequireMFA。
	f.decision = decision
	if decision.Deny {
		metrics.LoginAttempts.Inc(f.method, "risk_denied")
		f.svc.emitRiskAlert(f.ctx, f.user.GetTenantId(), f.user.GetId(), f.username, f.clientIP, decision.Reason, decision)
		f.svc.emitHook(f.ctx, hook.EventLoginFailed, f.user.GetTenantId(), f.user.GetId(), f.user.GetId(), map[string]any{
			"username":  f.username,
			"client_ip": f.clientIP,
			"reason":    "risk_denied:" + decision.Reason,
		})
		return authenticationV1.ErrorForbidden("登录风险过高，已被拒绝（%s）", decision.Reason)
	}
	// 告警统一：任何非 None 判定（含观察模式降级）都记审计+告警，
	// 密码登录与 SSO 两条入口从此不再有遗漏差异。
	if decision.Level >= risk.LevelLow {
		f.svc.emitRiskAlert(f.ctx, f.user.GetTenantId(), f.user.GetId(), f.username, f.clientIP, decision.Reason, decision)
	}

	f.state = flowStateRiskEvaluated
	return nil
}

// finalizeParams 签发收尾阶段的入口参数。
type finalizeParams struct {
	ClientType authenticationV1.ClientType
	ClientID   string
	DeviceID   string
	// DeviceToken 信任设备令牌（命中即跳过 MFA 挑战;空=不校验）。
	DeviceToken string
	// DpopJkt DPoP 公钥指纹（非空则令牌绑定到该公钥）。
	DpopJkt string
	// MtlsX5TS256 mTLS 证书指纹（非空则回显到响应,客户端据此知悉绑定生效）。
	MtlsX5TS256 string
	// GrantType / AuthMethod 成功钩子里的登录方式标注。
	GrantType  string
	AuthMethod string
	// AuthFlow 租户认证流编排（mfa=enforce 时未绑定用户按强制注册引导）。
	AuthFlow authflow.Config
	// HookExtra 成功钩子的附加字段（如 SSO 的 identity 类型）。
	HookExtra map[string]any
}

// finalize 推进签发收尾阶段：MFA 闸门 → 令牌签发 → 画像 → 成功钩子。
// 返回的响应可能只带 mfa_operation_id（MFA 挑战中,真 token 走 VerifyMFAChallenge 兑换）。
func (f *loginFlow) finalize(p finalizeParams) (*authenticationV1.LoginResponse, error) {
	if f.state != flowStateRiskEvaluated {
		f.svc.log.Errorf("login flow: finalize on invalid state %s", f.state)
		return nil, authenticationV1.ErrorInternalServerError("invalid login flow state")
	}

	// 默认沿用流程上的租户认证流配置，避免调用方漏传 p.AuthFlow 时 mfa=enforce 静默失效。
	effectiveFlow := p.AuthFlow
	if effectiveFlow == (authflow.Config{}) {
		effectiveFlow = f.authFlow
	}
	resp, err := f.svc.issueTokensForUserWithDeviceAndFlow(
		f.ctx, f.user, p.ClientType, &p.ClientID, &p.DeviceID, p.DeviceToken,
		f.decision.RequireMFA, false, effectiveFlow, p.DpopJkt,
	)
	if err != nil {
		metrics.LoginAttempts.Inc(f.method, "failed")
		return nil, err
	}
	if p.MtlsX5TS256 != "" {
		resp.MtlsX5TS256 = &p.MtlsX5TS256
	}
	// 登录结果指标：停在 MFA 挑战（真 token 走 VerifyMFAChallenge 兑换）单独计数
	if resp.GetMfaOperationId() != "" {
		metrics.LoginAttempts.Inc(f.method, "mfa_pending")
	} else {
		metrics.LoginAttempts.Inc(f.method, "success")
	}

	f.svc.recordLoginRiskProfile(f.ctx, f.user, f.clientIP, f.userAgent, f.deviceFingerprint)

	hookPayload := map[string]any{
		"username":    f.user.GetUsername(),
		"client_ip":   f.clientIP,
		"grant_type":  p.GrantType,
		"auth_method": p.AuthMethod,
	}
	for k, v := range p.HookExtra {
		hookPayload[k] = v
	}
	f.svc.emitHook(f.ctx, hook.EventLoginSucceeded, f.user.GetTenantId(), f.user.GetId(), f.user.GetId(), hookPayload)

	f.state = flowStateCompleted
	return resp, nil
}
