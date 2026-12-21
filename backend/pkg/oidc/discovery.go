package oidc

// DiscoveryDocument OIDC Discovery 文档(OIDC Discovery §3),
// 字段为第三方系统(Grafana/GitLab/Jenkins...)自动配置所需的最小充分集。
type DiscoveryDocument struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	UserInfoEndpoint      string `json:"userinfo_endpoint"`
	JWKSURI               string `json:"jwks_uri"`

	ResponseTypesSupported           []string `json:"response_types_supported"`
	GrantTypesSupported              []string `json:"grant_types_supported"`
	SubjectTypesSupported            []string `json:"subject_types_supported"`
	IDTokenSigningAlgValuesSupported []string `json:"id_token_signing_alg_values_supported"`
	ScopesSupported                  []string `json:"scopes_supported"`
	CodeChallengeMethodsSupported    []string `json:"code_challenge_methods_supported"`

	ClaimsSupported []string `json:"claims_supported"`

	IntrospectionEndpoint       string `json:"introspection_endpoint,omitempty"`
	DeviceAuthorizationEndpoint string `json:"device_authorization_endpoint,omitempty"`
	// RevocationEndpoint RFC 7009 吊销端点（client 认证后主动吊销令牌）。
	RevocationEndpoint string `json:"revocation_endpoint,omitempty"`

	// OIDC Session Management（check_session_iframe;RP postMessage 轮询会话状态）。
	CheckSessionIframe string `json:"check_session_iframe,omitempty"`

	// CIBA（OpenID Client Initiated Backchannel Authentication Core 1.0）。
	BackchannelAuthenticationEndpoint      string   `json:"backchannel_authentication_endpoint,omitempty"`
	BackchannelTokenDeliveryModesSupported []string `json:"backchannel_token_delivery_modes_supported,omitempty"`

	// 动态客户端注册（RFC 7591/7592）。
	RegistrationEndpoint string `json:"registration_endpoint,omitempty"`
	// 推送授权请求（RFC 9126）。
	PushedAuthorizationRequestEndpoint string `json:"pushed_authorization_request_endpoint,omitempty"`
	// Front-Channel Logout（OIDC Front-Channel Logout 1.0）。
	FrontchannelLogoutSupported        bool `json:"frontchannel_logout_supported,omitempty"`
	FrontchannelLogoutSessionSupported bool `json:"frontchannel_logout_session_supported,omitempty"`

	// TokenExchange / RFC 8693 扩展声明。
	TokenEndpointAuthMethodsSupported []string `json:"token_endpoint_auth_methods_supported,omitempty"`
	TokenExchangeSupported            bool     `json:"token_exchange_supported,omitempty"`
	TokenTypesSupported               []string `json:"token_types_supported,omitempty"`
}

// EndpointPaths 规范路径常量(discovery 与 protocol_server 共用,漂移即编译错)。
const (
	PathDiscovery = "/.well-known/openid-configuration"
	PathJWKS      = "/jwks.json"
	PathAuthorize = "/oauth2/v2/authorize"
	PathToken     = "/oauth2/v2/token"
	PathUserinfo  = "/userinfo"
	PathLogin     = "/oauth2/v2/login" // 内置登录页表单提交端点(非协议端点)
	// PathIntrospection 令牌自检端点(RFC 7662 §2;client 认证后查询令牌状态)。
	PathIntrospection = "/oauth2/v2/token/introspection"
	// PathRevoke 令牌吊销端点(RFC 7009 §2;client 认证后主动吊销
	// access_token / refresh_token,授权链不可续期)。
	PathRevoke = "/oauth2/v2/revoke"
	// PathRegister 动态客户端注册端点(RFC 7591;管理子端点为 /{client_id})。
	PathRegister = "/oauth2/v2/register"
	// PathPAR 推送授权请求端点(RFC 9126)。
	PathPAR = "/oauth2/v2/par"
	// PathCiba CIBA 后通道认证端点(OpenID CIBA Core;backchannel_authentication_endpoint)。
	PathCiba = "/oauth2/v2/bc-authorize"
	// PathCibaApproval CIBA 用户确认页(非协议端点;login_hint 用户以已登录会话批准/拒绝)。
	PathCibaApproval = "/oauth2/v2/ciba"
	// PathCheckSession OIDC Session Management 的 OP iframe 端点
	// (RP 隐藏 iframe 加载,postMessage 轮询会话状态)。
	PathCheckSession = "/oauth2/v2/check-session"
	// PathDevice 设备授权码验证/批准页(RFC 8628 §3.3)。
	PathDevice  = "/oauth2/v2/device"
	PathLogout  = "/oauth2/v2/logout"  // RP 发起的单点登出(front-channel 简化版)
	PathConsent = "/oauth2/v2/consent" // 授权同意页(非协议端点)

	// PathBranding 公开品牌查询端点(登录前匿名可读):按 ?tenant=<code> 返回白标主题
	// (展示名/Logo/主色/登录域名),供前端登录页在渲染前拉取品牌。
	PathBranding = "/oauth2/v2/branding"
	// PathIdentitySources 登录页身份源端点(B2B 组织感知;公开匿名):
	// ?tenant=<code>&org=<orgCode> 返回启用的联邦身份源(组织 idp_filter_json 过滤)。
	PathIdentitySources = "/oauth2/v2/identity-sources"
)

// StandardEndpointPrefix issuer 前缀下的标准端点相对路径。
const issuerSuffixAuthorize = PathAuthorize
const _ = issuerSuffixAuthorize // 编译期引用位

// NewDiscoveryDocument 以 issuer(如 https://auth.example.com)构建 Discovery 文档。
// 端点一律绝对 URL(规范要求)。
func NewDiscoveryDocument(issuer string) *DiscoveryDocument {
	return &DiscoveryDocument{
		Issuer:                issuer,
		AuthorizationEndpoint: issuer + PathAuthorize,
		TokenEndpoint:         issuer + PathToken,
		UserInfoEndpoint:      issuer + PathUserinfo,
		JWKSURI:               issuer + PathJWKS,

		ResponseTypesSupported:           SupportedResponseTypes(),
		GrantTypesSupported:              SupportedGrantTypes(),
		SubjectTypesSupported:            []string{"public"},
		IDTokenSigningAlgValuesSupported: []string{"RS256"},
		ScopesSupported:                  SupportedScopes(),
		CodeChallengeMethodsSupported:    SupportedCodeChallengeMethods(),

		IntrospectionEndpoint:                  issuer + PathIntrospection,
		RevocationEndpoint:                     issuer + PathRevoke,
		DeviceAuthorizationEndpoint:            issuer + PathDevice,
		RegistrationEndpoint:                   issuer + PathRegister,
		CheckSessionIframe:                     issuer + PathCheckSession,
		BackchannelAuthenticationEndpoint:      issuer + PathCiba,
		BackchannelTokenDeliveryModesSupported: []string{"poll"},
		PushedAuthorizationRequestEndpoint:     issuer + PathPAR,
		FrontchannelLogoutSupported:            true,
		FrontchannelLogoutSessionSupported:     true,
		TokenEndpointAuthMethodsSupported:      []string{"client_secret_post", "client_secret_basic"},
		TokenExchangeSupported:                 true,
		TokenTypesSupported:                    []string{TokenTypeAccessToken},

		ClaimsSupported: []string{
			"iss", "sub", "aud", "exp", "iat", "auth_time", "nonce",
			"preferred_username", "name", "nickname", "email", "email_verified",
			"phone_number", "tenant_id",
		},
	}
}
