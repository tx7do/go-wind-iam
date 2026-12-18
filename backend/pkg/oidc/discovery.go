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
}

// EndpointPaths 规范路径常量(discovery 与 protocol_server 共用,漂移即编译错)。
const (
	PathDiscovery = "/.well-known/openid-configuration"
	PathJWKS      = "/jwks.json"
	PathAuthorize = "/oauth2/v2/authorize"
	PathToken     = "/oauth2/v2/token"
	PathUserinfo  = "/userinfo"
	PathLogin     = "/oauth2/v2/login"  // 内置登录页表单提交端点(非协议端点)
	PathLogout    = "/oauth2/v2/logout" // RP 发起的单点登出(front-channel 简化版)
	PathConsent   = "/oauth2/v2/consent" // 授权同意页(非协议端点)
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

		ClaimsSupported: []string{
			"iss", "sub", "aud", "exp", "iat", "auth_time", "nonce",
			"preferred_username", "name", "nickname", "email", "email_verified",
			"phone_number", "tenant_id",
		},
	}
}
