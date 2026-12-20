// Package oidc 实现 OpenID Connect Provider(OP) 的协议库:Discovery 文档、
// RS256 令牌签发与 JWKS、PKCE 校验、OAuth2 标准错误响应。
//
// 纯库设计(无 HTTP/存储依赖):端点装配在 core-service 的 protocol_server,
// 持久化(ent/redis)在 service 层。社区版覆盖授权码模式 + PKCE(RFC 6749/7636)
// 与 OIDC Core 基础 claims;SAML/CAS 等附加协议走 pkg/protocol 接缝(企业版)。
//
// 规范路径(与业界惯例一致,第三方系统零适配接入的前提):
//   - GET /.well-known/openid-configuration
//   - GET  /jwks.json
//   - GET  /oauth2/v2/authorize   (授权端点,浏览器跳转)
//   - POST /oauth2/v2/token       (令牌端点,后端直连)
//   - GET  /userinfo              (UserInfo,Bearer access token)
package oidc

// Scope 常量(OIDC Core §2)
const (
	ScopeOpenID        = "openid"
	ScopeProfile       = "profile"
	ScopeEmail         = "email"
	ScopeOfflineAccess = "offline_access"
)

// GrantType 常量(RFC 6749)
const (
	GrantTypeAuthorizationCode = "authorization_code"
	GrantTypeRefreshToken      = "refresh_token"
	// GrantTypeClientCredentials M2M 机器对机器授权(RFC 6749 §4.4)。
	GrantTypeClientCredentials = "client_credentials"
	// GrantTypeDeviceCode 设备授权码轮询(RFC 8628 §3.4)。
	GrantTypeDeviceCode = "urn:ietf:params:oauth:grant-type:device_code"
	// GrantTypeCiba CIBA 后通道授权轮询(OpenID CIBA Core §7.3.1)。
	GrantTypeCiba = "urn:openid:params:grant-type:ciba"
)

// ResponseType / CodeChallengeMethod 常量
const (
	ResponseTypeCode   = "code"
	PKCERequiredMethod = "S256"
	PKCEPlainMethod    = "plain"
)

// AccessTokenTTL / IDTokenTTL / AuthorizationCodeTTL 社区版默认有效期。
// 生产部署可通过配置覆盖(见 core configs/oidc.yaml)。
const (
	AuthorizationCodeTTL = 10 * 60  // 授权码 10 分钟(秒)
	AccessTokenTTL       = 3600     // access token 1 小时(秒)
	IDTokenTTL           = 3600     // id token 1 小时(秒)
	RefreshTokenTTL      = 8 * 3600 // refresh token 8 小时(秒)
)

// SupportedScopes 返回社区版支持的 scope 集合。
func SupportedScopes() []string {
	return []string{ScopeOpenID, ScopeProfile, ScopeEmail, ScopeOfflineAccess}
}

// SupportedResponseTypes 返回社区版支持的 response_type 集合。
func SupportedResponseTypes() []string {
	return []string{ResponseTypeCode}
}

// SupportedGrantTypes 返回社区版支持的 grant_type 集合。
func SupportedGrantTypes() []string {
	return []string{
		GrantTypeAuthorizationCode,
		GrantTypeRefreshToken,
		GrantTypeClientCredentials,
		GrantTypeDeviceCode,
		GrantTypeCiba,
		GrantTypeTokenExchange,
	}
}

// SupportedCodeChallengeMethods 返回社区版支持的 PKCE 方法集合
// (授权码流一律要求 PKCE,RFC 6749 及 OAuth 2.1 方向;plain 仅保留兼容)。
func SupportedCodeChallengeMethods() []string {
	return []string{PKCERequiredMethod, PKCEPlainMethod}
}

// ValidScope 校验请求 scope:必须包含 openid,且全部在白名单内。
func ValidScope(requested string, allowed []string) bool {
	if requested == "" {
		return false
	}
	allowedSet := make(map[string]struct{}, len(allowed))
	for _, s := range allowed {
		allowedSet[s] = struct{}{}
	}
	hasOpenID := false
	for _, s := range splitScope(requested) {
		if s == ScopeOpenID {
			hasOpenID = true
		}
		if _, ok := allowedSet[s]; !ok {
			return false
		}
	}
	return hasOpenID
}

// splitScope 按空格拆分 scope 串(RFC 6749 §3.3)。
func splitScope(s string) []string {
	var out []string
	for _, part := range splitOnSpace(s) {
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

// splitOnSpace 手写空白切分(避免为了一行 split 引 strings 的语义差异)。
func splitOnSpace(s string) []string {
	var out []string
	start := -1
	for i := 0; i < len(s); i++ {
		c := s[i]
		isSpace := c == ' ' || c == '\t' || c == '\n' || c == '\r'
		if isSpace {
			if start >= 0 {
				out = append(out, s[start:i])
				start = -1
			}
		} else if start < 0 {
			start = i
		}
	}
	if start >= 0 {
		out = append(out, s[start:])
	}
	return out
}
