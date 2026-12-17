// Package iam 是 GoWind IAM 统一认证中心的 Go 服务端接入 SDK。
//
// 职责:OIDC 客户端(授权码 + PKCE / 令牌兑换与刷新 / id_token 本地验签 /
// userinfo)与 Kratos 中间件(子包 kratos,资源端零回查校验 IAM 签发的 JWT)。
//
// 约定:协议端点经 Discovery 自动发现,SDK 只依赖 issuer;不缓存令牌
// (调用方持有,refresh 由调用方按需触发);所有错误为 *Error(带 OAuth2 语义)。
package iam

// Config SDK 配置。
type Config struct {
	// Issuer IAM 签发方地址(如 https://auth.example.com),Discovery 基址。
	Issuer string
	// ClientID / ClientSecret OIDC client 凭据(管理台"接入应用"签发)。
	ClientID     string
	ClientSecret string
	// RedirectURI 授权回调地址(必须已在 client 白名单精确登记)。
	RedirectURI string
	// Scopes 申请的 scope(必须包含 openid;白名单见管理台应用配置)。
	Scopes []string
	// HTTPClient 自定义 HTTP 客户端(代理/超时/追踪注入);nil 用默认。
	HTTPClient HTTPClient
	// InsecureSkipVerify 跳过 Discovery/JWKS 的 TLS 校验(仅本地开发)。
	InsecureSkipVerify bool
}

// HTTPClient SDK 发起 HTTP 的最小接口(便于注入自定义实现)。
type HTTPClient interface {
	Do(req *Request) (*Response, error)
}
