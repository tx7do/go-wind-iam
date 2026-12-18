// Package federation 实现外部身份源（联邦登录）的协议适配。
//
// 支持三类 Provider：
//   - oidc：走 OIDC discovery + 授权码流 + id_token 校验；
//   - oauth2：通用 OAuth2 授权码流（GitHub/GitLab/Google 等社交登录）；
//   - saml：SAML 2.0 SP，校验 IdP 签名断言并提取 NameID/属性。
//
// 本包只负责「发起跳转 → 回调校验 → 拿到外部身份」，
// 账号匹配/建号/发令牌由调用方（core 的 FederationService）完成。
package federation

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
)

// ProviderType 身份源类型。
type ProviderType string

const (
	TypeOIDC   ProviderType = "oidc"
	TypeOAuth2 ProviderType = "oauth2"
	TypeSAML   ProviderType = "saml"
	// TypeLDAP LDAP / Active Directory（目录同步用，不参与联邦登录跳转）
	TypeLDAP ProviderType = "ldap"
)

// ExternalIdentity 从外部 IdP 拿到的已验证身份。
type ExternalIdentity struct {
	// ExternalID IdP 内的稳定唯一标识（OIDC sub / SAML NameID）。
	ExternalID string
	Email      string
	Username   string
	DisplayName string
	Avatar     string
	// RawClaims 原始属性（JSON 序列化），便于排查与后续映射。
	RawClaims string
}

// Provider 一个身份源的协议适配器。
type Provider interface {
	// Type 返回身份源类型。
	Type() ProviderType
	// AuthorizeURL 生成 IdP 授权跳转地址。
	// state 由调用方生成（需自行防伪），实现把它透传给 IdP 并在回调时校验。
	AuthorizeURL(state string) (string, error)
	// Exchange 用回调参数换回外部身份。
	// params 为回调收到的查询/表单参数（code+state 或 SAMLResponse+RelayState）。
	Exchange(ctx context.Context, params map[string]string) (*ExternalIdentity, error)
}

// Config 构造 Provider 所需的配置（来自 sys_identity_providers.config 的 JSON）。
type Config struct {
	Type ProviderType
	// Name 身份源 name（用于日志与错误信息）。
	Name string
	// RawConfig 类型专属配置 JSON。
	RawConfig string
	// CallbackURL 回调地址（由部署决定，如 https://iam.example.com/admin/v1/federation/callback/<name>）。
	CallbackURL string
	// TenantID 租户 ID（多租户时用于拼回调地址，单租户为 0）。
	TenantID int64
}

// New 按类型构造 Provider。
func New(cfg Config) (Provider, error) {
	switch cfg.Type {
	case TypeOIDC:
		return newOIDCProvider(cfg, false)
	case TypeOAuth2:
		return newOIDCProvider(cfg, true)
	case TypeSAML:
		return newSAMLProvider(cfg)
	default:
		return nil, fmt.Errorf("unsupported identity provider type: %s", cfg.Type)
	}
}

// oauthConfig OIDC/OAuth2 共用配置（与 data.OIDCProviderConfig 同构）。
type oauthConfig struct {
	Issuer       string   `json:"issuer,omitempty"`
	ClientID     string   `json:"clientId,omitempty"`
	ClientSecret string   `json:"clientSecret,omitempty"`
	Scopes       []string `json:"scopes,omitempty"`
	AuthorizeURL string   `json:"authorizeUrl,omitempty"`
	TokenURL     string   `json:"tokenUrl,omitempty"`
	UserInfoURL  string   `json:"userInfoUrl,omitempty"`
	RedirectURI  string   `json:"redirectUri,omitempty"`
	IDField      string   `json:"idField,omitempty"`
	EmailField   string   `json:"emailField,omitempty"`
	NameField    string   `json:"nameField,omitempty"`
	AvatarField  string   `json:"avatarField,omitempty"`
}

func parseOAuthConfig(raw string) (*oauthConfig, error) {
	cfg := &oauthConfig{}
	if strings.TrimSpace(raw) != "" {
		if err := json.Unmarshal([]byte(raw), cfg); err != nil {
			return nil, err
		}
	}
	return cfg, nil
}

// buildQuery 拼查询串（按 key 排序保证稳定，便于测试）。
func buildQuery(values url.Values) string {
	return values.Encode()
}
