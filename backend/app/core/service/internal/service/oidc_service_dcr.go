package service

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"go-wind-iam/app/core/service/internal/data"
)

// ═══════════════ 动态客户端注册 RFC 7591（+7592 管理端点） ═══════════════
//
// 端点在 protocol_server（协议端点 carve-out）。鉴权模型：
//   - 注册：authenticator.protocol.dcr_initial_access_token 非空时必须 Bearer
//     精确匹配（initial access token）；空=开放注册（开发/内网友好）。
//   - 读/改/删：registration_access_token Bearer（行内 sha256 hash 比对），
//     且只能操作「动态注册」的应用（手工建的应用行没有注册令牌 hash）。

// dcrAllowedGrantTypes RFC 7591 §2 允许的 grant 白名单（服务端可自行裁剪）。
var dcrAllowedGrantTypes = map[string]bool{
	"authorization_code": true,
	"refresh_token":      true,
	"client_credentials": true,
	"urn:ietf:params:oauth:grant-type:device_code": true,
}

// dcrAllowedAuthMethods token_endpoint_auth_method 白名单。
var dcrAllowedAuthMethods = map[string]bool{
	"client_secret_basic": true,
	"client_secret_post":  true,
	"none":                true,
}

// DynamicClientRegistration 7591 §2 客户端元数据（关心字段；其余忽略）。
type DynamicClientRegistration struct {
	ClientName            string   `json:"client_name,omitempty"`
	RedirectUris          []string `json:"redirect_uris,omitempty"`
	GrantTypes            []string `json:"grant_types,omitempty"`
	ResponseTypes         []string `json:"response_types,omitempty"`
	Scope                 string   `json:"scope,omitempty"`
	TokenEndpointAuthMethod string `json:"token_endpoint_auth_method,omitempty"`
	LogoUri               string   `json:"logo_uri,omitempty"`
}

// DynamicClientRegistrationResult 注册/读取/更新后的客户端元数据视图
// （RFC 7591 §3.2.1 形态；client_secret 仅注册响应出现一次，服务端只存 hash，
// 读路径无法回显——与 Keycloak 同语义）。
type DynamicClientRegistrationResult struct {
	ClientID                string   `json:"client_id"`
	ClientSecret            string   `json:"client_secret,omitempty"`
	ClientIDIssuedAt        int64    `json:"client_id_issued_at"`
	ClientSecretExpiresAt   int64    `json:"client_secret_expires_at,omitempty"`
	ClientName              string   `json:"client_name,omitempty"`
	RedirectUris            []string `json:"redirect_uris,omitempty"`
	GrantTypes              []string `json:"grant_types,omitempty"`
	ResponseTypes           []string `json:"response_types,omitempty"`
	Scope                   string   `json:"scope,omitempty"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
	RegistrationAccessToken string   `json:"registration_access_token,omitempty"`
	RegistrationClientURI   string   `json:"registration_client_uri"`
}

// normalizeDCR 注册元数据规整 + 校验：默认值（RFC 7591 §2 约定）、grant 白名单、
// redirect_uris 必要性（authorization_code 必须有）。
func normalizeDCR(reg *DynamicClientRegistration) ([]string, []string, []string, string, error) {
	grants := reg.GrantTypes
	if len(grants) == 0 {
		grants = []string{"authorization_code"}
	}
	for _, g := range grants {
		if !dcrAllowedGrantTypes[g] {
			return nil, nil, nil, "", fmt.Errorf("grant_type %q not allowed", g)
		}
	}

	authMethod := reg.TokenEndpointAuthMethod
	if authMethod == "" {
		authMethod = "client_secret_basic"
	}
	if !dcrAllowedAuthMethods[authMethod] {
		return nil, nil, nil, "", fmt.Errorf("token_endpoint_auth_method %q not supported", authMethod)
	}

	redirects := make([]string, 0, len(reg.RedirectUris))
	for _, u := range reg.RedirectUris {
		u = strings.TrimSpace(u)
		if u != "" {
			redirects = append(redirects, u)
		}
	}
	needRedirect := false
	for _, g := range grants {
		if g == "authorization_code" {
			needRedirect = true
		}
	}
	if needRedirect && len(redirects) == 0 {
		return nil, nil, nil, "", fmt.Errorf("redirect_uris is required for authorization_code")
	}

	// scopes：空格分隔 → 列表（沿用应用行的 scopes 存储）
	var scopes []string
	if s := strings.TrimSpace(reg.Scope); s != "" {
		scopes = strings.Fields(s)
	}
	if len(scopes) == 0 {
		scopes = []string{"openid"}
	}

	sort.Strings(redirects)
	sort.Strings(grants)
	sort.Strings(scopes)
	return redirects, grants, scopes, authMethod, nil
}

// dcrResultOf 行 → 客户端元数据视图（读路径，无 secret/无注册令牌）。
func dcrResultOf(issuer string, row *data.DynamicClientRow) *DynamicClientRegistrationResult {
	respTypes := []string{"code"}
	for _, g := range row.GrantTypes {
		if g == "implicit" {
			respTypes = append(respTypes, "token")
		}
	}
	return &DynamicClientRegistrationResult{
		ClientID:                row.ClientID,
		ClientIDIssuedAt:        time.Now().Unix(),
		ClientName:              row.ClientName,
		RedirectUris:            row.RedirectUris,
		GrantTypes:              row.GrantTypes,
		ResponseTypes:           respTypes,
		Scope:                   strings.Join(row.Scopes, " "),
		TokenEndpointAuthMethod: row.TokenEndpointAuth,
		RegistrationClientURI:   issuer + "/oauth2/v2/register/" + row.ClientID,
	}
}

// RegisterDynamicClient RFC 7591 §3.1：校验 → 生成凭据 → 建行 → 响应。
// 返回的 map 直接作为注册响应体（含一次性 client_secret 与 registration_access_token）。
func (s *OidcService) RegisterDynamicClient(
	ctx context.Context,
	reg *DynamicClientRegistration,
	issuer string,
) (map[string]any, error) {
	redirects, grants, scopes, authMethod, err := normalizeDCR(reg)
	if err != nil {
		return nil, err
	}

	clientIDBytes, err := randomToken(12)
	if err != nil {
		return nil, err
	}
	clientID := "dcr-" + strings.ToLower(clientIDBytes)[:16]

	// public client（auth method none）不签发 secret
	secret := ""
	if authMethod != "none" {
		if secret, err = randomSecret(); err != nil {
			return nil, err
		}
	}
	regToken, err := randomToken(24)
	if err != nil {
		return nil, err
	}

	// 授权码等浏览器流客户端不带 client_secret（redirect_uris 对这些流承担安全）；
	// 其余（M2M 等）是机密客户端。public client 无 secret。
	secretHash := ""
	if secret != "" {
		secretHash = sha256HexSecret(secret)
	}

	row, err := s.applicationRepo.CreateDynamicClient(
		ctx, clientID, reg.ClientName, secretHash, sha256HexSecret(regToken),
		redirects, grants, scopes,
	)
	if err != nil {
		return nil, err
	}

	result := dcrResultOf(issuer, row)
	result.ClientSecret = secret
	result.RegistrationAccessToken = regToken

	out, _ := resultToMap(result)
	return out, nil
}

// VerifyRegistrationToken RFC 7592 管理端点的 Bearer 校验：token 的 sha256
// 与行内 registration_token_hash 一致才放行。返回行供后续操作。
func (s *OidcService) VerifyRegistrationToken(ctx context.Context, clientID, bearerToken string) (*data.DynamicClientRow, error) {
	bearerToken = strings.TrimSpace(bearerToken)
	app, err := s.applicationRepo.GetByClientID(ctx, clientID)
	if err != nil || app == nil || app.RegistrationTokenHash == nil || *app.RegistrationTokenHash == "" {
		return nil, os.ErrNotExist
	}
	gotHash := sha256HexSecret(bearerToken)
	if bearerToken == "" || subtle.ConstantTimeCompare([]byte(gotHash), []byte(*app.RegistrationTokenHash)) != 1 {
		return nil, os.ErrPermission
	}
	return data.DynamicRowOf(app), nil
}

// GetDynamicClientRegistration RFC 7592 §2.2 读客户端配置。
func (s *OidcService) GetDynamicClientRegistration(issuer string, row *data.DynamicClientRow) (map[string]any, error) {
	out, _ := resultToMap(dcrResultOf(issuer, row))
	return out, nil
}

// UpdateDynamicClientRegistration RFC 7592 §2.3 更新（name/scope/status 不可改域；
// redirect_uris/grant_types/scopes 可改，校验规则与注册同）。
func (s *OidcService) UpdateDynamicClientRegistration(
	ctx context.Context, row *data.DynamicClientRow, reg *DynamicClientRegistration, issuer string,
) (map[string]any, error) {
	redirects, grants, scopes, _, err := normalizeDCR(reg)
	if err != nil {
		return nil, err
	}
	if err := s.applicationRepo.UpdateDynamicClient(ctx, row.ClientID, redirects, grants, scopes); err != nil {
		return nil, err
	}
	row.RedirectUris, row.GrantTypes, row.Scopes = redirects, grants, scopes
	out, _ := resultToMap(dcrResultOf(issuer, row))
	return out, nil
}

// DeleteDynamicClientRegistration RFC 7592 §2.5 删除（软删）。
func (s *OidcService) DeleteDynamicClientRegistration(ctx context.Context, clientID string) error {
	return s.applicationRepo.DeleteDynamicClient(ctx, clientID)
}

// resultToMap 结构 → 响应 map（字段名以 json tag 为准）。
func resultToMap(v any) (map[string]any, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return out, nil
}
