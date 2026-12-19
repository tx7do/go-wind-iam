package oidc

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	jwt "github.com/golang-jwt/jwt/v5"
)

// RFC 8693 OAuth 2.0 Token Exchange。
//
// 本实现为「策略受限的令牌交换」：
//   - grant_type = urn:ietf:params:oauth:grant-type:token-exchange
//   - subject_token_type = urn:ietf:params:oauth:token-type:access_token
//   - requested_token_type 支持 urn:ietf:params:oauth:token-type:access_token（默认）
//   - 可选 audience / scope / resource：只收窄，不放大（RFC 8693 §2.1）
const (
	GrantTypeTokenExchange = "urn:ietf:params:oauth:grant-type:token-exchange"

	TokenTypeAccessToken = "urn:ietf:params:oauth:token-type:access_token"
	// TokenTypeRefreshToken refresh_token 类型 subject_token（P20 补强;
	// opaque 串,服务端按刷新令牌登记反查主体与 scope）。
	TokenTypeRefreshToken = "urn:ietf:params:oauth:token-type:refresh_token"

	// TokenExchangeIssuedType 交换产出的令牌类型（RFC 8693 §2.2.1）。
	TokenExchangeIssuedType = "urn:ietf:params:oauth:token-type:access_token"
)

// TokenExchangeRequest 令牌交换请求（已由端点解析表单）。
type TokenExchangeRequest struct {
	SubjectToken       string
	SubjectTokenType   string
	Audience           string
	Scope              string
	RequestedTokenType string
	Resource           string
}

// TokenExchangeResponse 令牌交换响应（RFC 8693 §2.2）。
type TokenExchangeResponse struct {
	AccessToken     string `json:"access_token"`
	IssuedTokenType string `json:"issued_token_type"`
	TokenType       string `json:"token_type"`
	ExpiresIn       int64  `json:"expires_in"`
	Scope           string `json:"scope,omitempty"`
}

// ValidateTokenExchangeRequest 校验交换请求的协议字段。
func ValidateTokenExchangeRequest(req *TokenExchangeRequest) *ProtocolError {
	if req == nil || req.SubjectToken == "" {
		return NewProtocolError(ErrInvalidRequest, "subject_token is required", 0)
	}
	if req.SubjectTokenType == "" {
		req.SubjectTokenType = TokenTypeAccessToken
	}
	if req.SubjectTokenType != TokenTypeAccessToken && req.SubjectTokenType != TokenTypeRefreshToken {
		return NewProtocolError(ErrInvalidRequest, "unsupported subject_token_type", 0)
	}
	if req.RequestedTokenType == "" {
		req.RequestedTokenType = TokenTypeAccessToken
	}
	if req.RequestedTokenType != TokenTypeAccessToken {
		return NewProtocolError(ErrInvalidRequest, "unsupported requested_token_type", 0)
	}
	return nil
}

// ExchangeAccessToken 以已验签的源令牌 claims 为输入，签发一枚收窄后的新 access_token。
//
//   - 新令牌 sub / tenant_id / roles 与源令牌一致（身份不放大）
//   - scope 只能取源 scope 的子集；未指定则沿用源 scope
//   - audience 指定时覆盖 aud；未指定则沿用源 aud
//   - 新令牌附 `act`（RFC 8693 §4.1 委托链）记录源令牌的 sub，并带 `exchange=1` 标记
func (t *TokenIssuer) ExchangeAccessToken(
	src jwt.MapClaims,
	req *TokenExchangeRequest,
	now time.Time,
) (*TokenExchangeResponse, error) {
	if t == nil || t.key == nil {
		return nil, errors.New("oidc: token issuer not initialized")
	}
	if src == nil {
		return nil, errors.New("oidc: nil source claims")
	}

	sub := claimString(src, "sub")
	if sub == "" {
		return nil, errors.New("oidc: source token has no subject")
	}

	srcScope := claimString(src, "scope")
	scope := srcScope
	if req.Scope != "" {
		// RFC 8693 §2.1：scope 只能收窄，请求中出现源 scope 之外的项即视为放大。
		if !ScopeSubset(srcScope, req.Scope) {
			return nil, fmt.Errorf("oidc: requested scope %q is not a subset of source scope", req.Scope)
		}
		scope = NarrowScope(srcScope, req.Scope)
	}

	aud := claimStrings(src, "aud")
	if req.Audience != "" {
		aud = splitOnSpace(req.Audience)
	}

	tenantID := claimInt64(src, "tenant_id")
	roles := claimStrings(src, "roles")

	claims := jwt.MapClaims{
		"iss":       t.issuer,
		"sub":       sub,
		"aud":       aud,
		"exp":       now.Add(AccessTokenTTL * time.Second).Unix(),
		"iat":       now.Unix(),
		"scope":     scope,
		"typ":       "access_token",
		"tenant_id": tenantID,
		"roles":     roles,
		// RFC 8693 §4.1 委托标识：记录代理行为方（此处为源令牌主体）
		"act": map[string]interface{}{"sub": sub},
		// 区分交换产出的令牌，资源端可据此做更严格校验
		"exchange": true,
	}
	if req.Resource != "" {
		claims["resource"] = req.Resource
	}

	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["kid"] = t.kid
	signed, err := token.SignedString(t.key)
	if err != nil {
		return nil, fmt.Errorf("oidc: sign exchanged access_token: %w", err)
	}

	return &TokenExchangeResponse{
		AccessToken:     signed,
		IssuedTokenType: TokenExchangeIssuedType,
		TokenType:       "Bearer",
		ExpiresIn:       AccessTokenTTL,
		Scope:           scope,
	}, nil
}

// ScopeSubset 判断 requested 是否为 allowed 的子集（每一项都在 allowed 中）。
func ScopeSubset(allowed, requested string) bool {
	allowSet := make(map[string]struct{})
	for _, s := range splitOnSpace(allowed) {
		allowSet[s] = struct{}{}
	}
	for _, s := range splitOnSpace(requested) {
		if _, ok := allowSet[s]; !ok {
			return false
		}
	}
	return true
}

// NarrowScope 返回 requested 与 allowed 的交集（保持 requested 顺序）。
// requested 中有任何一项不在 allowed 内时，按 RFC 8693 语义视为「放大」请求，
// 由调用方决定拒绝或静默裁剪；此处直接返回交集，交集为空返回 ""。
func NarrowScope(allowed, requested string) string {
	allowSet := make(map[string]struct{})
	for _, s := range splitOnSpace(allowed) {
		allowSet[s] = struct{}{}
	}
	var out []string
	for _, s := range splitOnSpace(requested) {
		if _, ok := allowSet[s]; ok {
			out = append(out, s)
		}
	}
	return strings.Join(out, " ")
}

// WriteTokenExchangeResponse 写交换响应（no-store）。
func WriteTokenExchangeResponse(w http.ResponseWriter, resp *TokenExchangeResponse) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(resp)
}

func claimString(c jwt.MapClaims, key string) string {
	v, _ := c[key].(string)
	return v
}

func claimInt64(c jwt.MapClaims, key string) int64 {
	switch v := c[key].(type) {
	case float64:
		return int64(v)
	case int64:
		return v
	case int:
		return int64(v)
	}
	return 0
}

func claimStrings(c jwt.MapClaims, key string) []string {
	switch v := c[key].(type) {
	case []string:
		return v
	case []interface{}:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	case string:
		return splitOnSpace(v)
	}
	return nil
}
