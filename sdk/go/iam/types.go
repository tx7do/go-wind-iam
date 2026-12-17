package iam

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

// Request / Response 是 SDK 的 HTTP 抽象(标准库适配器在 client.go)。
// 单独抽出来是为了让调用方能注入带链路追踪/熔断的客户端。
type Request = http.Request

type Response = http.Response

// Tokens 令牌集(RFC 6749 §5.1 + OIDC id_token)。
type Tokens struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	RefreshToken string `json:"refresh_token,omitempty"`
	IDToken      string `json:"id_token,omitempty"`
	Scope        string `json:"scope"`
}

// IDTokenClaims id_token 载荷(社区版签发面的 claims 子集;
// 与 backend/pkg/oidc/token.go 的签发端一一对应,字段漂移由金样测试兜底)。
type IDTokenClaims struct {
	Issuer            string   `json:"iss"`
	Subject           string   `json:"sub"`
	Audience          []string `json:"aud"`
	ExpiresAt         int64    `json:"exp"`
	IssuedAt          int64    `json:"iat"`
	AuthTime          int64    `json:"auth_time"`
	Nonce             string   `json:"nonce,omitempty"`
	PreferredUsername string   `json:"preferred_username,omitempty"`
	Name              string   `json:"name,omitempty"`
	Nickname          string   `json:"nickname,omitempty"`
	Email             string   `json:"email,omitempty"`
	EmailVerified     bool     `json:"email_verified,omitempty"`
	TenantID          int64    `json:"tenant_id,omitempty"`
	Roles             []string `json:"roles,omitempty"`
}

// UserInfo /userinfo 响应(按 scope 裁剪)。
type UserInfo struct {
	Sub               string `json:"sub"`
	PreferredUsername string `json:"preferred_username,omitempty"`
	Name              string `json:"name,omitempty"`
	Nickname          string `json:"nickname,omitempty"`
	Email             string `json:"email,omitempty"`
	EmailVerified     bool   `json:"email_verified,omitempty"`
}

// discoveryDocument Discovery 响应(SDK 消费的最小集)。
type discoveryDocument struct {
	Issuer      string `json:"issuer"`
	AuthorizeEP string `json:"authorization_endpoint"`
	TokenEP     string `json:"token_endpoint"`
	UserinfoEP  string `json:"userinfo_endpoint"`
	JWKSURI     string `json:"jwks_uri"`
}

// jwksDocument JWKS 响应(RFC 7517;社区版签发面单 RS256 密钥)。
type jwksDocument struct {
	Keys []jwksKey `json:"keys"`
}

type jwksKey struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	Use string `json:"use"`
	N   string `json:"n"`
	E   string `json:"e"`
}

// Error SDK 统一错误:带 OAuth2 语义(错误码/描述)与 HTTP 状态。
type Error struct {
	// OAuthCode OAuth2 error 码(invalid_grant/invalid_client/...);非协议错误为 "sdk"。
	OAuthCode string
	// Desc 错误描述(error_description 或 SDK 内部原因)。
	Desc string
	// Status HTTP 状态(非 HTTP 交互为 0)。
	Status int
	// Err 底层错误(可选)。
	Err error
}

func (e *Error) Error() string {
	if e.Err != nil {
		return fmt.Sprintf("iam: %s: %s (%d): %v", e.OAuthCode, e.Desc, e.Status, e.Err)
	}
	return fmt.Sprintf("iam: %s: %s (%d)", e.OAuthCode, e.Desc, e.Status)
}

func (e *Error) Unwrap() error { return e.Err }

func newError(oauthCode string, desc string, status int) *Error {
	return &Error{OAuthCode: oauthCode, Desc: desc, Status: status}
}

func wrapErr(err error, desc string) *Error {
	return &Error{OAuthCode: "sdk", Desc: desc, Err: err}
}

// decodeJSON 严格解析响应体为 JSON。
func decodeJSON(resp *http.Response, v interface{}) error {
	defer resp.Body.Close()
	dec := json.NewDecoder(resp.Body)
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("decode response: %w", err)
	}
	return nil
}

// httpClient 标准库适配器(默认实现)。
type httpClient struct {
	c *http.Client
}

func (h *httpClient) Do(req *Request) (*Response, error) { return h.c.Do(req) }

func newHTTPClient(insecure bool) *httpClient {
	return &httpClient{c: &http.Client{Timeout: 10 * time.Second}}
}

// jsonBody 序列化请求体辅助(预留)。
func jsonBody(v interface{}) (io.Reader, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return bytes.NewReader(b), nil
}
