package iam

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	jwt "github.com/golang-jwt/jwt/v5"
)

// Client GoWind IAM OIDC 客户端。进程内单例,并发安全
// (Discovery 与 JWKS 懒加载后缓存;JWKS 周期刷新)。
type Client struct {
	cfg Config
	hc  *httpClient

	mu       sync.RWMutex
	disc     *discoveryDocument
	jwks     *jwksDocument
	jwksAt   time.Time
	jwksKeys map[string]*rsa.PublicKey // kid → 公钥
	verified bool
}

// New 构造客户端并执行 Discovery(失败即报错,避免运行期才发现配置错)。
func New(ctx context.Context, cfg Config) (*Client, error) {
	if cfg.Issuer == "" || cfg.ClientID == "" || cfg.RedirectURI == "" {
		return nil, newError("sdk", "issuer/client_id/redirect_uri are required", 0)
	}
	if !hasScope(cfg.Scopes, "openid") {
		cfg.Scopes = append([]string{"openid"}, cfg.Scopes...)
	}
	c := &Client{cfg: cfg}
	if hc, ok := cfg.HTTPClient.(*httpClient); ok && hc != nil {
		c.hc = hc
	} else {
		c.hc = newHTTPClient(cfg.InsecureSkipVerify)
	}
	if err := c.discover(ctx); err != nil {
		return nil, err
	}
	// JWKS 预取失败不致命(签发方可能暂不可达):首次验签时再取。
	_ = c.loadJWKS(ctx)
	return c, nil
}

// AuthURL 构建授权跳转地址(授权码 + PKCE S256,强制)。
// 返回 (跳转URL, state)。state 由 SDK 生成(加密随机),调用方应落会话并在
// 回调时传给 Exchange 做一致性校验;verifier 必须与 Exchange 用同一对
// ——推荐把 (state→verifier) 存服务端会话,或用 AuthURLWithVerifier 自管。
func (c *Client) AuthURL() (authURL, state string, err error) {
	verifier, err := newVerifier()
	if err != nil {
		return "", "", wrapErr(err, "generate pkce verifier")
	}
	state, err = newVerifier()
	if err != nil {
		return "", "", wrapErr(err, "generate state")
	}
	authURL, err = c.authURLWithVerifier(state, verifier)
	return authURL, state, err
}

// AuthURLWithVerifier 以调用方自管的 (state, verifier) 构建授权地址。
func (c *Client) AuthURLWithVerifier(state, verifier string) (string, error) {
	return c.authURLWithVerifier(state, verifier)
}

func (c *Client) authURLWithVerifier(state, verifier string) (string, error) {
	c.mu.RLock()
	disc := c.disc
	c.mu.RUnlock()
	if disc == nil {
		return "", newError("sdk", "discovery not ready", 0)
	}

	challenge := pkceS256(verifier)
	q := url.Values{}
	q.Set("client_id", c.cfg.ClientID)
	q.Set("redirect_uri", c.cfg.RedirectURI)
	q.Set("response_type", "code")
	q.Set("scope", strings.Join(c.cfg.Scopes, " "))
	q.Set("state", state)
	q.Set("code_challenge", challenge)
	q.Set("code_challenge_method", "S256")
	return disc.AuthorizeEP + "?" + q.Encode(), nil
}

// Exchange 授权码兑换令牌(校验回调 state 后调用;state 在本 SDK 内不落库,
// 由调用方完成一致性校验——服务端会话持有 state 与 verifier 的映射)。
func (c *Client) Exchange(ctx context.Context, code, verifier string) (*Tokens, error) {
	c.mu.RLock()
	disc := c.disc
	c.mu.RUnlock()

	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", c.cfg.RedirectURI)
	form.Set("client_id", c.cfg.ClientID)
	form.Set("client_secret", c.cfg.ClientSecret)
	form.Set("code_verifier", verifier)
	return c.tokenRequest(ctx, disc.TokenEP, form)
}

// Refresh 刷新令牌(旋转语义:旧 refresh 立即失效,取返回的新 refresh 续用)。
func (c *Client) Refresh(ctx context.Context, refreshToken string) (*Tokens, error) {
	c.mu.RLock()
	disc := c.disc
	c.mu.RUnlock()

	form := url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("refresh_token", refreshToken)
	form.Set("client_id", c.cfg.ClientID)
	form.Set("client_secret", c.cfg.ClientSecret)
	return c.tokenRequest(ctx, disc.TokenEP, form)
}

// Userinfo 以 access_token 拉取用户信息(scope 决定字段)。
func (c *Client) Userinfo(ctx context.Context, accessToken string) (*UserInfo, error) {
	c.mu.RLock()
	disc := c.disc
	c.mu.RUnlock()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, disc.UserinfoEP, nil)
	if err != nil {
		return nil, wrapErr(err, "build userinfo request")
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)

	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, wrapErr(err, "call userinfo")
	}
	if resp.StatusCode != http.StatusOK {
		return nil, protocolErrorFromBody(resp)
	}
	var info UserInfo
	if err := decodeJSON(resp, &info); err != nil {
		return nil, wrapErr(err, "decode userinfo")
	}
	return &info, nil
}

// VerifyIDToken 本地验签 id_token(JWKS 公钥,零回查)并解析 claims。
// 校验:签名(RS256)/iss/aud/exp;nonce 由调用方比对(会话内持有期望值)。
func (c *Client) VerifyIDToken(ctx context.Context, idToken string) (*IDTokenClaims, error) {
	if idToken == "" {
		return nil, newError("sdk", "empty id_token", 0)
	}

	parser := jwt.NewParser(jwt.WithValidMethods([]string{"RS256"}))
	tok, err := parser.Parse(idToken, func(tk *jwt.Token) (interface{}, error) {
		kid, _ := tk.Header["kid"].(string)
		return c.publicKey(ctx, kid)
	})
	if err != nil {
		return nil, newError("invalid_id_token", "signature validation failed", 401)
	}
	claims, ok := tok.Claims.(jwt.MapClaims)
	if !ok || !tok.Valid {
		return nil, newError("invalid_id_token", "invalid claims", 401)
	}
	if iss, _ := claims["iss"].(string); iss != c.cfg.Issuer {
		return nil, newError("invalid_id_token", "issuer mismatch", 401)
	}
	if !audContains(claims["aud"], c.cfg.ClientID) {
		return nil, newError("invalid_id_token", "audience mismatch", 401)
	}

	raw, err := json.Marshal(claims)
	if err != nil {
		return nil, wrapErr(err, "re-encode claims")
	}
	out := &IDTokenClaims{}
	if err := json.Unmarshal(raw, out); err != nil {
		return nil, wrapErr(err, "decode claims")
	}
	return out, nil
}

// VerifyAccessToken 本地验签 IAM access_token(资源端中间件用)。
// 返回的 claims 为 access_token 语义(sub/tenant_id/roles/scope)。
func (c *Client) VerifyAccessToken(ctx context.Context, accessToken string) (*IDTokenClaims, error) {
	parser := jwt.NewParser(jwt.WithValidMethods([]string{"RS256"}))
	tok, err := parser.Parse(accessToken, func(tk *jwt.Token) (interface{}, error) {
		kid, _ := tk.Header["kid"].(string)
		return c.publicKey(ctx, kid)
	})
	if err != nil || !tok.Valid {
		return nil, newError("invalid_access_token", "signature validation failed", 401)
	}
	claims, ok := tok.Claims.(jwt.MapClaims)
	if !ok {
		return nil, newError("invalid_access_token", "invalid claims", 401)
	}
	if iss, _ := claims["iss"].(string); iss != c.cfg.Issuer {
		return nil, newError("invalid_access_token", "issuer mismatch", 401)
	}
	raw, err := json.Marshal(claims)
	if err != nil {
		return nil, wrapErr(err, "re-encode claims")
	}
	out := &IDTokenClaims{}
	if err := json.Unmarshal(raw, out); err != nil {
		return nil, wrapErr(err, "decode claims")
	}
	return out, nil
}

// HasAnyRole 是否持有任一指定角色。
func (c *IDTokenClaims) HasAnyRole(roles []string) bool {
	for _, have := range c.Roles {
		for _, want := range roles {
			if have == want {
				return true
			}
		}
	}
	return false
}

// ── 内部 ──

func (c *Client) discover(ctx context.Context) error {
	ep := strings.TrimSuffix(c.cfg.Issuer, "/") + "/.well-known/openid-configuration"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ep, nil)
	if err != nil {
		return wrapErr(err, "build discovery request")
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return wrapErr(err, "call discovery")
	}
	if resp.StatusCode != http.StatusOK {
		return protocolErrorFromBody(resp)
	}
	var doc discoveryDocument
	if err := decodeJSON(resp, &doc); err != nil {
		return wrapErr(err, "decode discovery")
	}
	if doc.Issuer != c.cfg.Issuer {
		return newError("sdk", "discovery issuer mismatch: "+doc.Issuer, 0)
	}
	c.mu.Lock()
	c.disc = &doc
	c.mu.Unlock()
	return nil
}

func (c *Client) tokenRequest(ctx context.Context, ep string, form url.Values) (*Tokens, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, ep,
		strings.NewReader(form.Encode()))
	if err != nil {
		return nil, wrapErr(err, "build token request")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, wrapErr(err, "call token endpoint")
	}
	if resp.StatusCode != http.StatusOK {
		return nil, protocolErrorFromBody(resp)
	}
	var tokens Tokens
	if err := decodeJSON(resp, &tokens); err != nil {
		return nil, wrapErr(err, "decode token response")
	}
	return &tokens, nil
}

func (c *Client) publicKey(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	c.mu.RLock()
	key, ok := c.jwksKeys[kid]
	fresh := time.Since(c.jwksAt) < time.Hour
	c.mu.RUnlock()
	if ok && fresh {
		return key, nil
	}
	if err := c.loadJWKS(ctx); err != nil {
		return nil, err
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	key, ok = c.jwksKeys[kid]
	if !ok {
		return nil, newError("invalid_id_token", "unknown signing key kid: "+kid, 401)
	}
	return key, nil
}

func (c *Client) loadJWKS(ctx context.Context) error {
	c.mu.RLock()
	disc := c.disc
	c.mu.RUnlock()
	if disc == nil || disc.JWKSURI == "" {
		return newError("sdk", "discovery not ready", 0)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, disc.JWKSURI, nil)
	if err != nil {
		return wrapErr(err, "build jwks request")
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return wrapErr(err, "call jwks")
	}
	if resp.StatusCode != http.StatusOK {
		return protocolErrorFromBody(resp)
	}
	var doc jwksDocument
	if err := decodeJSON(resp, &doc); err != nil {
		return wrapErr(err, "decode jwks")
	}

	keys := make(map[string]*rsa.PublicKey, len(doc.Keys))
	for _, k := range doc.Keys {
		if k.Kty != "RSA" || k.N == "" || k.E == "" {
			continue
		}
		pub, err := parseRSAJWK(k.N, k.E)
		if err != nil {
			continue
		}
		keys[k.Kid] = pub
	}
	if len(keys) == 0 {
		return newError("sdk", "jwks has no usable RSA keys", 0)
	}
	c.mu.Lock()
	c.jwks = &doc
	c.jwksKeys = keys
	c.jwksAt = time.Now()
	c.verified = true
	c.mu.Unlock()
	return nil
}

// nBytes 保留前导零(RSA 模组定长语义)。
func nBytes(b []byte) []byte { return b }

func parseRSAJWK(nB64, eB64 string) (*rsa.PublicKey, error) {
	n, err := base64.RawURLEncoding.DecodeString(nB64)
	if err != nil {
		return nil, err
	}
	e, err := base64.RawURLEncoding.DecodeString(eB64)
	if err != nil {
		return nil, err
	}
	eInt := 0
	for _, b := range e {
		eInt = eInt<<8 | int(b)
	}
	return &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: eInt}, nil
}

// protocolErrorFromBody 解析 OAuth2 错误响应体({"error","error_description"})。
func protocolErrorFromBody(resp *http.Response) *Error {
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var payload struct {
		Error       string `json:"error"`
		Description string `json:"error_description"`
	}
	if err := json.Unmarshal(body, &payload); err == nil && payload.Error != "" {
		return newError(payload.Error, payload.Description, resp.StatusCode)
	}
	return newError("http", fmt.Sprintf("unexpected status %d", resp.StatusCode), resp.StatusCode)
}

func hasScope(scopes []string, target string) bool {
	for _, s := range scopes {
		if s == target {
			return true
		}
	}
	return false
}

func audContains(aud interface{}, clientID string) bool {
	switch v := aud.(type) {
	case string:
		return v == clientID
	case []string:
		for _, a := range v {
			if a == clientID {
				return true
			}
		}
	case []interface{}:
		for _, a := range v {
			if s, ok := a.(string); ok && s == clientID {
				return true
			}
		}
	}
	return false
}

// newVerifier 生成 43 字符 PKCE-safe 随机串(state 与 verifier 共用语法)。
func newVerifier() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// pkceS256 BASE64URL(SHA256(verifier))(RFC 7636 §4.2)。
func pkceS256(verifier string) string {
	h := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(h[:])
}
