package federation

import (
	"context"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// oidcProvider OIDC / OAuth2 社交登录 Provider。
//
// 两者共用「授权码 → 换令牌 → 取用户信息」流程：
//   - OIDC（oauth2Only=false）：优先用 Issuer 做 discovery 拿各端点，
//     换令牌后校验 id_token 的签名与声明（iss/aud/exp），sub 作 external_id；
//   - OAuth2（oauth2Only=true）：直接用配置的端点，换令牌后调 userinfo 取用户信息，
//     不走 id_token 校验（社交平台如 GitHub 没有 OIDC）。
type oidcProvider struct {
	cfg        *oauthConfig
	oauth2Only bool
	callback   string
	name       string
	httpClient *http.Client
}

func newOIDCProvider(cfg Config, oauth2Only bool) (*oidcProvider, error) {
	oc, err := parseOAuthConfig(cfg.RawConfig)
	if err != nil {
		return nil, fmt.Errorf("parse %s provider config: %w", cfg.Type, err)
	}
	if oc.ClientID == "" {
		return nil, fmt.Errorf("%s provider %q: clientId is required", cfg.Type, cfg.Name)
	}
	cb := cfg.CallbackURL
	if oc.RedirectURI != "" {
		cb = oc.RedirectURI
	}
	return &oidcProvider{
		cfg:        oc,
		oauth2Only: oauth2Only,
		callback:   cb,
		name:       cfg.Name,
		httpClient: &http.Client{Timeout: 10 * time.Second},
	}, nil
}

func (p *oidcProvider) Type() ProviderType {
	if p.oauth2Only {
		return TypeOAuth2
	}
	return TypeOIDC
}

func (p *oidcProvider) scopes() []string {
	if len(p.cfg.Scopes) > 0 {
		return p.cfg.Scopes
	}
	if p.oauth2Only {
		return []string{"user"}
	}
	return []string{"openid", "profile", "email"}
}

// AuthorizeURL 生成 IdP 授权地址。
func (p *oidcProvider) AuthorizeURL(state string) (string, error) {
	authURL := p.cfg.AuthorizeURL
	if authURL == "" && p.cfg.Issuer != "" {
		doc, err := p.discover()
		if err != nil {
			return "", err
		}
		authURL = doc.AuthorizationEndpoint
	}
	if authURL == "" {
		return "", fmt.Errorf("%s provider %q: authorizeUrl is required", p.Type(), p.name)
	}

	q := url.Values{}
	q.Set("response_type", "code")
	q.Set("client_id", p.cfg.ClientID)
	q.Set("redirect_uri", p.callback)
	q.Set("scope", strings.Join(p.scopes(), " "))
	q.Set("state", state)

	sep := "?"
	if strings.Contains(authURL, "?") {
		sep = "&"
	}
	return authURL + sep + buildQuery(q), nil
}

// discoveryDoc OIDC 发现文档（最小子集）。
type discoveryDoc struct {
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	UserInfoEndpoint      string `json:"userinfo_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
	Issuer                string `json:"issuer"`
}

// discover 拉取 OIDC 发现文档。
func (p *oidcProvider) discover() (*discoveryDoc, error) {
	if p.cfg.Issuer == "" {
		return nil, fmt.Errorf("%s provider %q: issuer is required", p.Type(), p.name)
	}
	u := strings.TrimRight(p.cfg.Issuer, "/") + "/.well-known/openid-configuration"
	resp, err := p.httpClient.Get(u)
	if err != nil {
		return nil, fmt.Errorf("discover %s: %w", p.name, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("discover %s: unexpected status %d", p.name, resp.StatusCode)
	}
	doc := &discoveryDoc{}
	if err = json.NewDecoder(resp.Body).Decode(doc); err != nil {
		return nil, fmt.Errorf("discover %s: decode: %w", p.name, err)
	}
	return doc, nil
}

// tokenEndpoint / userInfoEndpoint 解析实际端点（配置优先，其次 discovery）。
func (p *oidcProvider) endpoints() (tokenURL, userInfoURL, jwksURL string, err error) {
	tokenURL, userInfoURL, jwksURL = p.cfg.TokenURL, p.cfg.UserInfoURL, ""
	if (tokenURL == "" || userInfoURL == "") && p.cfg.Issuer != "" {
		doc, derr := p.discover()
		if derr != nil {
			return "", "", "", derr
		}
		if tokenURL == "" {
			tokenURL = doc.TokenEndpoint
		}
		if userInfoURL == "" {
			userInfoURL = doc.UserInfoEndpoint
		}
		jwksURL = doc.JWKSURI
	}
	return tokenURL, userInfoURL, jwksURL, nil
}

// tokenResponse 令牌端点响应。
type tokenResponse struct {
	AccessToken string `json:"access_token"`
	IDToken     string `json:"id_token"`
	TokenType   string `json:"token_type"`
}

// Exchange 用授权码换令牌并解析用户信息。
func (p *oidcProvider) Exchange(ctx context.Context, params map[string]string) (*ExternalIdentity, error) {
	code := params["code"]
	if code == "" {
		return nil, fmt.Errorf("%s provider %q: missing code", p.Type(), p.name)
	}

	tokenURL, userInfoURL, _, err := p.endpoints()
	if err != nil {
		return nil, err
	}
	if tokenURL == "" {
		return nil, fmt.Errorf("%s provider %q: tokenUrl is required", p.Type(), p.name)
	}

	// 1. 授权码换令牌（client_secret_post）
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", p.callback)
	form.Set("client_id", p.cfg.ClientID)
	if p.cfg.ClientSecret != "" {
		form.Set("client_secret", p.cfg.ClientSecret)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := p.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s provider %q: token request: %w", p.Type(), p.name, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s provider %q: token endpoint status %d: %s", p.Type(), p.name, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	tok := &tokenResponse{}
	if err = json.Unmarshal(body, tok); err != nil {
		return nil, fmt.Errorf("%s provider %q: decode token response: %w", p.Type(), p.name, err)
	}
	if tok.AccessToken == "" && tok.IDToken == "" {
		return nil, fmt.Errorf("%s provider %q: empty token response", p.Type(), p.name)
	}

	// 2. 取用户信息：优先 userinfo 端点（返回 JSON claims）
	claims, err := p.fetchUserInfo(ctx, userInfoURL, tok.AccessToken)
	if err != nil {
		return nil, err
	}

	// 3. OIDC 额外校验 id_token（存在且为 OIDC 模式时）
	if !p.oauth2Only && tok.IDToken != "" {
		idClaims, verr := p.verifyIDToken(tok.IDToken)
		if verr != nil {
			return nil, verr
		}
		// id_token 的声明优先于 userinfo（更权威:它是 IdP 签发的身份断言），
		// userinfo 独有的字段补齐保留（审计修正:原实现方向反了,与注释意图相悖）。
		for k, v := range claims {
			if _, exists := idClaims[k]; !exists {
				idClaims[k] = v
			}
		}
		claims = idClaims
	}

	return p.extractIdentity(claims, tok.IDToken)
}

// fetchUserInfo 调 userinfo 端点取 claims；端点缺失时返回空 map（仅靠 id_token）。
func (p *oidcProvider) fetchUserInfo(ctx context.Context, userInfoURL, accessToken string) (map[string]any, error) {
	if userInfoURL == "" || accessToken == "" {
		return map[string]any{}, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, userInfoURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")
	resp, err := p.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s provider %q: userinfo request: %w", p.Type(), p.name, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s provider %q: userinfo status %d: %s", p.Type(), p.name, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	claims := map[string]any{}
	if err = json.Unmarshal(body, &claims); err != nil {
		return nil, fmt.Errorf("%s provider %q: decode userinfo: %w", p.Type(), p.name, err)
	}
	return claims, nil
}

// verifyIDToken 校验 id_token 的签名与基本声明，返回 claims。
// 签名校验用 IdP 的 JWKS（由 jwks_uri 获取，带简单缓存）。
func (p *oidcProvider) verifyIDToken(idToken string) (map[string]any, error) {
	_, _, jwksURL, err := p.endpoints()
	if err != nil {
		return nil, err
	}
	if jwksURL == "" {
		return nil, fmt.Errorf("%s provider %q: jwks_uri is required to verify id_token", p.Type(), p.name)
	}

	keySet, err := p.fetchJWKS(jwksURL)
	if err != nil {
		return nil, err
	}

	claims := jwt.MapClaims{}
	parser := jwt.NewParser(
		jwt.WithValidMethods([]string{"RS256", "RS384", "RS512", "ES256", "ES384", "ES512"}),
		jwt.WithAudience(p.cfg.ClientID),
		jwt.WithIssuer(p.cfg.Issuer),
		jwt.WithLeeway(30*time.Second),
	)
	token, err := parser.ParseWithClaims(idToken, claims, func(t *jwt.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)
		if key, ok := keySet[kid]; ok {
			return key, nil
		}
		// kid 缺失/不匹配时，若只有一个 key 直接用它
		if len(keySet) == 1 {
			for _, key := range keySet {
				return key, nil
			}
		}
		return nil, fmt.Errorf("no matching key for kid %q", kid)
	})
	if err != nil {
		return nil, fmt.Errorf("%s provider %q: verify id_token: %w", p.Type(), p.name, err)
	}
	if !token.Valid {
		return nil, fmt.Errorf("%s provider %q: invalid id_token", p.Type(), p.name)
	}
	return map[string]any(claims), nil
}

// fetchJWKS 获取 IdP 的公钥集（kid → 公钥）。
func (p *oidcProvider) fetchJWKS(jwksURL string) (map[string]any, error) {
	resp, err := p.httpClient.Get(jwksURL)
	if err != nil {
		return nil, fmt.Errorf("%s provider %q: fetch jwks: %w", p.Type(), p.name, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s provider %q: jwks status %d", p.Type(), p.name, resp.StatusCode)
	}
	var doc struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err = json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		return nil, fmt.Errorf("%s provider %q: decode jwks: %w", p.Type(), p.name, err)
	}

	return p.decodeJWKSKeys(doc.Keys)
}

// rsaPublicKeyFromJWK 把 JWK 的 n/e（base64url）解码为 RSA 公钥。
func rsaPublicKeyFromJWK(nB64, eB64 string) (*rsa.PublicKey, error) {
	nBytes, err := base64.RawURLEncoding.DecodeString(nB64)
	if err != nil {
		return nil, err
	}
	eBytes, err := base64.RawURLEncoding.DecodeString(eB64)
	if err != nil {
		return nil, err
	}
	e := 0
	for _, b := range eBytes {
		e = e<<8 | int(b)
	}
	if e == 0 {
		return nil, fmt.Errorf("invalid JWK exponent")
	}
	return &rsa.PublicKey{N: new(big.Int).SetBytes(nBytes), E: e}, nil
}

// decodeJWKSKeys 把 JWKS 的 RSA 公钥解码为 *rsa.PublicKey。
func (p *oidcProvider) decodeJWKSKeys(rawKeys []json.RawMessage) (map[string]any, error) {
	keySet := make(map[string]any, len(rawKeys))
	for _, raw := range rawKeys {
		var meta struct {
			Kty string `json:"kty"`
			Kid string `json:"kid"`
			N   string `json:"n"`
			E   string `json:"e"`
		}
		if err := json.Unmarshal(raw, &meta); err != nil {
			continue
		}
		if meta.Kty != "RSA" || meta.N == "" || meta.E == "" {
			continue
		}
		pub, err := rsaPublicKeyFromJWK(meta.N, meta.E)
		if err != nil {
			continue
		}
		keySet[meta.Kid] = pub
	}
	if len(keySet) == 0 {
		return nil, fmt.Errorf("%s provider %q: no usable RSA key in jwks", p.Type(), p.name)
	}
	return keySet, nil
}

// extractIdentity 从 claims 中按字段映射提取外部身份。
func (p *oidcProvider) extractIdentity(claims map[string]any, idToken string) (*ExternalIdentity, error) {
	str := func(keys ...string) string {
		for _, k := range keys {
			if k == "" {
				continue
			}
			if v, ok := claims[k]; ok {
				if s, ok := v.(string); ok && s != "" {
					return s
				}
			}
		}
		return ""
	}

	idField := p.cfg.IDField
	if idField == "" {
		if p.oauth2Only {
			idField = "id"
		} else {
			idField = "sub"
		}
	}
	emailField := p.cfg.EmailField
	if emailField == "" {
		emailField = "email"
	}
	nameField := p.cfg.NameField
	if nameField == "" {
		if p.oauth2Only {
			nameField = "login"
		} else {
			nameField = "name"
		}
	}
	avatarField := p.cfg.AvatarField
	if avatarField == "" {
		if p.oauth2Only {
			avatarField = "avatar_url"
		} else {
			avatarField = "picture"
		}
	}

	externalID := str(idField)
	if externalID == "" {
		return nil, fmt.Errorf("%s provider %q: userinfo missing id field %q", p.Type(), p.name, idField)
	}

	raw, _ := json.Marshal(claims)
	return &ExternalIdentity{
		ExternalID:  externalID,
		Email:       str(emailField),
		Username:    str(nameField),
		DisplayName: str(nameField, "name", "login"),
		Avatar:      str(avatarField),
		RawClaims:   string(raw),
	}, nil
}
