package federation

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"
)

// TestNewUnsupportedType 未知类型应报错。
func TestNewUnsupportedType(t *testing.T) {
	_, err := New(Config{Type: "ldap"})
	if err == nil {
		t.Fatal("expected error for unsupported provider type")
	}
}

// TestOAuth2AuthorizeURL 通用 OAuth2：授权地址应带齐标准参数。
func TestOAuth2AuthorizeURL(t *testing.T) {
	raw := `{"authorizeUrl":"https://github.com/login/oauth/authorize","clientId":"cid","scopes":["read:user","user:email"]}`
	p, err := New(Config{
		Type:        TypeOAuth2,
		Name:        "github",
		RawConfig:   raw,
		CallbackURL: "http://localhost:5600/admin/v1/federation/callback/github",
	})
	if err != nil {
		t.Fatalf("new provider: %v", err)
	}
	if p.Type() != TypeOAuth2 {
		t.Fatalf("type = %s, want oauth2", p.Type())
	}

	u, err := p.AuthorizeURL("state-123")
	if err != nil {
		t.Fatalf("authorize url: %v", err)
	}
	parsed, err := url.Parse(u)
	if err != nil {
		t.Fatalf("parse url: %v", err)
	}
	q := parsed.Query()
	if q.Get("response_type") != "code" {
		t.Errorf("response_type = %q", q.Get("response_type"))
	}
	if q.Get("client_id") != "cid" {
		t.Errorf("client_id = %q", q.Get("client_id"))
	}
	if q.Get("state") != "state-123" {
		t.Errorf("state = %q", q.Get("state"))
	}
	if q.Get("redirect_uri") != "http://localhost:5600/admin/v1/federation/callback/github" {
		t.Errorf("redirect_uri = %q", q.Get("redirect_uri"))
	}
	if q.Get("scope") != "read:user user:email" {
		t.Errorf("scope = %q", q.Get("scope"))
	}
}

// TestOIDCDefaultScopes OIDC 未配 scopes 时用 openid profile email。
func TestOIDCDefaultScopes(t *testing.T) {
	p, err := newOIDCProvider(Config{
		Type:        TypeOIDC,
		Name:        "google",
		RawConfig:   `{"authorizeUrl":"https://accounts.google.com/o/oauth2/v2/auth","clientId":"cid"}`,
		CallbackURL: "http://localhost/cb",
	}, false)
	if err != nil {
		t.Fatalf("new oidc: %v", err)
	}
	got := strings.Join(p.scopes(), " ")
	if got != "openid profile email" {
		t.Errorf("scopes = %q", got)
	}
}

// TestOAuth2AuthorizeURLRequiresAuthorizeURL 缺 authorizeUrl 且无 issuer 时报错。
func TestOAuth2AuthorizeURLRequiresAuthorizeURL(t *testing.T) {
	p, err := New(Config{Type: TypeOAuth2, Name: "x", RawConfig: `{"clientId":"cid"}`})
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	if _, err := p.AuthorizeURL("s"); err == nil {
		t.Fatal("expected error when authorizeUrl missing")
	}
}

// TestAuthorizeURLAppendsQuery 授权地址已带查询串时用 & 追加。
func TestAuthorizeURLAppendsQuery(t *testing.T) {
	p, err := New(Config{
		Type:      TypeOAuth2,
		Name:      "x",
		RawConfig: `{"authorizeUrl":"https://idp.example.com/auth?foo=bar","clientId":"cid"}`,
	})
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	u, err := p.AuthorizeURL("s")
	if err != nil {
		t.Fatalf("authorize: %v", err)
	}
	if !strings.Contains(u, "?foo=bar&") {
		t.Errorf("expected query appended with &, got %s", u)
	}
}

// TestExtractInResponseTo 从 base64 的 SAMLResponse 中取 InResponseTo。
func TestExtractInResponseTo(t *testing.T) {
	xmlBody := `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" InResponseTo="_req-42" ID="_resp-1"></samlp:Response>`
	encoded := base64.StdEncoding.EncodeToString([]byte(xmlBody))
	if got := extractInResponseTo(encoded); got != "_req-42" {
		t.Errorf("InResponseTo = %q, want _req-42", got)
	}
	// 非法输入返回空串而非 panic
	if got := extractInResponseTo("not-base64!!"); got != "" {
		t.Errorf("invalid input got %q, want empty", got)
	}
}

// TestFirstNonEmpty 取首个非空值。
func TestFirstNonEmpty(t *testing.T) {
	if got := firstNonEmpty("", "a", "b"); got != "a" {
		t.Errorf("got %q, want a", got)
	}
	if got := firstNonEmpty("", ""); got != "" {
		t.Errorf("got %q, want empty", got)
	}
}

// ── OIDC/OAuth2 provider（httptest 桩下游;覆盖率缺口补齐）──

// newOIDCTestProvider 起一个模拟 OAuth2 下游（token/userinfo），返回 provider 与桩观测。
func newOIDCTestProvider(t *testing.T) (Provider, map[string]string) {
	t.Helper()
	seen := map[string]string{}
	mux := http.NewServeMux()
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		seen["grant_type"] = r.Form.Get("grant_type")
		seen["code"] = r.Form.Get("code")
		seen["client_id"] = r.Form.Get("client_id")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "at-1", "token_type": "bearer"})
	})
	mux.HandleFunc("/userinfo", func(w http.ResponseWriter, r *http.Request) {
		seen["bearer"] = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":    "sub-42",
			"email": "u@x.com",
			"login": "alice",
		})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	cfgRaw, _ := json.Marshal(map[string]any{
		"clientId":     "cid",
		"clientSecret": "sec",
		"authorizeUrl": srv.URL + "/authorize",
		"tokenUrl":     srv.URL + "/token",
		"userInfoUrl":  srv.URL + "/userinfo",
	})
	p, err := New(Config{
		Type:        TypeOAuth2,
		Name:        "stub-oauth",
		CallbackURL: "https://app/cb",
		RawConfig:   string(cfgRaw),
	})
	require.NoError(t, err)
	require.Equal(t, TypeOAuth2, p.Type())
	return p, seen
}

// TestOIDCAuthorizeURL 授权地址拼装（response_type/client_id/redirect_uri/scope/state）。
func TestOIDCAuthorizeURL(t *testing.T) {
	p, _ := newOIDCTestProvider(t)
	u, err := p.AuthorizeURL("st-9")
	require.NoError(t, err)
	require.Contains(t, u, "response_type=code")
	require.Contains(t, u, "client_id=cid")
	require.Contains(t, u, "redirect_uri=https%3A%2F%2Fapp%2Fcb")
	require.Contains(t, u, "state=st-9")
	require.Contains(t, u, "scope=user", "oauth2Only 默认 scope=user")
}

// TestOIDCExchange 授权码换令牌 → userinfo → 身份映射全链路。
func TestOIDCExchange(t *testing.T) {
	p, seen := newOIDCTestProvider(t)

	id, err := p.Exchange(context.Background(), map[string]string{"code": "abc"})
	require.NoError(t, err)
	require.Equal(t, "sub-42", id.ExternalID)
	require.Equal(t, "u@x.com", id.Email)
	require.Equal(t, "alice", id.Username)
	require.Contains(t, id.RawClaims, "sub-42")

	require.Equal(t, "authorization_code", seen["grant_type"])
	require.Equal(t, "abc", seen["code"])
	require.Equal(t, "cid", seen["client_id"])
	require.Equal(t, "Bearer at-1", seen["bearer"])
}

// TestOIDCExchange_MissingCode 缺 code 直接报错（不打下游）。
func TestOIDCExchange_MissingCode(t *testing.T) {
	p, _ := newOIDCTestProvider(t)
	_, err := p.Exchange(context.Background(), map[string]string{})
	require.Error(t, err)
}

// TestNewOIDCProvider_Validation 配置校验与端点缺失的延迟报错。
func TestNewOIDCProvider_Validation(t *testing.T) {
	_, err := New(Config{Type: TypeOAuth2, Name: "bad", CallbackURL: "cb", RawConfig: `{}`})
	require.Error(t, err, "缺 clientId")

	_, err = New(Config{Type: TypeOAuth2, Name: "bad", CallbackURL: "cb", RawConfig: `{invalid`})
	require.Error(t, err, "坏 JSON")

	// OIDC 模式构造合法;端点缺失延迟到 AuthorizeURL 调用时才报错
	oidcP, err := New(Config{Type: TypeOIDC, Name: "bad", CallbackURL: "cb", RawConfig: `{"clientId":"c"}`})
	require.NoError(t, err)
	_, err = oidcP.AuthorizeURL("st")
	require.Error(t, err, "OIDC 模式无 issuer/authorizeUrl 应在 AuthorizeURL 报错")
}

// ── OIDC id_token 校验（JWKS 全链路;安全关键路径）──

// TestOIDCExchangeWithIDToken OIDC 模式：token 端点签发 RS256 id_token,
// 服务端经 jwks_uri 验签后以 id_token 声明为准完成身份映射。
func TestOIDCExchangeWithIDToken(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	pub := key.PublicKey
	nB64 := base64.RawURLEncoding.EncodeToString(pub.N.Bytes())
	eB64 := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes())

	var issuer string // srv 起来后赋值;token/discovery 闭包捕获
	mux := http.NewServeMux()
	mux.HandleFunc("/token", func(w http.ResponseWriter, _ *http.Request) {
		claims := jwt.MapClaims{
			"iss": issuer, "aud": "cid", "sub": "id-sub-7",
			"email": "from-id@x.com",
			"exp":   time.Now().Add(time.Hour).Unix(), "iat": time.Now().Unix(),
		}
		tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
		tok.Header["kid"] = "k1"
		signed, signErr := tok.SignedString(key)
		require.NoError(t, signErr)
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "id_token": signed})
	})
	mux.HandleFunc("/userinfo", func(w http.ResponseWriter, _ *http.Request) {
		// userinfo 不带 email（id_token 的 email 优先保留）
		_ = json.NewEncoder(w).Encode(map[string]any{"sub": "userinfo-sub", "name": "FromUserinfo"})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"keys":[{"kty":"RSA","kid":"k1","n":"` + nB64 + `","e":"` + eB64 + `"}]}`))
	})
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		host := "http://" + r.Host
		_ = json.NewEncoder(w).Encode(map[string]any{
			"authorization_endpoint": host + "/authorize",
			"token_endpoint":         host + "/token",
			"userinfo_endpoint":      host + "/userinfo",
			"jwks_uri":               host + "/jwks",
			"issuer":                 issuer,
		})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	issuer = srv.URL // discovery 按 issuer 拼 URL,id_token 的 iss 校验同源

	cfgRaw, _ := json.Marshal(map[string]any{
		"clientId":     "cid",
		"clientSecret": "sec",
		"issuer":       issuer,
	})
	p, err := New(Config{Type: TypeOIDC, Name: "oidc-stub", CallbackURL: "https://app/cb", RawConfig: string(cfgRaw)})
	require.NoError(t, err)
	require.Equal(t, TypeOIDC, p.Type())

	id, err := p.Exchange(context.Background(), map[string]string{"code": "c1"})
	require.NoError(t, err)
	require.Equal(t, "id-sub-7", id.ExternalID, "id_token 的 sub 优先于 userinfo")
	require.Equal(t, "from-id@x.com", id.Email, "id_token 的 email 保留")
	require.Equal(t, "FromUserinfo", id.Username, "userinfo 独有字段保留")
}

// TestOIDCIDTokenBadSignature 篡改签名的 id_token 必须被拒（安全回归）。
func TestOIDCIDTokenBadSignature(t *testing.T) {
	badKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	goodKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	nB64 := base64.RawURLEncoding.EncodeToString(goodKey.PublicKey.N.Bytes())
	eB64 := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(goodKey.PublicKey.E)).Bytes())

	var issuer string // 同上
	mux := http.NewServeMux()
	mux.HandleFunc("/token", func(w http.ResponseWriter, _ *http.Request) {
		claims := jwt.MapClaims{
			"iss": issuer, "aud": "cid", "sub": "evil",
			"exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Unix(),
		}
		tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
		tok.Header["kid"] = "k1"
		signed, signErr := tok.SignedString(badKey) // 用错误私钥签名
		require.NoError(t, signErr)
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "id_token": signed})
	})
	mux.HandleFunc("/userinfo", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{}`))
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"keys":[{"kty":"RSA","kid":"k1","n":"` + nB64 + `","e":"` + eB64 + `"}]}`))
	})
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		host := "http://" + r.Host
		_ = json.NewEncoder(w).Encode(map[string]any{
			"authorization_endpoint": host + "/authorize",
			"token_endpoint":         host + "/token",
			"userinfo_endpoint":      host + "/userinfo",
			"jwks_uri":               host + "/jwks",
			"issuer":                 issuer,
		})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	issuer = srv.URL

	cfgRaw, _ := json.Marshal(map[string]any{
		"clientId": "cid", "clientSecret": "sec", "issuer": issuer,
	})
	p, err := New(Config{Type: TypeOIDC, Name: "oidc-stub", CallbackURL: "cb", RawConfig: string(cfgRaw)})
	require.NoError(t, err)

	_, err = p.Exchange(context.Background(), map[string]string{"code": "c1"})
	require.Error(t, err, "坏签名的 id_token 必须被拒")
	require.Contains(t, err.Error(), "id_token")
}
