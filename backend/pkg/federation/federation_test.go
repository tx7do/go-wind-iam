package federation

import (
	"encoding/base64"
	"net/url"
	"strings"
	"testing"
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
