package iam

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	jwt "github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newMockOIDCServer(t *testing.T, priv *rsa.PrivateKey, kid string) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	var srv *httptest.Server

	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer":                 srv.URL,
			"authorization_endpoint": srv.URL + "/oauth2/v2/authorize",
			"token_endpoint":         srv.URL + "/oauth2/v2/token",
			"userinfo_endpoint":      srv.URL + "/userinfo",
			"jwks_uri":               srv.URL + "/jwks.json",
		})
	})
	mux.HandleFunc("/jwks.json", func(w http.ResponseWriter, r *http.Request) {
		pub := &priv.PublicKey
		eBytes := []byte{byte(pub.E >> 16), byte(pub.E >> 8), byte(pub.E)}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]string{{
				"kty": "RSA",
				"kid": kid,
				"n":   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
				"e":   base64.RawURLEncoding.EncodeToString(eBytes),
			}},
		})
	})
	mux.HandleFunc("/oauth2/v2/token", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if r.FormValue("code") == "bad" {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_grant", "error_description": "expired"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token":  "at-1",
			"refresh_token": "rt-1",
			"id_token":      "id-1",
			"token_type":    "Bearer",
			"expires_in":    3600,
		})
	})
	mux.HandleFunc("/userinfo", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer at-1" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"sub":                "42",
			"preferred_username": "alice",
			"email":              "alice@example.com",
		})
	})
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func signTestJWT(t *testing.T, priv *rsa.PrivateKey, kid string, claims jwt.MapClaims) string {
	t.Helper()
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	tok.Header["kid"] = kid
	signed, err := tok.SignedString(priv)
	require.NoError(t, err)
	return signed
}

func TestClient_EndToEndFlow(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	const kid = "k1"
	srv := newMockOIDCServer(t, priv, kid)
	ctx := context.Background()

	// 必填配置校验
	_, err = New(ctx, Config{})
	require.Error(t, err)

	// 构造（自动补 openid scope + discovery + JWKS）
	cli, err := New(ctx, Config{
		Issuer:       srv.URL,
		ClientID:     "my-app",
		ClientSecret: "secret",
		RedirectURI:  "https://app.example/cb",
		Scopes:       []string{"profile"},
	})
	require.NoError(t, err)
	require.True(t, hasScope(cli.cfg.Scopes, "openid"))

	// AuthURL / AuthURLWithVerifier
	authURL, state, err := cli.AuthURL()
	require.NoError(t, err)
	assert.Contains(t, authURL, "code_challenge_method=S256")
	assert.NotEmpty(t, state)

	authURL2, err := cli.AuthURLWithVerifier("st-1", "ver-1")
	require.NoError(t, err)
	assert.Contains(t, authURL2, "state=st-1")

	// Exchange / Refresh / Error
	toks, err := cli.Exchange(ctx, "ok-code", "ver-1")
	require.NoError(t, err)
	assert.Equal(t, "at-1", toks.AccessToken)

	_, err = cli.Exchange(ctx, "bad", "ver-1")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "invalid_grant")

	refreshed, err := cli.Refresh(ctx, "rt-0")
	require.NoError(t, err)
	assert.Equal(t, "rt-1", refreshed.RefreshToken)

	// Userinfo
	info, err := cli.Userinfo(ctx, "at-1")
	require.NoError(t, err)
	assert.Equal(t, "42", info.Sub)
	_, err = cli.Userinfo(ctx, "wrong")
	require.Error(t, err)

	// VerifyIDToken / VerifyAccessToken / HasAnyRole
	idTok := signTestJWT(t, priv, kid, jwt.MapClaims{
		"iss":   srv.URL,
		"aud":   []string{"my-app"},
		"sub":   "42",
		"roles": []string{"admin", "editor"},
		"exp":   time.Now().Add(time.Hour).Unix(),
	})
	claims, err := cli.VerifyIDToken(ctx, idTok)
	require.NoError(t, err)
	assert.Equal(t, "42", claims.Subject)
	assert.True(t, claims.HasAnyRole([]string{"viewer", "admin"}))
	assert.False(t, claims.HasAnyRole([]string{"guest"}))

	// 空 token / iss 不匹配 / aud 不匹配
	_, err = cli.VerifyIDToken(ctx, "")
	require.Error(t, err)

	badIss := signTestJWT(t, priv, kid, jwt.MapClaims{
		"iss": "https://evil.example",
		"aud": "my-app",
		"exp": time.Now().Add(time.Hour).Unix(),
	})
	_, err = cli.VerifyIDToken(ctx, badIss)
	require.Error(t, err)

	badAud := signTestJWT(t, priv, kid, jwt.MapClaims{
		"iss": srv.URL,
		"aud": "other-app",
		"exp": time.Now().Add(time.Hour).Unix(),
	})
	_, err = cli.VerifyIDToken(ctx, badAud)
	require.Error(t, err)

	// VerifyAccessToken
	accClaims, err := cli.VerifyAccessToken(ctx, idTok)
	require.NoError(t, err)
	assert.Equal(t, "42", accClaims.Subject)
	_, err = cli.VerifyAccessToken(ctx, badIss)
	require.Error(t, err)

	// 未知 kid 刷新后仍拒绝
	unkKid := signTestJWT(t, priv, "unknown-kid", jwt.MapClaims{
		"iss": srv.URL,
		"aud": "my-app",
		"exp": time.Now().Add(time.Hour).Unix(),
	})
	_, err = cli.VerifyIDToken(ctx, unkKid)
	require.Error(t, err)
}
