package captcha

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/go-kratos/kratos/v2/log"
	"github.com/stretchr/testify/require"
)

// newSiteverifyStub siteverify 桩：response=good 恒 success true，其余 false。
func newSiteverifyStub(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		ok := r.FormValue("response") == "good"
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"success":` + boolJSON(ok) + `}`))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func boolJSON(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

func newEnabledVerifier(t *testing.T, endpoint string) *Verifier {
	t.Helper()
	cfg := Config{
		Enabled:       true,
		Provider:      "turnstile",
		SiteKey:       "site-key",
		Secret:        "secret",
		SiteVerifyURL: endpoint,
		Timeout:       2 * time.Second,
	}
	return NewVerifier(func() Config { return cfg }, log.DefaultLogger)
}

// TestVerify_GoodAndBad 校验桩 good/bad 双态与 remoteip 透传。
func TestVerify_GoodAndBad(t *testing.T) {
	var mu sync.Mutex
	var gotIP string
	var gotSecret string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		mu.Lock()
		gotIP = r.FormValue("remoteip")
		gotSecret = r.FormValue("secret")
		mu.Unlock()
		ok := r.FormValue("response") == "good"
		_, _ = w.Write([]byte(`{"success":` + boolJSON(ok) + `}`))
	}))
	defer srv.Close()

	v := newEnabledVerifier(t, srv.URL)

	require.NoError(t, v.Verify("1.2.3.4", "good"))
	mu.Lock()
	require.Equal(t, "1.2.3.4", gotIP)
	require.Equal(t, "secret", gotSecret)
	mu.Unlock()

	require.Error(t, v.Verify("1.2.3.4", "bad"))
}

// TestVerify_EmptyTokenRequired enabled 时空 token 直接拒（不调远端）。
func TestVerify_EmptyTokenRequired(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		_, _ = w.Write([]byte(`{"success":true}`))
	}))
	defer srv.Close()

	v := newEnabledVerifier(t, srv.URL)
	require.Error(t, v.Verify("ip", ""))
	require.Equal(t, 0, calls)
}

// TestVerify_DisabledZeroCost 未启用（或无 secret）恒通过、零调用。
func TestVerify_DisabledZeroCost(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		_, _ = w.Write([]byte(`{"success":false}`))
	}))
	defer srv.Close()

	disabled := Config{Enabled: false, Secret: "s", SiteVerifyURL: srv.URL}
	require.NoError(t, NewVerifier(func() Config { return disabled }, log.DefaultLogger).Verify("ip", ""))

	noSecret := Config{Enabled: true, Secret: "", SiteVerifyURL: srv.URL}
	require.NoError(t, NewVerifier(func() Config { return noSecret }, log.DefaultLogger).Verify("ip", ""))

	// 现读配置热切换：先 enabled=false 放行，再 enabled=true 拒错码
	mutable := Config{Enabled: false, Secret: "s", SiteVerifyURL: srv.URL}
	v := NewVerifier(func() Config { return mutable }, log.DefaultLogger)
	require.NoError(t, v.Verify("ip", ""))
	mutable.Enabled = true
	require.Error(t, v.Verify("ip", "bad"))
	require.Equal(t, 1, calls) // 只有第二次真的调了远端
}

// TestVerify_NetworkFailOpen siteverify 网络失败 fail-open（放行+告警，不锁死登录）。
func TestVerify_NetworkFailOpen(t *testing.T) {
	// 立即关闭的服务器：连接必然失败
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	endpoint := srv.URL
	srv.Close()

	v := newEnabledVerifier(t, endpoint)
	require.NoError(t, v.Verify("ip", "good")) // 网络错误放行
}

// TestVerify_BadJSONFailOpen 桩返回非 JSON：fail-open。
func TestVerify_BadJSONFailOpen(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("<html>not json</html>"))
	}))
	defer srv.Close()

	v := newEnabledVerifier(t, srv.URL)
	require.NoError(t, v.Verify("ip", "good"))
}

// TestConfigStore_Load 配置段解析（嵌套 authenticator.captcha + duration 归一）。
func TestConfigStore_Load(t *testing.T) {
	path := filepath.Join(t.TempDir(), "authenticator.yaml")
	require.NoError(t, os.WriteFile(path, []byte(
		"authenticator:\n  captcha:\n    enabled: true\n    provider: \"hcaptcha\"\n    site_key: \"k1\"\n    secret: \"s1\"\n    site_verify_url: \"http://127.0.0.1:9997/siteverify\"\n",
	), 0o600))

	cfg := NewConfigStore(path).Load()
	require.True(t, cfg.Enabled)
	require.Equal(t, "hcaptcha", cfg.Provider)
	require.Equal(t, "k1", cfg.SiteKey)
	require.Equal(t, "s1", cfg.Secret)
	require.Equal(t, "http://127.0.0.1:9997/siteverify", cfg.SiteVerifyURL)
	require.Equal(t, 5*time.Second, cfg.Timeout) // 未配置 → 默认 5s

	// 无文件/无段 = 关闭
	require.False(t, NewConfigStore(filepath.Join(t.TempDir(), "missing.yaml")).Load().Enabled)
}

// TestVerify_FormEncoding 请求体为 form-encoded（siteverify 协议形态）。
func TestVerify_FormEncoding(t *testing.T) {
	var gotCT string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotCT = r.Header.Get("Content-Type")
		_ = r.ParseForm()
		_, _ = w.Write([]byte(`{"success":true}`))
	}))
	defer srv.Close()

	v := newEnabledVerifier(t, srv.URL)
	require.NoError(t, v.Verify("", "good"))
	require.Equal(t, "application/x-www-form-urlencoded", gotCT)
	// form 可正常解析（非 JSON body）
	_, _ = url.ParseQuery("")
}
