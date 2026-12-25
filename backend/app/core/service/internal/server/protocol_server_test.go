package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	kratoshttp "github.com/go-kratos/kratos/v2/transport/http"
	"github.com/stretchr/testify/require"

	"go-wind-iam/app/core/service/internal/service"
	"go-wind-iam/pkg/branding"
)

// withLoginContext 起一个最小 kratos HTTP 服务，用真实路由注册渲染函数
// （渲染函数签名是 kratoshttp.Context，由 kratos 路由内部构造，无法在测试中直接实例化）。
func withLoginContext(t *testing.T, target string, h kratoshttp.HandlerFunc) *httptest.ResponseRecorder {
	t.Helper()

	rec := httptest.NewRecorder()
	srv := kratoshttp.NewServer()
	srv.Route("/").GET("oauth2/v2/login", h)
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
	return rec
}

// brandProvider 测试用品牌解析器。
type brandProvider struct{ theme branding.Theme }

func (p brandProvider) Resolve(context.Context, string) (branding.Theme, error) {
	return p.theme, nil
}

// TestRenderLoginPage_DefaultTheme 未指定租户时回退默认主题。
func TestRenderLoginPage_DefaultTheme(t *testing.T) {
	rec := withLoginContext(t, "/oauth2/v2/login?client_id=c1", func(ctx kratoshttp.Context) error {
		return renderLoginPage(ctx, nil, "client_id=c1", "")
	})

	body := rec.Body.String()
	require.Contains(t, body, "<title>GoWind IAM - 登录</title>")
	require.Contains(t, body, "GoWind IAM")
	require.Contains(t, body, "#165dff")
	require.NotContains(t, body, "<img")
}

// TestRenderLoginPage_TenantBrand 指定 ?tenant= 时应用租户品牌（名称 / Logo / 主色）。
func TestRenderLoginPage_TenantBrand(t *testing.T) {
	branding.SetProvider(brandProvider{theme: branding.Theme{
		DisplayName:  "Acme IDP",
		LogoURL:      "https://cdn.example.com/logo.png",
		PrimaryColor: "#ff6600",
	}})
	defer branding.SetProvider(nil)

	svc := &service.BrandingService{}

	rec := withLoginContext(t, "/oauth2/v2/login?tenant=acme&client_id=c1", func(ctx kratoshttp.Context) error {
		return renderLoginPage(ctx, svc, "tenant=acme&client_id=c1", "")
	})

	body := rec.Body.String()
	require.Contains(t, body, "<title>Acme IDP - 登录</title>")
	require.Contains(t, body, `<img src="https://cdn.example.com/logo.png"`)
	require.Contains(t, body, "#ff6600")
	require.Contains(t, body, `action="/oauth2/v2/login?tenant=acme&amp;client_id=c1"`)
}

// TestRenderLoginPage_Error 错误提示经 HTML 转义输出。
func TestRenderLoginPage_Error(t *testing.T) {
	rec := withLoginContext(t, "/oauth2/v2/login", func(ctx kratoshttp.Context) error {
		return renderLoginPage(ctx, nil, "", "用户名或密码错误 <script>")
	})

	body := rec.Body.String()
	require.Contains(t, body, `class="error"`)
	require.Contains(t, body, "&lt;script&gt;")
	require.NotContains(t, body, "<script>")
}

// TestCookieSecure 环境变量 IAM_COOKIE_SECURE 驱动会话 Cookie 的 Secure 标记。
func TestCookieSecure(t *testing.T) {
	t.Setenv("IAM_COOKIE_SECURE", "")
	require.False(t, cookieSecure())

	t.Setenv("IAM_COOKIE_SECURE", "true")
	require.True(t, cookieSecure())

	t.Setenv("IAM_COOKIE_SECURE", "1")
	require.True(t, cookieSecure())

	t.Setenv("IAM_COOKIE_SECURE", "0")
	require.False(t, cookieSecure())
}

func TestAppendQueryParam(t *testing.T) {
	require.Equal(t, "https://app.example/cb?ticket=ST-1", appendQueryParam("https://app.example/cb", "ticket", "ST-1"))
	require.Equal(t, "https://app.example/cb?foo=bar&ticket=ST-1+2", appendQueryParam("https://app.example/cb?foo=bar", "ticket", "ST-1 2"))
}

func TestBasicClientCredentialsAndBearerOf(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Authorization", "Bearer tok123")
	require.Equal(t, "tok123", bearerOf(req))

	req.Header.Set("Authorization", "Basic dXNlcjpwYXNz")
	require.Equal(t, "", bearerOf(req))

	id, sec, ok := basicClientCredentials("Basic dXNlcjpwYXNz")
	require.True(t, ok)
	require.Equal(t, "user", id)
	require.Equal(t, "pass", sec)

	_, _, ok = basicClientCredentials("Bearer tok")
	require.False(t, ok)
}
