package server

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	kratoshttp "github.com/go-kratos/kratos/v2/transport/http"
	"github.com/stretchr/testify/require"

	"go-wind-iam/pkg/hook"
)

func serveHook(t *testing.T, target string, source *HookSource) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	srv := kratoshttp.NewServer()
	RegisterHookRoutes(srv, source)
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
	return rec
}

// newTestHookSource 构造一个带 1 个成功动作 + 1 个失败动作的钩子快照源。
func newTestHookSource(t *testing.T) *HookSource {
	t.Helper()

	registry := hook.NewRegistry()
	require.NoError(t, registry.Register(&hook.ActionFunc{
		ActionName: "ok",
		Fn:         func(ctx context.Context, e hook.Event) error { return nil },
	}, nil))
	require.NoError(t, registry.Register(&hook.ActionFunc{
		ActionName: "bad",
		Fn: func(ctx context.Context, e hook.Event) error {
			return errors.New("boom")
		},
	}, nil))

	h := hook.NewHandler(registry, time.Second)
	h.DispatchType(context.Background(), hook.EventUserCreated, 1, 2, 3, nil)

	return NewHookSourceFromHandler(h)
}

// TestHookList 钩子清单端点返回 enabled / actions / metrics / stats。
func TestHookList(t *testing.T) {
	rec := serveHook(t, "/admin/v1/hooks", newTestHookSource(t))

	require.Equal(t, http.StatusOK, rec.Code)
	body := rec.Body.String()
	require.Contains(t, body, `"enabled":true`)
	require.Contains(t, body, `"ok"`)
	require.Contains(t, body, `"bad"`)
	require.Contains(t, body, `"Dispatched":1`)
}

// TestHookStats 按动作统计端点列出成功/失败次数与最近错误。
func TestHookStats(t *testing.T) {
	rec := serveHook(t, "/admin/v1/hooks/stats", newTestHookSource(t))

	require.Equal(t, http.StatusOK, rec.Code)
	body := rec.Body.String()
	require.Contains(t, body, `"Action":"ok"`)
	require.Contains(t, body, `"Action":"bad"`)
	require.Contains(t, body, `"LastError":"boom"`)
}

// TestHookHistory 派发历史端点返回最近记录。
func TestHookHistory(t *testing.T) {
	rec := serveHook(t, "/admin/v1/hooks/history?limit=5", newTestHookSource(t))

	require.Equal(t, http.StatusOK, rec.Code)
	body := rec.Body.String()
	require.Contains(t, body, `"items"`)
	require.Contains(t, body, `"user.created"`)
	require.Contains(t, body, `"limit":5`)
}

// TestHookRoutes_NilSource 未注入快照源时不 panic。
func TestHookRoutes_NilSource(t *testing.T) {
	rec := serveHook(t, "/admin/v1/hooks", &HookSource{})
	require.Equal(t, http.StatusOK, rec.Code)
	require.Contains(t, rec.Body.String(), `"enabled":false`)
}

// doHook 发送一个带方法/路径/请求体的请求到钩子路由。
func doHook(t *testing.T, method, target, body string, source *HookSource) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	srv := kratoshttp.NewServer()
	RegisterHookRoutes(srv, source)
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	srv.ServeHTTP(rec, httptest.NewRequest(method, target, reader))
	return rec
}

// newConfigHookSource 构造带配置 CRUD 的钩子快照源（内存态，不落盘）。
func newConfigHookSource(t *testing.T) (*HookSource, *hook.Handler, *hook.ConfigManager) {
	t.Helper()

	registry := hook.NewRegistry()
	h := hook.NewHandler(registry, time.Second)
	mgr := hook.NewConfigManager(nil, nil)

	source := NewHookSourceFromHandler(h)
	source.SetEnabled = func(enabled bool) {
		_ = mgr.UpdateEnabled(enabled)
		h.SetEnabled(enabled)
	}
	source.Configs = mgr.List
	source.CreateConfig = mgr.Create
	source.UpdateConfig = mgr.Update
	source.DeleteConfig = mgr.Delete
	source.Reload = func() error { return h.ReplaceConfigs(mgr.List()) }
	return source, h, mgr
}

// TestHookConfigs_CRUD 配置列表 / 新增 / 更新 / 删除 全链路。
func TestHookConfigs_CRUD(t *testing.T) {
	source, h, _ := newConfigHookSource(t)

	// 空列表
	rec := doHook(t, http.MethodGet, "/admin/v1/hooks/configs", "", source)
	require.Equal(t, http.StatusOK, rec.Code)
	require.Contains(t, rec.Body.String(), `"items":[]`)

	// 新增
	rec = doHook(t, http.MethodPost, "/admin/v1/hooks/configs",
		`{"name":"notify-user","event":"user.created","url":"https://hooks.example.com/iam","secret":"s3cret"}`, source)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	// 注册表已热更新
	require.Contains(t, h.Registry().Actions(), "notify-user")

	// 重名 → 400
	rec = doHook(t, http.MethodPost, "/admin/v1/hooks/configs",
		`{"name":"notify-user","url":"https://hooks.example.com/x"}`, source)
	require.NotEqual(t, http.StatusOK, rec.Code)

	// 列表有 1 条
	rec = doHook(t, http.MethodGet, "/admin/v1/hooks/configs", "", source)
	require.Equal(t, http.StatusOK, rec.Code)
	require.Contains(t, rec.Body.String(), `"notify-user"`)

	// 更新
	rec = doHook(t, http.MethodPut, "/admin/v1/hooks/configs/notify-user",
		`{"event":"user.updated","url":"https://hooks.example.com/v2","timeout_ms":3000}`, source)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.Contains(t, rec.Body.String(), `hooks.example.com/v2`)

	// 删除
	rec = doHook(t, http.MethodDelete, "/admin/v1/hooks/configs/notify-user", "", source)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.Empty(t, h.Registry().Actions())

	// 删除不存在的 → 400
	rec = doHook(t, http.MethodDelete, "/admin/v1/hooks/configs/notify-user", "", source)
	require.NotEqual(t, http.StatusOK, rec.Code)
}

// TestHookToggle 全局开关。
func TestHookToggle(t *testing.T) {
	source, h, _ := newConfigHookSource(t)
	require.True(t, h.Registry().Enabled())

	rec := doHook(t, http.MethodPost, "/admin/v1/hooks/toggle", `{"enabled":false}`, source)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.False(t, h.Registry().Enabled())

	rec = doHook(t, http.MethodPost, "/admin/v1/hooks/toggle", `{"enabled":true}`, source)
	require.Equal(t, http.StatusOK, rec.Code)
	require.True(t, h.Registry().Enabled())
}

// TestHookConfigs_ReadOnly 未注入配置回调时返回只读错误。
func TestHookConfigs_ReadOnly(t *testing.T) {
	source := NewHookSourceFromHandler(hook.NewHandler(hook.NewRegistry(), time.Second))

	rec := doHook(t, http.MethodGet, "/admin/v1/hooks/configs", "", source)
	require.Equal(t, http.StatusOK, rec.Code)
	require.Contains(t, rec.Body.String(), `"editable":false`)

	rec = doHook(t, http.MethodPost, "/admin/v1/hooks/configs", `{"name":"a","url":"https://x"}`, source)
	require.NotEqual(t, http.StatusOK, rec.Code)
}

// TestHookConfigs_BadBody 请求体非法 → 400。
func TestHookConfigs_BadBody(t *testing.T) {
	source, _, _ := newConfigHookSource(t)

	rec := doHook(t, http.MethodPost, "/admin/v1/hooks/configs", `{`, source)
	require.NotEqual(t, http.StatusOK, rec.Code)

	rec = doHook(t, http.MethodPost, "/admin/v1/hooks/configs", ``, source)
	require.NotEqual(t, http.StatusOK, rec.Code)
}
