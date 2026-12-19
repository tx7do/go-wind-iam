package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	kratoshttp "github.com/go-kratos/kratos/v2/transport/http"
	"github.com/stretchr/testify/require"
)

func serveHealth(t *testing.T, target string, checker *HealthChecker) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	srv := kratoshttp.NewServer()
	RegisterHealthRoutes(srv, checker)
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
	return rec
}

// TestHealthz 存活探针不依赖任何外部组件，永远 200。
func TestHealthz(t *testing.T) {
	rec := serveHealth(t, "/healthz", &HealthChecker{})
	require.Equal(t, http.StatusOK, rec.Code)
	require.Contains(t, rec.Body.String(), `"status":"ok"`)
}

// TestReadyz_OK 依赖都通时返回 200。
func TestReadyz_OK(t *testing.T) {
	rec := serveHealth(t, "/readyz", &HealthChecker{
		DB:    func(context.Context) error { return nil },
		Redis: func(context.Context) error { return nil },
	})
	require.Equal(t, http.StatusOK, rec.Code)
	require.Contains(t, rec.Body.String(), `"status":"ok"`)
}

// TestReadyz_Degraded 依赖失败返回 503 并列出失败项。
func TestReadyz_Degraded(t *testing.T) {
	rec := serveHealth(t, "/readyz", &HealthChecker{
		DB:    func(context.Context) error { return errors.New("db down") },
		Redis: func(context.Context) error { return nil },
	})
	require.Equal(t, http.StatusServiceUnavailable, rec.Code)
	body := rec.Body.String()
	require.Contains(t, body, `"status":"degraded"`)
	require.Contains(t, body, `"database":"db down"`)
}

// TestMetrics 指标端点输出 Prometheus 文本格式，含 up/ready/uptime/build_info。
func TestMetrics(t *testing.T) {
	rec := serveHealth(t, "/metrics", &HealthChecker{
		DB:    func(context.Context) error { return nil },
		Redis: func(context.Context) error { return errors.New("redis down") },
	})
	require.Equal(t, http.StatusOK, rec.Code)
	require.Equal(t, "text/plain; version=0.0.4; charset=utf-8", rec.Header().Get("Content-Type"))
	body := rec.Body.String()
	require.Contains(t, body, "iam_up 1")
	require.Contains(t, body, "iam_ready 0")
	require.Contains(t, body, "iam_uptime_seconds ")
	require.Contains(t, body, "iam_build_info 1")
}

// TestMetrics_Ready 依赖都通时 iam_ready 为 1。
func TestMetrics_Ready(t *testing.T) {
	rec := serveHealth(t, "/metrics", &HealthChecker{})
	require.Equal(t, http.StatusOK, rec.Code)
	require.Contains(t, rec.Body.String(), "iam_ready 1")
}

// TestMetrics_Hooks 钩子指标随 /metrics 输出（未启用钩子时也有指标行）。
func TestMetrics_Hooks(t *testing.T) {
	rec := serveHealth(t, "/metrics", &HealthChecker{
		Hooks: func() HookMetrics {
			return HookMetrics{Actions: 3, Dispatched: 7, Succeeded: 5, Failed: 2}
		},
	})
	require.Equal(t, http.StatusOK, rec.Code)
	body := rec.Body.String()
	require.Contains(t, body, "iam_hook_actions 3")
	require.Contains(t, body, "iam_hook_events_dispatched 7")
	require.Contains(t, body, "iam_hook_action_succeeded 5")
	require.Contains(t, body, "iam_hook_action_failed 2")
}
