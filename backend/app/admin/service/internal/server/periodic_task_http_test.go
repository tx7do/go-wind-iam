package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	kratoshttp "github.com/go-kratos/kratos/v2/transport/http"
	"github.com/stretchr/testify/require"

	"go-wind-iam/pkg/task"
)

func servePeriodic(t *testing.T, method, target, body string, source *PeriodicTaskSource) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	srv := kratoshttp.NewServer()
	RegisterPeriodicTaskRoutes(srv, source)
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	srv.ServeHTTP(rec, req)
	return rec
}

// TestPeriodicTasks_List 列出全部周期任务（cron / 开关 / 说明 / cron 只读）。
func TestPeriodicTasks_List(t *testing.T) {
	cfg := task.DefaultPeriodicConfig()
	cfg.DirectorySyncEnabled = false
	source := &PeriodicTaskSource{
		Load: func() (task.PeriodicConfig, error) { return cfg, nil },
		Save: func(task.PeriodicConfig) error { return nil },
	}

	rec := servePeriodic(t, http.MethodGet, "/admin/v1/periodic-tasks", "", source)
	require.Equal(t, http.StatusOK, rec.Code)

	var out struct {
		Items    []periodicTaskPayload `json:"items"`
		Editable bool                  `json:"editable"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
	require.Len(t, out.Items, len(task.PeriodicTaskDefs))
	require.True(t, out.Editable)

	byName := map[string]periodicTaskPayload{}
	for _, it := range out.Items {
		byName[it.Name] = it
		require.False(t, it.CronEditable, "cron 是 asynq 注册期读死的，恒只读")
		require.NotEmpty(t, it.Description)
	}
	require.False(t, byName["directory_sync"].Enabled)
	require.True(t, byName["dynamic_group_reconcile"].Enabled)
	require.Equal(t, task.DirectorySyncCronSpec, byName["directory_sync"].Cron)
}

// TestPeriodicTasks_SetEnabled 停用任务落盘并回显。
func TestPeriodicTasks_SetEnabled(t *testing.T) {
	var saved task.PeriodicConfig
	source := &PeriodicTaskSource{
		Load: func() (task.PeriodicConfig, error) { return task.DefaultPeriodicConfig(), nil },
		Save: func(c task.PeriodicConfig) error { saved = c; return nil },
	}

	rec := servePeriodic(t, http.MethodPut, "/admin/v1/periodic-tasks/directory_sync/enabled",
		`{"enabled":false}`, source)
	require.Equal(t, http.StatusOK, rec.Code)
	require.False(t, saved.DirectorySyncEnabled)
	require.True(t, saved.DynamicGroupEnabled, "只动目标任务的开关")

	// 未知任务 → 404
	rec = servePeriodic(t, http.MethodPut, "/admin/v1/periodic-tasks/no_such/enabled",
		`{"enabled":false}`, source)
	require.Equal(t, http.StatusNotFound, rec.Code)
}

// TestPeriodicTasks_ReadOnly 未注入 Save 时拒绝写操作。
func TestPeriodicTasks_ReadOnly(t *testing.T) {
	source := &PeriodicTaskSource{
		Load: func() (task.PeriodicConfig, error) { return task.DefaultPeriodicConfig(), nil },
	}
	rec := servePeriodic(t, http.MethodPut, "/admin/v1/periodic-tasks/directory_sync/enabled",
		`{"enabled":false}`, source)
	require.Equal(t, http.StatusBadRequest, rec.Code)
	require.Contains(t, rec.Body.String(), "PERIODIC_READONLY")
}

// TestPeriodicTasks_BadBody 请求体不是合法 JSON → 400。
func TestPeriodicTasks_BadBody(t *testing.T) {
	source := &PeriodicTaskSource{
		Load: func() (task.PeriodicConfig, error) { return task.DefaultPeriodicConfig(), nil },
		Save: func(task.PeriodicConfig) error { return nil },
	}
	rec := servePeriodic(t, http.MethodPut, "/admin/v1/periodic-tasks/directory_sync/enabled",
		`{not-json`, source)
	require.Equal(t, http.StatusBadRequest, rec.Code)
}

// TestPeriodicTaskRoutes_NilSource 未注入接缝时路由不挂载（nil 安全）。
func TestPeriodicTaskRoutes_NilSource(t *testing.T) {
	srv := kratoshttp.NewServer()
	require.NotPanics(t, func() { RegisterPeriodicTaskRoutes(srv, nil) })
}
