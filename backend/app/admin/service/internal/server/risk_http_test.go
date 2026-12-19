package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	kratoshttp "github.com/go-kratos/kratos/v2/transport/http"
	"github.com/stretchr/testify/require"

	"go-wind-iam/pkg/risk"
)

func serveRisk(t *testing.T, method, target, body string, source *RiskPolicySource) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	srv := kratoshttp.NewServer()
	RegisterRiskRoutes(srv, source)
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	srv.ServeHTTP(rec, req)
	return rec
}

// TestRiskPolicy_Get 读取当前风控策略。
func TestRiskPolicy_Get(t *testing.T) {
	cur := risk.ScoringPolicy{Enabled: true, ThresholdMFA: 40, ThresholdDeny: 80, FailWeight: 10}
	source := &RiskPolicySource{
		Get:    func() risk.ScoringPolicy { return cur },
		Update: func(risk.ScoringPolicy) error { return nil },
	}

	rec := serveRisk(t, http.MethodGet, "/admin/v1/risk/policy", "", source)
	require.Equal(t, http.StatusOK, rec.Code)

	var out struct {
		Policy   map[string]any `json:"policy"`
		Editable bool           `json:"editable"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
	require.True(t, out.Editable)
	require.Equal(t, true, out.Policy["enabled"])
	require.EqualValues(t, 40, out.Policy["threshold_mfa"])
	require.EqualValues(t, 80, out.Policy["threshold_deny"])
}

// TestRiskPolicy_Update 更新策略并回显。
func TestRiskPolicy_Update(t *testing.T) {
	var updated risk.ScoringPolicy
	source := &RiskPolicySource{
		Get: func() risk.ScoringPolicy { return updated },
		Update: func(p risk.ScoringPolicy) error {
			updated = p
			return nil
		},
	}

	body := `{"enabled":true,"threshold_mfa":30,"threshold_deny":70,"fail_weight":5,"fail_cap":2,"distinct_ip_weight":10,"new_device_weight":20,"new_ip_weight":5}`
	rec := serveRisk(t, http.MethodPut, "/admin/v1/risk/policy", body, source)
	require.Equal(t, http.StatusOK, rec.Code)

	require.True(t, updated.Enabled)
	require.Equal(t, 30, updated.ThresholdMFA)
	require.Equal(t, 70, updated.ThresholdDeny)
	require.Equal(t, 20, updated.NewDeviceWeight)

	// 非法取值（mfa 阈值 > deny 阈值）由 Update 报错 → 400
	source.Update = func(risk.ScoringPolicy) error {
		return risk.ValidatePolicy(risk.ScoringPolicy{ThresholdMFA: 90, ThresholdDeny: 50})
	}
	rec = serveRisk(t, http.MethodPut, "/admin/v1/risk/policy", body, source)
	require.Equal(t, http.StatusBadRequest, rec.Code)
}

// TestRiskPolicy_ReadOnly 未注入 Update 时返回 400 RISK_READONLY。
func TestRiskPolicy_ReadOnly(t *testing.T) {
	source := &RiskPolicySource{Get: func() risk.ScoringPolicy { return risk.ScoringPolicy{} }}
	rec := serveRisk(t, http.MethodPut, "/admin/v1/risk/policy", `{"enabled":true}`, source)
	require.Equal(t, http.StatusBadRequest, rec.Code)
	require.Contains(t, rec.Body.String(), "RISK_READONLY")
}

// TestRiskPolicy_BadBody 空体 / 非法 JSON → 400。
func TestRiskPolicy_BadBody(t *testing.T) {
	source := &RiskPolicySource{
		Get:    func() risk.ScoringPolicy { return risk.ScoringPolicy{} },
		Update: func(risk.ScoringPolicy) error { return nil },
	}

	rec := serveRisk(t, http.MethodPut, "/admin/v1/risk/policy", "", source)
	require.Equal(t, http.StatusBadRequest, rec.Code)

	rec = serveRisk(t, http.MethodPut, "/admin/v1/risk/policy", "{not json", source)
	require.Equal(t, http.StatusBadRequest, rec.Code)
}

// TestRiskPolicy_NilSource 未注入 source 时不挂路由（404）。
func TestRiskPolicy_NilSource(t *testing.T) {
	rec := serveRisk(t, http.MethodGet, "/admin/v1/risk/policy", "", nil)
	require.Equal(t, http.StatusNotFound, rec.Code)
}
