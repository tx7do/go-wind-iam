package server

import (
	"context"
	"encoding/json"
	"io"

	kratoserrors "github.com/go-kratos/kratos/v2/errors"
	"github.com/go-kratos/kratos/v2/transport/http"
	kratoshttp "github.com/go-kratos/kratos/v2/transport/http"

	"go-wind-iam/pkg/risk"
)

// 风控策略管理端点（管理面）。
//
// 为什么手动挂：风控策略不是业务表数据，而是 configs/authenticator.yaml 的
// risk 段（由 pkg/risk 的评分型评估器消费），这里直接读写该段并热更新。
//
//	GET  /admin/v1/risk/policy  当前策略
//	PUT  /admin/v1/risk/policy  更新策略（落盘 + 热更新）
//
// 契约以管理台 api/composables/risk.ts 为准。鉴权/审计照走中间件链。

const (
	// OperationRiskServiceGetPolicy 读取风控策略。
	OperationRiskServiceGetPolicy = "admin.service.v1.RiskService/GetRiskPolicy"
	// OperationRiskServiceUpdatePolicy 更新风控策略。
	OperationRiskServiceUpdatePolicy = "admin.service.v1.RiskService/UpdateRiskPolicy"
)

// RiskPolicySource 风控策略读写接缝（由 wiring 注入）。
type RiskPolicySource struct {
	// Get 返回当前策略。
	Get func() risk.ScoringPolicy
	// Update 校验 + 落盘 + 热更新。
	Update func(risk.ScoringPolicy) error
	// Editable 是否允许修改（未注入 Update 时为只读）。
	Editable bool
}

// riskPolicyPayload 风控策略的 JSON 传输结构（与 yaml / 前端字段对齐）。
type riskPolicyPayload struct {
	Enabled          bool `json:"enabled"`
	ThresholdMFA     int  `json:"threshold_mfa"`
	ThresholdDeny    int  `json:"threshold_deny"`
	FailWeight       int  `json:"fail_weight"`
	FailCap          int  `json:"fail_cap"`
	DistinctIPWeight int  `json:"distinct_ip_weight"`
	NewDeviceWeight  int  `json:"new_device_weight"`
	NewIPWeight      int  `json:"new_ip_weight"`
	// ObserveOnly 仅观察模式：判定照常记审计与告警，但 MFA/Deny 降级为放行。
	ObserveOnly bool `json:"observe_only"`
	// TenantOverrides 按租户例外（key = 租户ID 十进制串）。
	TenantOverrides map[string]risk.TenantRiskOverride `json:"tenant_overrides,omitempty"`
}

func riskPolicyToPayload(p risk.ScoringPolicy) riskPolicyPayload {
	return riskPolicyPayload{
		Enabled:          p.Enabled,
		ThresholdMFA:     p.ThresholdMFA,
		ThresholdDeny:    p.ThresholdDeny,
		FailWeight:       p.FailWeight,
		FailCap:          p.FailCap,
		DistinctIPWeight: p.DistinctIPWeight,
		NewDeviceWeight:  p.NewDeviceWeight,
		NewIPWeight:      p.NewIPWeight,
		ObserveOnly:      p.ObserveOnly,
		TenantOverrides:  p.TenantOverrides,
	}
}

func (p riskPolicyPayload) toPolicy() risk.ScoringPolicy {
	return risk.ScoringPolicy{
		Enabled:          p.Enabled,
		ThresholdMFA:     p.ThresholdMFA,
		ThresholdDeny:    p.ThresholdDeny,
		FailWeight:       p.FailWeight,
		FailCap:          p.FailCap,
		DistinctIPWeight: p.DistinctIPWeight,
		NewDeviceWeight:  p.NewDeviceWeight,
		NewIPWeight:      p.NewIPWeight,
		ObserveOnly:      p.ObserveOnly,
		TenantOverrides:  p.TenantOverrides,
	}
}

// RegisterRiskRoutes 挂载风控策略管理端点。
func RegisterRiskRoutes(srv *http.Server, source *RiskPolicySource) {
	if srv == nil || source == nil {
		return
	}

	r := srv.Route("/")

	r.GET("admin/v1/risk/policy", func(ctx http.Context) error {
		http.SetOperation(ctx, OperationRiskServiceGetPolicy)
		h := ctx.Middleware(func(_ context.Context, _ interface{}) (interface{}, error) {
			var policy risk.ScoringPolicy
			if source.Get != nil {
				policy = source.Get()
			}
			return map[string]any{
				"policy":   riskPolicyToPayload(policy),
				"editable": source.Update != nil,
			}, nil
		})
		out, err := h(ctx, nil)
		if err != nil {
			return err
		}
		return ctx.Result(200, out)
	})

	r.PUT("admin/v1/risk/policy", func(ctx http.Context) error {
		http.SetOperation(ctx, OperationRiskServiceUpdatePolicy)
		h := ctx.Middleware(func(_ context.Context, req interface{}) (interface{}, error) {
			payload, ok := req.(riskPolicyPayload)
			if !ok {
				return nil, kratoserrors.BadRequest("RISK_INVALID_POLICY", "invalid risk policy")
			}
			if source.Update == nil {
				return nil, kratoserrors.BadRequest("RISK_READONLY", "risk policy is read-only")
			}
			policy := payload.toPolicy()
			if err := source.Update(policy); err != nil {
				return nil, kratoserrors.BadRequest("RISK_POLICY_ERROR", err.Error())
			}
			return map[string]any{"policy": riskPolicyToPayload(policy)}, nil
		})

		var body riskPolicyPayload
		if err := decodeRiskBody(ctx, &body); err != nil {
			return err
		}
		out, err := h(ctx, body)
		if err != nil {
			return err
		}
		return ctx.Result(200, out)
	})
}

// decodeRiskBody 读取并解码请求体 JSON。
func decodeRiskBody(ctx http.Context, out any) error {
	raw, err := io.ReadAll(ctx.Request().Body)
	if err != nil {
		return kratoserrors.BadRequest("RISK_INVALID_BODY", "read request body failed")
	}
	if len(raw) == 0 {
		return kratoserrors.BadRequest("RISK_INVALID_BODY", "empty request body")
	}
	if err = json.Unmarshal(raw, out); err != nil {
		return kratoserrors.BadRequest("RISK_INVALID_BODY", "decode request body failed")
	}
	return nil
}

var _ = kratoshttp.NewServer
