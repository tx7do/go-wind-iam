package server

import (
	"context"
	"encoding/json"
	"io"
	"strconv"
	"time"

	kratoserrors "github.com/go-kratos/kratos/v2/errors"
	"github.com/go-kratos/kratos/v2/transport/http"
	kratoshttp "github.com/go-kratos/kratos/v2/transport/http"

	"go-wind-iam/pkg/hook"
)

// Hook 可观测性端点（管理面）。
//
// 为什么手动挂：钩子注册表在 core-service 进程里，管理面只读快照。
// 这里复用 admin BFF 自己的注册表实例（由 wiring 注入）输出：
//   - GET /admin/v1/hooks         钩子清单 + 全局开关 + 指标汇总
//   - GET /admin/v1/hooks/stats   按动作的执行统计（成功/失败/最近错误）
//   - GET /admin/v1/hooks/history 最近的事件派发记录（最新在前）
//
// 契约以管理台 api/composables/hook.ts 为准。鉴权/审计照走中间件链。

const (
	// OperationHookServiceList 钩子清单。
	OperationHookServiceList = "admin.service.v1.HookService/ListHooks"
	// OperationHookServiceStats 按动作统计。
	OperationHookServiceStats = "admin.service.v1.HookService/HookStats"
	// OperationHookServiceHistory 派发历史。
	OperationHookServiceHistory = "admin.service.v1.HookService/HookHistory"
	// OperationHookServiceConfigs 钩子配置列表。
	OperationHookServiceConfigs = "admin.service.v1.HookService/ListHookConfigs"
	// OperationHookServiceConfigsCreate 新增钩子配置。
	OperationHookServiceConfigsCreate = "admin.service.v1.HookService/CreateHookConfig"
	// OperationHookServiceConfigsUpdate 更新钩子配置。
	OperationHookServiceConfigsUpdate = "admin.service.v1.HookService/UpdateHookConfig"
	// OperationHookServiceConfigsDelete 删除钩子配置。
	OperationHookServiceConfigsDelete = "admin.service.v1.HookService/DeleteHookConfig"
	// OperationHookServiceToggle 全局开关。
	OperationHookServiceToggle = "admin.service.v1.HookService/ToggleHooks"
)

// HookSource 提供钩子运行时的只读快照（由 wiring 注入）。
type HookSource struct {
	// Metrics 全局指标快照。
	Metrics func() hook.Metrics
	// Actions 已注册动作名列表。
	Actions func() []string
	// Stats 按动作的统计。
	Stats func() []hook.ActionStats
	// History 最近派发记录（limit<=0 表示全部；进程内环形缓冲,重启即清空）。
	History func(limit int) []hook.DeliveryRecord
	// Deliveries 持久化派发记录查询（sys_hook_deliveries,时间倒序分页;
	// 可选;为 nil 时端点返回空列表）。
	Deliveries func(ctx context.Context, eventType string, page, pageSize int32) (total int64, items []map[string]any, err error)
	// Enabled 全局开关状态。
	Enabled func() bool

	// ── 钩子配置（可选；为 nil 表示该实例不支持配置 CRUD）──
	// Configs 当前钩子配置列表。
	Configs func() []hook.HookConfig
	// CreateConfig 新增一条钩子配置。
	CreateConfig func(hook.HookConfig) error
	// UpdateConfig 按动作名更新一条钩子配置。
	UpdateConfig func(name string, cfg hook.HookConfig) error
	// DeleteConfig 按动作名删除一条钩子配置。
	DeleteConfig func(name string) error
	// SetEnabled 设置全局开关（false 表示临时停用全部钩子）。
	SetEnabled func(bool)
	// Reload 让内存注册表与配置保持一致（管理面改完配置后调用）。
	Reload func() error
}

// NewHookSourceFromHandler 从钩子分发器构造快照源。
func NewHookSourceFromHandler(h *hook.Handler) *HookSource {
	if h == nil {
		return &HookSource{}
	}
	return &HookSource{
		SetEnabled: func(enabled bool) { h.SetEnabled(enabled) },
		Metrics:    func() hook.Metrics { return h.Metrics() },
		Actions: func() []string {
			if reg := h.Registry(); reg != nil {
				return reg.Actions()
			}
			return nil
		},
		Stats: func() []hook.ActionStats {
			if reg := h.Registry(); reg != nil {
				return reg.ActionStats()
			}
			return nil
		},
		History: func(limit int) []hook.DeliveryRecord { return h.History(limit) },
		Enabled: func() bool {
			if reg := h.Registry(); reg != nil {
				return reg.Enabled()
			}
			return false
		},
	}
}

// RegisterHookRoutes 挂载钩子可观测性端点。
func RegisterHookRoutes(srv *http.Server, source *HookSource) {
	if srv == nil || source == nil {
		return
	}

	// 运行时全局开关：HookSource.SetEnabled 优先（配置管理器/测试可替换），
	// 否则回落到 Handler.SetEnabled（由 NewHookSourceFromHandler 注入）。
	setEnabled := source.SetEnabled

	r := srv.Route("/")

	// ── 钩子清单 + 指标汇总 ──
	r.GET("admin/v1/hooks", func(ctx http.Context) error {
		http.SetOperation(ctx, OperationHookServiceList)
		h := ctx.Middleware(func(c context.Context, _ interface{}) (interface{}, error) {
			actions := source.Actions
			if actions == nil {
				actions = func() []string { return nil }
			}
			stats := source.Stats
			if stats == nil {
				stats = func() []hook.ActionStats { return nil }
			}
			metrics := source.Metrics
			if metrics == nil {
				metrics = func() hook.Metrics { return hook.Metrics{} }
			}
			enabled := source.Enabled
			if enabled == nil {
				enabled = func() bool { return false }
			}
			return map[string]any{
				"enabled": enabled(),
				"actions": actions(),
				"metrics": metrics(),
				"stats":   stats(),
			}, nil
		})
		out, err := h(ctx, nil)
		if err != nil {
			return err
		}
		return ctx.Result(200, out)
	})

	// ── 按动作统计 ──
	r.GET("admin/v1/hooks/stats", func(ctx http.Context) error {
		http.SetOperation(ctx, OperationHookServiceStats)
		h := ctx.Middleware(func(c context.Context, _ interface{}) (interface{}, error) {
			stats := source.Stats
			if stats == nil {
				return []hook.ActionStats{}, nil
			}
			return stats(), nil
		})
		out, err := h(ctx, nil)
		if err != nil {
			return err
		}
		return ctx.Result(200, out)
	})

	// ── 派发历史 ──
	r.GET("admin/v1/hooks/history", func(ctx http.Context) error {
		http.SetOperation(ctx, OperationHookServiceHistory)
		limit := 20
		if v := ctx.Query().Get("limit"); v != "" {
			if n, err := strconv.Atoi(v); err == nil && n > 0 {
				limit = n
			}
		}
		h := ctx.Middleware(func(c context.Context, _ interface{}) (interface{}, error) {
			history := source.History
			if history == nil {
				return []hook.DeliveryRecord{}, nil
			}
			return history(limit), nil
		})
		out, err := h(ctx, nil)
		if err != nil {
			return err
		}
		return ctx.Result(200, map[string]any{
			"items":      out,
			"limit":      limit,
			"fetched_at": time.Now().Format(time.RFC3339),
		})
	})

	// 持久化派发记录（跨重启的事实,按事件类型过滤 + 分页）。
	r.GET("admin/v1/hooks/deliveries", func(ctx http.Context) error {
		http.SetOperation(ctx, OperationHookServiceHistory)
		eventType := ctx.Query().Get("eventType")
		page, pageSize := int32(1), int32(20)
		if v := ctx.Query().Get("page"); v != "" {
			if n, err := strconv.Atoi(v); err == nil && n > 0 {
				page = int32(n)
			}
		}
		if v := ctx.Query().Get("pageSize"); v != "" {
			if n, err := strconv.Atoi(v); err == nil && n > 0 {
				pageSize = int32(n)
			}
		}

		h := ctx.Middleware(func(c context.Context, _ interface{}) (interface{}, error) {
			if source.Deliveries == nil {
				return map[string]any{"total": 0, "items": []map[string]any{}}, nil
			}
			total, items, err := source.Deliveries(c, eventType, page, pageSize)
			if err != nil {
				return nil, err
			}
			return map[string]any{"total": total, "items": items}, nil
		})
		out, err := h(ctx, nil)
		if err != nil {
			return err
		}
		return ctx.Result(200, out)
	})

	registerHookConfigRoutes(r, source, setEnabled)
}

// registerHookConfigRoutes 挂载钩子配置的增删改与全局开关端点。
//
//	GET    /admin/v1/hooks/configs        配置列表
//	POST   /admin/v1/hooks/configs        新增一条
//	PUT    /admin/v1/hooks/configs/{name} 更新一条
//	DELETE /admin/v1/hooks/configs/{name} 删除一条
//	POST   /admin/v1/hooks/toggle         全局开关（body: {"enabled":true|false}）
func registerHookConfigRoutes(r *kratoshttp.Router, source *HookSource, setEnabled func(bool)) {
	if source == nil {
		return
	}

	r.GET("admin/v1/hooks/configs", func(ctx http.Context) error {
		http.SetOperation(ctx, OperationHookServiceConfigs)
		h := ctx.Middleware(func(_ context.Context, _ interface{}) (interface{}, error) {
			if source.Configs == nil {
				return map[string]any{"items": []hook.HookConfig{}, "editable": false}, nil
			}
			items := source.Configs()
			if items == nil {
				items = []hook.HookConfig{}
			}
			return map[string]any{"items": items, "editable": source.CreateConfig != nil}, nil
		})
		out, err := h(ctx, nil)
		if err != nil {
			return err
		}
		return ctx.Result(200, out)
	})

	r.POST("admin/v1/hooks/configs", func(ctx http.Context) error {
		http.SetOperation(ctx, OperationHookServiceConfigsCreate)
		h := ctx.Middleware(func(_ context.Context, req interface{}) (interface{}, error) {
			cfg, ok := req.(hook.HookConfig)
			if !ok {
				return nil, kratoserrors.BadRequest("HOOK_INVALID_CONFIG", "invalid hook config")
			}
			if source.CreateConfig == nil {
				return nil, kratoserrors.BadRequest("HOOK_READONLY", "hook config is read-only")
			}
			if err := source.CreateConfig(cfg); err != nil {
				return nil, kratoserrors.BadRequest("HOOK_CONFIG_ERROR", err.Error())
			}
			if source.Reload != nil {
				if err := source.Reload(); err != nil {
					return nil, kratoserrors.BadRequest("HOOK_RELOAD_ERROR", err.Error())
				}
			}
			return map[string]any{"config": cfg}, nil
		})
		var body hook.HookConfig
		if err := decodeHookBody(ctx, &body); err != nil {
			return err
		}
		out, err := h(ctx, body)
		if err != nil {
			return err
		}
		return ctx.Result(200, out)
	})

	r.PUT("admin/v1/hooks/configs/{name}", func(ctx http.Context) error {
		http.SetOperation(ctx, OperationHookServiceConfigsUpdate)
		name := ctx.Vars().Get("name")
		h := ctx.Middleware(func(_ context.Context, req interface{}) (interface{}, error) {
			cfg, ok := req.(hook.HookConfig)
			if !ok {
				return nil, kratoserrors.BadRequest("HOOK_INVALID_CONFIG", "invalid hook config")
			}
			if source.UpdateConfig == nil {
				return nil, kratoserrors.BadRequest("HOOK_READONLY", "hook config is read-only")
			}
			if err := source.UpdateConfig(name, cfg); err != nil {
				return nil, kratoserrors.BadRequest("HOOK_CONFIG_ERROR", err.Error())
			}
			if source.Reload != nil {
				if err := source.Reload(); err != nil {
					return nil, kratoserrors.BadRequest("HOOK_RELOAD_ERROR", err.Error())
				}
			}
			cfg.Name = name
			return map[string]any{"config": cfg}, nil
		})
		var body hook.HookConfig
		if err := decodeHookBody(ctx, &body); err != nil {
			return err
		}
		out, err := h(ctx, body)
		if err != nil {
			return err
		}
		return ctx.Result(200, out)
	})

	r.DELETE("admin/v1/hooks/configs/{name}", func(ctx http.Context) error {
		http.SetOperation(ctx, OperationHookServiceConfigsDelete)
		name := ctx.Vars().Get("name")
		h := ctx.Middleware(func(_ context.Context, _ interface{}) (interface{}, error) {
			if source.DeleteConfig == nil {
				return nil, kratoserrors.BadRequest("HOOK_READONLY", "hook config is read-only")
			}
			if err := source.DeleteConfig(name); err != nil {
				return nil, kratoserrors.BadRequest("HOOK_CONFIG_ERROR", err.Error())
			}
			if source.Reload != nil {
				if err := source.Reload(); err != nil {
					return nil, kratoserrors.BadRequest("HOOK_RELOAD_ERROR", err.Error())
				}
			}
			return map[string]any{"deleted": name}, nil
		})
		out, err := h(ctx, nil)
		if err != nil {
			return err
		}
		return ctx.Result(200, out)
	})

	r.POST("admin/v1/hooks/toggle", func(ctx http.Context) error {
		http.SetOperation(ctx, OperationHookServiceToggle)
		h := ctx.Middleware(func(_ context.Context, req interface{}) (interface{}, error) {
			body, ok := req.(hookToggleRequest)
			if !ok {
				return nil, kratoserrors.BadRequest("HOOK_INVALID_REQUEST", "invalid request")
			}
			if setEnabled == nil {
				return nil, kratoserrors.BadRequest("HOOK_READONLY", "hook runtime is read-only")
			}
			setEnabled(body.Enabled)
			return map[string]any{"enabled": body.Enabled}, nil
		})
		var body hookToggleRequest
		if err := decodeHookBody(ctx, &body); err != nil {
			return err
		}
		out, err := h(ctx, body)
		if err != nil {
			return err
		}
		return ctx.Result(200, out)
	})
}

// hookToggleRequest 全局开关请求体。
type hookToggleRequest struct {
	Enabled bool `json:"enabled"`
}

// decodeHookBody 读取并解码请求体 JSON。
func decodeHookBody(ctx http.Context, out any) error {
	raw, err := io.ReadAll(ctx.Request().Body)
	if err != nil {
		return kratoserrors.BadRequest("HOOK_INVALID_BODY", "read request body failed")
	}
	if len(raw) == 0 {
		return kratoserrors.BadRequest("HOOK_INVALID_BODY", "empty request body")
	}
	if err = json.Unmarshal(raw, out); err != nil {
		return kratoserrors.BadRequest("HOOK_INVALID_BODY", "decode request body failed")
	}
	return nil
}
