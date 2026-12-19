package server

import (
	"context"
	"encoding/json"
	"io"

	kratoserrors "github.com/go-kratos/kratos/v2/errors"
	"github.com/go-kratos/kratos/v2/transport/http"

	"go-wind-iam/pkg/task"
)

// 周期任务管理端点（管理面）。
//
// 为什么手动挂：三个周期任务（动态组重算 / JIT 到期回收 / 目录同步）不是
// 业务表数据，而是 asynq 常驻周期任务，cron / 开关落在 configs/authenticator.yaml
// 的 periodic 段（pkg/task 的 PeriodicConfigStore 消费），这里直接读写该段。
//
//	GET /admin/v1/periodic-tasks                 任务清单（cron / 开关 / 说明）
//	PUT /admin/v1/periodic-tasks/{name}/enabled  停/起单个任务（下一个 tick 生效）
//
// enabled 改动立即生效（handler 每次执行前现读现判）；cron 改动需重启 core
// （asynq 周期表注册后不可变），故只读展示不提供修改。鉴权/审计照走中间件链。

const (
	// OperationPeriodicTaskServiceList 读取周期任务清单。
	OperationPeriodicTaskServiceList = "admin.service.v1.PeriodicTaskService/List"
	// OperationPeriodicTaskServiceSetEnabled 停/起周期任务。
	OperationPeriodicTaskServiceSetEnabled = "admin.service.v1.PeriodicTaskService/SetEnabled"
)

// PeriodicTaskSource 周期任务配置读写接缝（由 wiring 注入）。
type PeriodicTaskSource struct {
	// Load 读当前配置（nil 视为默认全启用）。
	Load func() (task.PeriodicConfig, error)
	// Save 校验 + 落盘（nil 时为只读）。
	Save func(task.PeriodicConfig) error
}

// periodicTaskPayload 周期任务的 JSON 传输结构（与前端字段对齐）。
type periodicTaskPayload struct {
	Name        string `json:"name"`
	Type        string `json:"type"`
	Cron        string `json:"cron"`
	Enabled     bool   `json:"enabled"`
	Description string `json:"description"`
	// CronEditable cron 是否可改：asynq 周期表注册后不可变，恒 false（改 cron 需直接编辑 yaml 后重启 core）。
	CronEditable bool `json:"cron_editable"`
}

// listPeriodicTasks 按静态定义 + 当前配置拼装任务清单（顺序 = PeriodicTaskDefs）。
func listPeriodicTasks(cfg task.PeriodicConfig) []periodicTaskPayload {
	items := make([]periodicTaskPayload, 0, len(task.PeriodicTaskDefs))
	for _, def := range task.PeriodicTaskDefs {
		items = append(items, periodicTaskPayload{
			Name:         def.Name,
			Type:         def.Type,
			Cron:         cfg.Cron(def.Name),
			Enabled:      cfg.Enabled(def.Name),
			Description:  def.Description,
			CronEditable: false,
		})
	}
	return items
}

// RegisterPeriodicTaskRoutes 挂载周期任务管理端点。
func RegisterPeriodicTaskRoutes(srv *http.Server, source *PeriodicTaskSource) {
	if srv == nil || source == nil {
		return
	}

	r := srv.Route("/")

	r.GET("admin/v1/periodic-tasks", func(ctx http.Context) error {
		http.SetOperation(ctx, OperationPeriodicTaskServiceList)
		h := ctx.Middleware(func(_ context.Context, _ interface{}) (interface{}, error) {
			cfg, err := loadPeriodicConfig(source)
			if err != nil {
				return nil, err
			}
			return map[string]any{
				"items":    listPeriodicTasks(cfg),
				"editable": source.Save != nil,
			}, nil
		})
		out, err := h(ctx, nil)
		if err != nil {
			return err
		}
		return ctx.Result(200, out)
	})

	r.PUT("admin/v1/periodic-tasks/{name}/enabled", func(ctx http.Context) error {
		http.SetOperation(ctx, OperationPeriodicTaskServiceSetEnabled)
		name := ctx.Vars().Get("name")

		h := ctx.Middleware(func(_ context.Context, req interface{}) (interface{}, error) {
			payload, ok := req.(periodicEnabledPayload)
			if !ok {
				return nil, kratoserrors.BadRequest("PERIODIC_INVALID_BODY", "invalid request body")
			}
			if source.Save == nil {
				return nil, kratoserrors.BadRequest("PERIODIC_READONLY", "periodic tasks are read-only")
			}

			cfg, err := loadPeriodicConfig(source)
			if err != nil {
				return nil, err
			}
			switch name {
			case "dynamic_group_reconcile":
				cfg.DynamicGroupEnabled = payload.Enabled
			case "privilege_elevation_expire":
				cfg.PrivilegeExpireEnabled = payload.Enabled
			case "directory_sync":
				cfg.DirectorySyncEnabled = payload.Enabled
			default:
				return nil, kratoserrors.NotFound("PERIODIC_NOT_FOUND", "unknown periodic task: "+name)
			}
			if err := task.ValidatePeriodicConfig(cfg); err != nil {
				return nil, kratoserrors.BadRequest("PERIODIC_CONFIG_ERROR", err.Error())
			}
			if err := source.Save(cfg); err != nil {
				return nil, kratoserrors.InternalServer("PERIODIC_SAVE_ERROR", err.Error())
			}
			return map[string]any{"items": listPeriodicTasks(cfg)}, nil
		})

		var body periodicEnabledPayload
		if err := decodePeriodicBody(ctx, &body); err != nil {
			return err
		}
		out, err := h(ctx, body)
		if err != nil {
			return err
		}
		return ctx.Result(200, out)
	})
}

// periodicEnabledPayload 停/起请求体。
type periodicEnabledPayload struct {
	Enabled bool `json:"enabled"`
}

// loadPeriodicConfig 经接缝读配置；接缝未注入 Load 时回退默认（全启用 + 内置 cron）。
func loadPeriodicConfig(source *PeriodicTaskSource) (task.PeriodicConfig, error) {
	if source == nil || source.Load == nil {
		return task.DefaultPeriodicConfig(), nil
	}
	return source.Load()
}

// decodePeriodicBody 读取并解码请求体 JSON。
func decodePeriodicBody(ctx http.Context, out any) error {
	raw, err := io.ReadAll(ctx.Request().Body)
	if err != nil {
		return kratoserrors.BadRequest("PERIODIC_INVALID_BODY", "read request body failed")
	}
	if len(raw) == 0 {
		return kratoserrors.BadRequest("PERIODIC_INVALID_BODY", "empty request body")
	}
	if err = json.Unmarshal(raw, out); err != nil {
		return kratoserrors.BadRequest("PERIODIC_INVALID_BODY", "decode request body failed")
	}
	return nil
}
