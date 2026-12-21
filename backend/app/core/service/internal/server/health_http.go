package server

import (
	"context"
	nethttp "net/http"
	"strconv"
	"time"

	kratoshttp "github.com/go-kratos/kratos/v2/transport/http"
	"github.com/redis/go-redis/v9"

	"github.com/tx7do/go-crud/entgo"

	"go-wind-iam/app/core/service/internal/data/ent"
	"go-wind-iam/pkg/metrics"
)

// 健康端点（/healthz 存活探针、/readyz 就绪探针）与轻量指标端点（/metrics）。
//
// 为什么手动挂：kratos 生成 Handler 一律走 JSON 编码器，探针与 Prometheus
// 文本格式需要裸响应；且这两个端点必须能匿名访问（探针不带平台 JWT），
// 故挂进手写路由（与 export_http.go / SCIM 路由同款）。
//
// 约定：
//   - /healthz 永远 200（进程活着即可，不依赖任何外部组件）。
//   - /readyz 检查 DB / Redis，任一失败返回 503 并列出失败项（K8s readiness 用）。
//   - /metrics 输出 Prometheus 文本格式的最小指标集（存活/就绪/运行时长/构建信息），
//     不引入 prometheus 客户端库，避免为几个指标拉一整棵依赖树。

// HealthChecker 由 app 装配层注入：探针需要检查的真实依赖。
type HealthChecker struct {
	// DB / Redis 为 nil 表示该依赖未配置，检查时跳过（不算失败）。
	DB    func(context.Context) error
	Redis func(context.Context) error
	// StartAt 进程启动时间（用于 /metrics 的 uptime 指标）。
	StartAt time.Time
	// Hooks 事件钩子运行指标（nil 表示未启用钩子）。
	Hooks func() HookMetrics
}

// HookMetrics 事件钩子指标（与 pkg/hook.Metrics 同形，避免 server 依赖 hook 包）。
type HookMetrics struct {
	Actions    int
	Dispatched int64
	Succeeded  int64
	Failed     int64
}

// NewHealthChecker 从启动期已建立的基础设施构造探针。
func NewHealthChecker(entClient *entgo.EntClient[*ent.Client], redisClient *redis.Client) *HealthChecker {
	checker := &HealthChecker{StartAt: time.Now()}
	if entClient != nil {
		if db := entClient.DB(); db != nil {
			checker.DB = func(c context.Context) error {
				cctx, cancel := context.WithTimeout(c, 2*time.Second)
				defer cancel()
				return db.PingContext(cctx)
			}
		}
	}
	if redisClient != nil {
		checker.Redis = func(c context.Context) error {
			cctx, cancel := context.WithTimeout(c, 2*time.Second)
			defer cancel()
			return redisClient.Ping(cctx).Err()
		}
	}
	return checker
}

// RegisterHealthRoutes 挂载 /healthz、/readyz、/metrics 三个手写路由。
func RegisterHealthRoutes(srv *kratoshttp.Server, checker *HealthChecker) {
	if srv == nil || checker == nil {
		return
	}

	r := srv.Route("/")

	// ── 存活探针：进程活着就 200 ──
	r.GET("healthz", func(ctx kratoshttp.Context) error {
		return ctx.JSON(nethttp.StatusOK, map[string]any{
			"status": "ok",
			"time":   time.Now().Format(time.RFC3339),
		})
	})

	// ── 就绪探针：DB / Redis 都通才 200 ──
	r.GET("readyz", func(ctx kratoshttp.Context) error {
		start := time.Now()
		failures := map[string]string{}
		check := func(name string, fn func(context.Context) error) {
			if fn == nil {
				return
			}
			if err := fn(ctx); err != nil {
				failures[name] = err.Error()
			}
		}
		check("database", checker.DB)
		check("redis", checker.Redis)

		status := "ok"
		code := nethttp.StatusOK
		if len(failures) > 0 {
			status = "degraded"
			code = nethttp.StatusServiceUnavailable
		}
		return ctx.JSON(code, map[string]any{
			"status":     status,
			"failures":   failures,
			"durationMs": time.Since(start).Milliseconds(),
		})
	})

	// ── 轻量指标：Prometheus 文本格式 ──
	r.GET("metrics", func(ctx kratoshttp.Context) error {
		ready := 1.0
		if checker.DB != nil {
			if err := checker.DB(ctx); err != nil {
				ready = 0
			}
		}
		if checker.Redis != nil {
			if err := checker.Redis(ctx); err != nil {
				ready = 0
			}
		}
		uptime := time.Since(checker.StartAt).Seconds()

		hookMetrics := ""
		if checker.Hooks != nil {
			hm := checker.Hooks()
			hookMetrics = "# HELP iam_hook_actions 已注册的钩子动作数。\n" +
				"# TYPE iam_hook_actions gauge\n" +
				"iam_hook_actions " + strconv.Itoa(hm.Actions) + "\n" +
				"# HELP iam_hook_events_dispatched 已派发的事件数。\n" +
				"# TYPE iam_hook_events_dispatched counter\n" +
				"iam_hook_events_dispatched " + strconv.FormatInt(hm.Dispatched, 10) + "\n" +
				"# HELP iam_hook_action_succeeded 钩子动作成功数。\n" +
				"# TYPE iam_hook_action_succeeded counter\n" +
				"iam_hook_action_succeeded " + strconv.FormatInt(hm.Succeeded, 10) + "\n" +
				"# HELP iam_hook_action_failed 钩子动作失败数。\n" +
				"# TYPE iam_hook_action_failed counter\n" +
				"iam_hook_action_failed " + strconv.FormatInt(hm.Failed, 10) + "\n"
		}

		body := "# HELP iam_up 服务是否存活（1=是）。\n" +
			"# TYPE iam_up gauge\n" +
			"iam_up 1\n" +
			"# HELP iam_ready 依赖组件是否全部就绪（1=是）。\n" +
			"# TYPE iam_ready gauge\n" +
			"iam_ready " + strconv.FormatFloat(ready, 'f', -1, 64) + "\n" +
			"# HELP iam_uptime_seconds 进程运行时长（秒）。\n" +
			"# TYPE iam_uptime_seconds gauge\n" +
			"iam_uptime_seconds " + strconv.FormatFloat(uptime, 'f', 1, 64) + "\n" +
			"# HELP iam_build_info 构建信息（值为 1）。\n" +
			"# TYPE iam_build_info gauge\n" +
			"iam_build_info 1\n" +
			hookMetrics +
			// 业务指标（登录尝试/耗时、OIDC 令牌签发/吊销）：pkg/metrics 注册表
			metrics.RenderText()

		rw := ctx.Response()
		if rw == nil {
			return ctx.Result(nethttp.StatusInternalServerError, "response writer not available")
		}
		rw.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		rw.WriteHeader(nethttp.StatusOK)
		_, err := rw.Write([]byte(body))
		return err
	})
}
