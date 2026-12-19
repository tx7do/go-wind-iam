package service

import (
	"github.com/go-kratos/kratos/v2/log"

	"go-wind-iam/pkg/task"
)

// periodicTaskEnabled 周期任务开关（authenticator.periodic 段，管理面可停）。
//
// 每次任务执行前现读现判：管理台关掉开关后下一个 tick 起自动空转，无需重启
// （cron 是 asynq 注册期读死的，要改周期才需要重启 core，见 asynq_server.go）。
// store 未装配（单测 / 独立运行）或读取失败时按启用处理（fail-open，宁可多跑一次空转也不静默停摆）。
func periodicTaskEnabled(store *task.PeriodicConfigStore, lh *log.Helper, name string) bool {
	if store == nil {
		return true
	}
	cfg, err := store.Load()
	if err != nil {
		if lh != nil {
			lh.Warnf("periodic config load failed, keep %s enabled: %s", name, err.Error())
		}
		return true
	}
	return cfg.Enabled(name)
}
