package server

import (
	"github.com/go-kratos/kratos/v2/log"

	"github.com/tx7do/kratos-bootstrap/bootstrap"
	"github.com/tx7do/kratos-transport/transport/asynq"

	"go-wind-iam/app/core/service/internal/service"

	appViewer "go-wind-iam/pkg/entgo/viewer"
	"go-wind-iam/pkg/task"
)

// NewAsynqServer creates a new asynq server.
func NewAsynqServer(
	ctx *bootstrap.Context,
	taskService *service.TaskService,
	notificationService *service.NotificationService,
	dynamicGroupService *service.DynamicGroupService,
	privilegeElevationService *service.PrivilegeElevationService,
	directorySyncService *service.DirectorySyncService,
) *asynq.Server {
	cfg := ctx.GetConfig()

	if cfg == nil || cfg.Server == nil || cfg.Server.Asynq == nil {
		return nil
	}

	srv := asynq.NewServer(
		asynq.WithCodec(cfg.Server.Asynq.GetCodec()),
		asynq.WithRedisURI(cfg.Server.Asynq.GetUri()),
		asynq.WithLocation(cfg.Server.Asynq.GetLocation()),
		asynq.WithGracefullyShutdown(cfg.Server.Asynq.GetEnableGracefullyShutdown()),
		asynq.WithShutdownTimeout(cfg.Server.Asynq.GetShutdownTimeout().AsDuration()),
	)

	taskService.RegisterTaskScheduler(srv)

	var err error

	// 注册任务
	if err = asynq.RegisterSubscriber(srv, task.BackupTaskType, taskService.AsyncBackup); err != nil {
		log.Error(err)
	}

	// 通知异步派发：入队能力 + handler（台账状态把关幂等）
	notificationService.RegisterTaskEnqueuer(taskService)
	if err := asynq.RegisterSubscriberWithCtx(srv, task.NotificationDispatchTaskType, notificationService.AsyncNotificationDispatch); err != nil {
		log.Error(err)
	}
	if err := asynq.RegisterSubscriber(srv, task.NotificationDeliverySweepTaskType, notificationService.AsyncDeliverySweep); err != nil {
		log.Error(err)
	}
	if _, err = srv.NewPeriodicTask(task.NotificationDeliverySweepCronSpec, task.NotificationDeliverySweepTaskType, &task.NotificationDeliverySweepTaskData{}); err != nil {
		log.Error(err)
	}

	// ── P18 差异化能力的周期任务 ──
	// 动态组全量重算（每 10 分钟）：规则改了 / 时间窗口变了也能自动收敛成员。
	if err = asynq.RegisterSubscriber(srv, task.DynamicGroupReconcileTaskType, dynamicGroupService.AsyncReconcileAll); err != nil {
		log.Error(err)
	}
	if _, err = srv.NewPeriodicTask(task.DynamicGroupReconcileCronSpec, task.DynamicGroupReconcileTaskType, &task.DynamicGroupReconcileTaskData{Prune: true}); err != nil {
		log.Error(err)
	}
	// JIT 特权激活到期回收（每 2 分钟）：到期后自动置 EXPIRED 并回收临时角色绑定。
	if err = asynq.RegisterSubscriber(srv, task.PrivilegeElevationExpireTaskType, privilegeElevationService.AsyncExpire); err != nil {
		log.Error(err)
	}
	if _, err = srv.NewPeriodicTask(task.PrivilegeElevationExpireCronSpec, task.PrivilegeElevationExpireTaskType, &task.PrivilegeElevationExpireTaskData{}); err != nil {
		log.Error(err)
	}
	// LDAP / AD 目录周期同步（每小时）：扫全部启用的身份源逐个拉取。
	if err = asynq.RegisterSubscriber(srv, task.DirectorySyncTaskType, directorySyncService.AsyncSyncAll); err != nil {
		log.Error(err)
	}
	if _, err = srv.NewPeriodicTask(task.DirectorySyncCronSpec, task.DirectorySyncTaskType, &task.DirectorySyncTaskData{}); err != nil {
		log.Error(err)
	}

	// 启动所有的任务
	_, _ = taskService.StartAllTask(appViewer.NewSystemViewerContext(ctx.Context()), nil)

	return srv
}
