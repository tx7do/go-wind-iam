package task

// P18 差异化能力配套的周期任务（asynq 常驻周期任务，不写入 sys_tasks 表）。
//
// 三个能力此前都需要「手动调接口」才能收敛：
//   - 动态组：规则命中 / 失配只在用户属性变更（ReconcileUser）或管理员手动
//     Reconcile 时重算；规则本身改了、时间窗口变了，成员要等下一次手动触发。
//   - JIT 特权激活：Expire 只在手动调接口时触发，到期后临时角色绑定仍留在
//     用户身上（令牌里的角色要等下一次登录才刷新）。
//   - LDAP / AD 目录同步：只有管理页点「同步」才拉一次，没有周期同步。
//
// 这里统一注册成 asynq 周期任务，由 asynq_server.go 启动时挂上。

const (
	// DynamicGroupReconcileTaskType 动态组全量重算任务类型。
	// handler 为 DynamicGroupService.AsyncReconcileAll。
	DynamicGroupReconcileTaskType = "permission_dynamic_group_reconcile"
	// DynamicGroupReconcileCronSpec 每 10 分钟全量重算一次。
	DynamicGroupReconcileCronSpec = "*/10 * * * *"

	// PrivilegeElevationExpireTaskType JIT 特权激活到期回收任务类型。
	// handler 为 PrivilegeElevationService.AsyncExpire。
	PrivilegeElevationExpireTaskType = "permission_privilege_elevation_expire"
	// PrivilegeElevationExpireCronSpec 每 2 分钟扫描一次到期激活。
	PrivilegeElevationExpireCronSpec = "*/2 * * * *"

	// DirectorySyncTaskType LDAP / AD 目录周期同步任务类型。
	// handler 为 DirectorySyncService.AsyncSyncAll。
	DirectorySyncTaskType = "identity_directory_sync"
	// DirectorySyncCronSpec 每小时同步一次全部启用目录的身份源。
	DirectorySyncCronSpec = "0 * * * *"

	// MonitorAlertScanTaskType 监控告警规则扫描任务类型。
	// handler 为 MonitorAlertService.AsyncScan。
	MonitorAlertScanTaskType = "monitor_alert_scan"
	// MonitorAlertScanCronSpec 每 5 分钟评估一次全部启用规则。
	MonitorAlertScanCronSpec = "*/5 * * * *"
)

// DynamicGroupReconcileTaskData 动态组重算任务载荷。
// Prune=true 表示按最新规则重算时同时回收「不再命中规则」的成员绑定。
type DynamicGroupReconcileTaskData struct {
	Prune bool `json:"prune"`
}

// PrivilegeElevationExpireTaskData 到期回收任务载荷（当前无参数）。
type PrivilegeElevationExpireTaskData struct{}

// DirectorySyncTaskData 目录同步任务载荷（当前无参数：扫全部启用身份源）。
type DirectorySyncTaskData struct{}

// MonitorAlertScanTaskData 监控告警扫描任务载荷（当前无参数：评估全部启用规则）。
type MonitorAlertScanTaskData struct{}
