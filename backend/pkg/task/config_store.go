package task

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"

	"go-wind-iam/pkg/yamlpatch"
)

// 周期任务的配置持久化。
//
// 三个差异化能力的周期任务（动态组重算 / JIT 到期回收 / 目录同步）此前
// cron 写死在代码里、管理页不可见不可停。这里把 cron 与开关落到
// configs/authenticator.yaml 的 authenticator.periodic 段：
//   - cron 在 asynq 启动注册时读取（改 cron 需重启 core，asynq 的周期表
//     注册后不可变，这是 asynq 的约束不是偷懒）；
//   - enabled 由任务 handler 每次执行前读取——管理台关掉开关后，
//     下一个 tick 起任务自动空转，无需重启。
//
// admin 侧经 /admin/v1/periodic-tasks 端点读写同一份文件（与 hook/risk
// 的 ConfigStore 同构，原子写：临时文件 + rename，只动自己的段）。

// PeriodicTaskDef 单个周期任务的静态描述（管理面展示用）。
type PeriodicTaskDef struct {
	// Name 展示名（管理面主键，如 "dynamic_group_reconcile"）。
	Name string
	// Type asynq 任务类型。
	Type string
	// Description 一句话说明（管理面展示）。
	Description string
	// DefaultCron 未配置时的内置 cron。
	DefaultCron string
}

// PeriodicTaskDefs 全部周期任务定义（顺序即管理面展示顺序）。
var PeriodicTaskDefs = []PeriodicTaskDef{
	{
		Name:        "dynamic_group_reconcile",
		Type:        DynamicGroupReconcileTaskType,
		Description: "动态组成员全量重算：按最新规则对账全部启用动态组的成员绑定",
		DefaultCron: DynamicGroupReconcileCronSpec,
	},
	{
		Name:        "privilege_elevation_expire",
		Type:        PrivilegeElevationExpireTaskType,
		Description: "JIT 特权激活到期回收：到期激活置 EXPIRED 并回收临时角色绑定，到期前 15 分钟提醒本人",
		DefaultCron: PrivilegeElevationExpireCronSpec,
	},
	{
		Name:        "directory_sync",
		Type:        DirectorySyncTaskType,
		Description: "LDAP / AD 目录周期同步：逐个拉取全部启用的身份源并对账落库",
		DefaultCron: DirectorySyncCronSpec,
	},
	{
		Name:        "monitor_alert_scan",
		Type:        MonitorAlertScanTaskType,
		Description: "监控告警规则扫描：评估全部启用规则（登录失败/高危风控/活跃会话），越限且过冷却期即发站内信",
		DefaultCron: MonitorAlertScanCronSpec,
	},
}

// PeriodicConfig 周期任务运行配置（对应 authenticator.periodic 段）。
type PeriodicConfig struct {
	DynamicGroupCron       string
	DynamicGroupEnabled    bool
	PrivilegeExpireCron    string
	PrivilegeExpireEnabled bool
	DirectorySyncCron      string
	DirectorySyncEnabled   bool
	MonitorAlertScanCron   string
	MonitorAlertScanEnabled bool
}

// DefaultPeriodicConfig 默认配置：全部启用，用内置 cron。
func DefaultPeriodicConfig() PeriodicConfig {
	return PeriodicConfig{
		DynamicGroupCron:        DynamicGroupReconcileCronSpec,
		DynamicGroupEnabled:     true,
		PrivilegeExpireCron:     PrivilegeElevationExpireCronSpec,
		PrivilegeExpireEnabled:  true,
		DirectorySyncCron:       DirectorySyncCronSpec,
		DirectorySyncEnabled:    true,
		MonitorAlertScanCron:    MonitorAlertScanCronSpec,
		MonitorAlertScanEnabled: true,
	}
}

// Enabled 按任务名返回开关（未知任务恒 false）。
func (c PeriodicConfig) Enabled(name string) bool {
	switch name {
	case "dynamic_group_reconcile":
		return c.DynamicGroupEnabled
	case "privilege_elevation_expire":
		return c.PrivilegeExpireEnabled
	case "directory_sync":
		return c.DirectorySyncEnabled
	case "monitor_alert_scan":
		return c.MonitorAlertScanEnabled
	default:
		return false
	}
}

// Cron 按任务名返回 cron（未知任务返回空串）。
func (c PeriodicConfig) Cron(name string) string {
	switch name {
	case "dynamic_group_reconcile":
		return c.DynamicGroupCron
	case "privilege_elevation_expire":
		return c.PrivilegeExpireCron
	case "directory_sync":
		return c.DirectorySyncCron
	case "monitor_alert_scan":
		return c.MonitorAlertScanCron
	default:
		return ""
	}
}

// PeriodicConfigStore 周期任务配置的文件读写（只动 authenticator.periodic 段）。
type PeriodicConfigStore struct {
	mu   sync.Mutex
	path string // authenticator.yaml 绝对路径
}

// NewPeriodicConfigStore 创建周期任务配置存储器。path 为空时退化为内存默认值（不落盘）。
func NewPeriodicConfigStore(path string) *PeriodicConfigStore {
	return &PeriodicConfigStore{path: strings.TrimSpace(path)}
}

// Path 配置文件路径。
func (s *PeriodicConfigStore) Path() string {
	if s == nil {
		return ""
	}
	return s.path
}

// Load 从配置文件读取周期任务配置。
// 文件不存在 / 无 periodic 段返回默认配置（全部启用 + 内置 cron），不报错；
// 单个 cron 缺失时该项回退内置值。
func (s *PeriodicConfigStore) Load() (PeriodicConfig, error) {
	cfg := DefaultPeriodicConfig()
	if s == nil || s.path == "" {
		return cfg, nil
	}

	raw, err := os.ReadFile(s.path)
	if err != nil {
		if os.IsNotExist(err) {
			return cfg, nil
		}
		return cfg, fmt.Errorf("task: read config file failed: %w", err)
	}

	var doc map[string]any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return cfg, fmt.Errorf("task: parse config file failed: %w", err)
	}
	root, ok := doc["authenticator"].(map[string]any)
	if !ok {
		return cfg, nil
	}
	p, ok := root["periodic"].(map[string]any)
	if !ok {
		return cfg, nil
	}

	if v, ok := p["dynamic_group_cron"].(string); ok && v != "" {
		cfg.DynamicGroupCron = v
	}
	if v, ok := p["dynamic_group_enabled"].(bool); ok {
		cfg.DynamicGroupEnabled = v
	}
	if v, ok := p["privilege_expire_cron"].(string); ok && v != "" {
		cfg.PrivilegeExpireCron = v
	}
	if v, ok := p["privilege_expire_enabled"].(bool); ok {
		cfg.PrivilegeExpireEnabled = v
	}
	if v, ok := p["directory_sync_cron"].(string); ok && v != "" {
		cfg.DirectorySyncCron = v
	}
	if v, ok := p["directory_sync_enabled"].(bool); ok {
		cfg.DirectorySyncEnabled = v
	}
	if v, ok := p["monitor_alert_scan_cron"].(string); ok && v != "" {
		cfg.MonitorAlertScanCron = v
	}
	if v, ok := p["monitor_alert_scan_enabled"].(bool); ok {
		cfg.MonitorAlertScanEnabled = v
	}
	return cfg, nil
}

// Save 把周期任务配置写回配置文件（保留其它配置项，原子写）。
func (s *PeriodicConfigStore) Save(c PeriodicConfig) error {
	if s == nil || s.path == "" {
		return nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	raw, err := os.ReadFile(s.path)
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("task: read config file failed: %w", err)
	}

	// 保注释写入：只替换 authenticator.periodic 段节点，文档注释原样保留
	out, err := yamlpatch.SetSection(raw, "periodic", map[string]any{
		"dynamic_group_cron":        c.DynamicGroupCron,
		"dynamic_group_enabled":     c.DynamicGroupEnabled,
		"privilege_expire_cron":     c.PrivilegeExpireCron,
		"privilege_expire_enabled":  c.PrivilegeExpireEnabled,
		"directory_sync_cron":       c.DirectorySyncCron,
		"directory_sync_enabled":    c.DirectorySyncEnabled,
		"monitor_alert_scan_cron":   c.MonitorAlertScanCron,
		"monitor_alert_scan_enabled": c.MonitorAlertScanEnabled,
	})
	if err != nil {
		return fmt.Errorf("task: %s", err.Error())
	}

	// 原子写：临时文件 + rename。
	dir := filepath.Dir(s.path)
	tmp, err := os.CreateTemp(dir, ".authenticator-*.yaml")
	if err != nil {
		return fmt.Errorf("task: create temp config failed: %w", err)
	}
	tmpName := tmp.Name()
	if _, err = tmp.Write(out); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return fmt.Errorf("task: write temp config failed: %w", err)
	}
	if err = tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("task: close temp config failed: %w", err)
	}
	if err = os.Rename(tmpName, s.path); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("task: replace config file failed: %w", err)
	}
	return nil
}

// ValidatePeriodicConfig 校验周期任务配置（cron 必须是 5 段式且非空）。
func ValidatePeriodicConfig(c PeriodicConfig) error {
	for _, def := range PeriodicTaskDefs {
		cron := c.Cron(def.Name)
		if strings.TrimSpace(cron) == "" {
			return fmt.Errorf("task: %s cron is required", def.Name)
		}
		if fields := strings.Fields(cron); len(fields) != 5 {
			return fmt.Errorf("task: %s cron must have 5 fields, got %d", def.Name, len(fields))
		}
	}
	return nil
}
