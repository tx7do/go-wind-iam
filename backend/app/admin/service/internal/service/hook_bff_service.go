package service

import (
	"context"

	"github.com/go-kratos/kratos/v2/log"
	"github.com/tx7do/kratos-bootstrap/bootstrap"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/timestamppb"

	adminV1 "go-wind-iam/api/gen/go/admin/service/v1"

	"go-wind-iam/pkg/hook"
	"go-wind-iam/pkg/risk"
	"go-wind-iam/pkg/task"
)

// ───────────────────────────────────────────────────────────────────────────
// Hook / RiskPolicy / PeriodicTask 三个管理面 BFF 服务（契约见 i_hook /
// i_risk_policy / i_periodic_task.proto;P20 审计修复:由手写路由改为契约优先,
// 使 openapi → sys_apis → 授权 → TS 客户端全管线生效）。
//
// 事实源不变:
//   - 钩子运行时快照: core 进程内 pkg/hook Handler（经装配回调注入）
//   - 钩子配置 / 风控策略 / 周期任务配置: configs/authenticator.yaml 对应段
//     （经 ConfigStore/ConfigManager 读写 + 热更新）
// ───────────────────────────────────────────────────────────────────────────

// HookSource 钩子运行时快照接缝（由 wiring 注入;admin 不直连 core 内存态）。
type HookSource struct {
	// Metrics 全局指标快照。
	Metrics func() hook.Metrics
	// Actions 已注册动作名列表。
	Actions func() []string
	// Stats 按动作的统计。
	Stats func() []hook.ActionStats
	// History 最近派发记录（limit<=0 表示全部;进程内环形缓冲,重启即清空）。
	History func(limit int) []hook.DeliveryRecord
	// Deliveries 持久化派发记录查询（sys_hook_deliveries,时间倒序分页;
	// 可选;为 nil 时端点返回空列表）。
	Deliveries func(ctx context.Context, eventType string, page, pageSize int32) (int64, []*adminV1.HookDeliveryItem, error)
	// Enabled 全局开关状态。
	Enabled func() bool

	// ── 钩子配置（可选；为 nil 表示该实例不支持配置 CRUD,写操作返回只读错误）──
	Configs      func() []hook.HookConfig
	CreateConfig func(hook.HookConfig) error
	UpdateConfig func(name string, cfg hook.HookConfig) error
	DeleteConfig func(name string) error
	SetEnabled   func(bool)
	// Reload 让内存注册表与配置保持一致（管理面改完配置后调用）。
	Reload func() error
}

// HookService 事件钩子管理 BFF。
type HookService struct {
	adminV1.HookServiceHTTPServer

	log   *log.Helper
	hooks *HookSource
}

func NewHookService(ctx *bootstrap.Context, hooks *HookSource) *HookService {
	return &HookService{
		log:   ctx.NewLoggerHelper("hook/service/admin-service"),
		hooks: hooks,
	}
}

// List 总览（全局开关 + 指标 + 已注册动作）。
func (s *HookService) List(ctx context.Context, _ *emptypb.Empty) (*adminV1.HookOverviewResponse, error) {
	out := &adminV1.HookOverviewResponse{}
	if s.hooks == nil {
		return out, nil
	}
	if s.hooks.Enabled != nil {
		out.Enabled = s.hooks.Enabled()
	}
	if m := s.hooks.Metrics; m != nil {
		mt := m()
		out.Dispatched = mt.Dispatched
		out.Succeeded = mt.Succeeded
		out.Failed = mt.Failed
	}
	if a := s.hooks.Actions; a != nil {
		out.Actions = a()
	}
	if c := s.hooks.Configs; c != nil {
		out.ConfigCount = int32(len(c()))
	}
	out.ConfigEditable = s.hooks.CreateConfig != nil
	return out, nil
}

// Stats 按动作统计。
func (s *HookService) Stats(ctx context.Context, _ *emptypb.Empty) (*adminV1.HookStatsResponse, error) {
	out := &adminV1.HookStatsResponse{}
	if s.hooks == nil || s.hooks.Stats == nil {
		return out, nil
	}
	for _, st := range s.hooks.Stats() {
		item := &adminV1.HookActionStat{
			Action:         st.Action,
			Succeeded:      st.Succeeded,
			Failed:         st.Failed,
			LastError:      st.LastError,
			LastDurationMs: st.LastDurationMS,
		}
		if !st.LastRunAt.IsZero() {
			item.LastRunAt = timestamppb.New(st.LastRunAt)
		}
		out.Items = append(out.Items, item)
	}
	return out, nil
}

// History 最近派发记录（进程内实时快照）。
func (s *HookService) History(ctx context.Context, req *adminV1.GetHookHistoryRequest) (*adminV1.HookHistoryResponse, error) {
	limit := int(req.GetLimit())
	if limit <= 0 {
		limit = 20
	}
	out := &adminV1.HookHistoryResponse{Limit: int32(limit)}
	if s.hooks == nil || s.hooks.History == nil {
		return out, nil
	}
	for _, rec := range s.hooks.History(limit) {
		item := &adminV1.HookHistoryItem{
			EventType: string(rec.EventType),
			TenantId:  rec.TenantID,
			ActorId:   rec.ActorID,
			SubjectId: rec.SubjectID,
		}
		if !rec.OccurredAt.IsZero() {
			item.OccurredAt = timestamppb.New(rec.OccurredAt)
		}
		for _, r := range rec.Results {
			item.Results = append(item.Results, &adminV1.HookActionResult{
				Action:     r.Action,
				Ok:         r.OK,
				Error:      r.ErrorMessage,
				DurationMs: r.DurationMillis,
			})
		}
		out.Items = append(out.Items, item)
	}
	return out, nil
}

// ListDeliveries 持久化派发记录（跨重启可回溯）。
func (s *HookService) ListDeliveries(ctx context.Context, req *adminV1.ListHookDeliveriesRequest) (*adminV1.HookDeliveriesResponse, error) {
	out := &adminV1.HookDeliveriesResponse{}
	if s.hooks == nil || s.hooks.Deliveries == nil {
		return out, nil
	}
	pageSize := req.GetPageSize()
	if pageSize <= 0 {
		pageSize = 20
	}
	if pageSize > 100 {
		pageSize = 100
	}
	page := req.GetPage()
	if page <= 0 {
		page = 1
	}
	total, items, err := s.hooks.Deliveries(ctx, req.GetEventType(), page, pageSize)
	if err != nil {
		return nil, err
	}
	out.Total = total
	out.Items = items
	return out, nil
}

// ListConfigs 钩子配置列表。
func (s *HookService) ListConfigs(ctx context.Context, _ *emptypb.Empty) (*adminV1.ListHookConfigsResponse, error) {
	out := &adminV1.ListHookConfigsResponse{Editable: s.hooks != nil && s.hooks.CreateConfig != nil}
	if s.hooks == nil {
		return out, nil
	}
	if s.hooks.Enabled != nil {
		out.Enabled = s.hooks.Enabled()
	}
	if c := s.hooks.Configs; c != nil {
		for _, cfg := range c() {
			out.Items = append(out.Items, hookConfigToProto(cfg))
		}
	}
	return out, nil
}

// CreateConfig 新增钩子配置。
func (s *HookService) CreateConfig(ctx context.Context, req *adminV1.CreateHookConfigRequest) (*emptypb.Empty, error) {
	if req == nil || req.GetConfig() == nil {
		return nil, adminV1.ErrorBadRequest("invalid parameter")
	}
	if s.hooks == nil || s.hooks.CreateConfig == nil {
		return nil, adminV1.ErrorBadRequest("HOOK_READONLY: hook config is read-only")
	}
	if err := s.hooks.CreateConfig(hookConfigFromProto(req.GetConfig())); err != nil {
		return nil, adminV1.ErrorBadRequest("HOOK_CONFIG_ERROR: %s", err.Error())
	}
	s.reloadSnapshot()
	return &emptypb.Empty{}, nil
}

// UpdateConfig 按动作名更新钩子配置。
func (s *HookService) UpdateConfig(ctx context.Context, req *adminV1.UpdateHookConfigRequest) (*emptypb.Empty, error) {
	if req == nil || req.GetConfig() == nil || req.GetName() == "" {
		return nil, adminV1.ErrorBadRequest("invalid parameter")
	}
	if s.hooks == nil || s.hooks.UpdateConfig == nil {
		return nil, adminV1.ErrorBadRequest("HOOK_READONLY: hook config is read-only")
	}
	if err := s.hooks.UpdateConfig(req.GetName(), hookConfigFromProto(req.GetConfig())); err != nil {
		return nil, adminV1.ErrorBadRequest("HOOK_CONFIG_ERROR: %s", err.Error())
	}
	s.reloadSnapshot()
	return &emptypb.Empty{}, nil
}

// DeleteConfig 按动作名删除钩子配置。
func (s *HookService) DeleteConfig(ctx context.Context, req *adminV1.DeleteHookConfigRequest) (*emptypb.Empty, error) {
	if req == nil || req.GetName() == "" {
		return nil, adminV1.ErrorBadRequest("invalid parameter")
	}
	if s.hooks == nil || s.hooks.DeleteConfig == nil {
		return nil, adminV1.ErrorBadRequest("HOOK_READONLY: hook config is read-only")
	}
	if err := s.hooks.DeleteConfig(req.GetName()); err != nil {
		return nil, adminV1.ErrorBadRequest("HOOK_CONFIG_ERROR: %s", err.Error())
	}
	s.reloadSnapshot()
	return &emptypb.Empty{}, nil
}

// Toggle 全局开关。
func (s *HookService) Toggle(ctx context.Context, req *adminV1.ToggleHooksRequest) (*emptypb.Empty, error) {
	if req == nil {
		return nil, adminV1.ErrorBadRequest("invalid parameter")
	}
	if s.hooks == nil || s.hooks.SetEnabled == nil {
		return nil, adminV1.ErrorBadRequest("HOOK_READONLY: hook config is read-only")
	}
	s.hooks.SetEnabled(req.GetEnabled())
	s.reloadSnapshot()
	return &emptypb.Empty{}, nil
}

// reloadSnapshot 写操作后让 admin 侧快照与配置保持一致（fail-open）。
func (s *HookService) reloadSnapshot() {
	if s.hooks != nil && s.hooks.Reload != nil {
		if err := s.hooks.Reload(); err != nil {
			s.log.Warnf("reload hook snapshot failed: %s", err.Error())
		}
	}
}

func hookConfigToProto(cfg hook.HookConfig) *adminV1.HookConfig {
	out := &adminV1.HookConfig{
		Name:      cfg.Name,
		Event:     string(cfg.Event),
		Url:       cfg.URL,
		Secret:    cfg.Secret,
		Headers:   cfg.Headers,
		TimeoutMs: int32(cfg.TimeoutMS),
	}
	return out
}

func hookConfigFromProto(cfg *adminV1.HookConfig) hook.HookConfig {
	if cfg == nil {
		return hook.HookConfig{}
	}
	return hook.HookConfig{
		Name:      cfg.GetName(),
		Event:     hook.EventType(cfg.GetEvent()),
		URL:       cfg.GetUrl(),
		Secret:    cfg.GetSecret(),
		Headers:   cfg.GetHeaders(),
		TimeoutMS: int(cfg.GetTimeoutMs()),
	}
}

// ────────────────────────── 风控策略 ──────────────────────────

// RiskPolicySource 风控策略读写接缝（由 wiring 注入）。
type RiskPolicySource struct {
	// Get 返回当前策略。
	Get func() risk.ScoringPolicy
	// Update 校验 + 落盘 + 热更新。
	Update func(risk.ScoringPolicy) error
}

// RiskPolicyService 自适应风控策略管理 BFF。
type RiskPolicyService struct {
	adminV1.RiskPolicyServiceHTTPServer

	log    *log.Helper
	source *RiskPolicySource
}

func NewRiskPolicyService(ctx *bootstrap.Context, source *RiskPolicySource) *RiskPolicyService {
	return &RiskPolicyService{
		log:    ctx.NewLoggerHelper("risk-policy/service/admin-service"),
		source: source,
	}
}

// Get 读取当前风控策略。
func (s *RiskPolicyService) Get(ctx context.Context, _ *emptypb.Empty) (*adminV1.GetRiskPolicyResponse, error) {
	out := &adminV1.GetRiskPolicyResponse{Editable: s.source != nil && s.source.Update != nil}
	if s.source != nil && s.source.Get != nil {
		out.Policy = riskPolicyToProto(s.source.Get())
	}
	return out, nil
}

// Update 更新风控策略（校验 + 落盘 + 热更新）。
func (s *RiskPolicyService) Update(ctx context.Context, req *adminV1.UpdateRiskPolicyRequest) (*adminV1.GetRiskPolicyResponse, error) {
	if req == nil || req.GetPolicy() == nil {
		return nil, adminV1.ErrorBadRequest("invalid parameter")
	}
	if s.source == nil || s.source.Update == nil {
		return nil, adminV1.ErrorBadRequest("RISK_READONLY: risk policy is read-only")
	}
	policy := riskPolicyFromProto(req.GetPolicy())
	if err := s.source.Update(policy); err != nil {
		return nil, adminV1.ErrorBadRequest("RISK_POLICY_ERROR: %s", err.Error())
	}
	return &adminV1.GetRiskPolicyResponse{Policy: riskPolicyToProto(policy), Editable: true}, nil
}

func riskPolicyToProto(p risk.ScoringPolicy) *adminV1.RiskPolicy {
	overrides := make(map[string]*adminV1.RiskTenantOverride, len(p.TenantOverrides))
	for tid, ov := range p.TenantOverrides {
		entry := &adminV1.RiskTenantOverride{}
		if ov.Enabled != nil {
			entry.Enabled = ov.Enabled
		}
		if ov.ObserveOnly != nil {
			entry.ObserveOnly = ov.ObserveOnly
		}
		overrides[tid] = entry
	}
	return &adminV1.RiskPolicy{
		Enabled:          p.Enabled,
		ThresholdMfa:     int32(p.ThresholdMFA),
		ThresholdDeny:    int32(p.ThresholdDeny),
		FailWeight:       int32(p.FailWeight),
		FailCap:          int32(p.FailCap),
		DistinctIpWeight: int32(p.DistinctIPWeight),
		NewDeviceWeight:  int32(p.NewDeviceWeight),
		NewIpWeight:      int32(p.NewIPWeight),
		ObserveOnly:      p.ObserveOnly,
		TenantOverrides:  overrides,
	}
}

func riskPolicyFromProto(p *adminV1.RiskPolicy) risk.ScoringPolicy {
	out := risk.ScoringPolicy{
		Enabled:          p.GetEnabled(),
		ThresholdMFA:     int(p.GetThresholdMfa()),
		ThresholdDeny:    int(p.GetThresholdDeny()),
		FailWeight:       int(p.GetFailWeight()),
		FailCap:          int(p.GetFailCap()),
		DistinctIPWeight: int(p.GetDistinctIpWeight()),
		NewDeviceWeight:  int(p.GetNewDeviceWeight()),
		NewIPWeight:      int(p.GetNewIpWeight()),
		ObserveOnly:      p.GetObserveOnly(),
	}
	if len(p.GetTenantOverrides()) > 0 {
		overrides := make(map[string]risk.TenantRiskOverride, len(p.GetTenantOverrides()))
		for tid, ov := range p.GetTenantOverrides() {
			entry := risk.TenantRiskOverride{}
			entry.Enabled = ov.Enabled
			entry.ObserveOnly = ov.ObserveOnly
			overrides[tid] = entry
		}
		out.TenantOverrides = overrides
	}
	return out
}

// ────────────────────────── 周期任务 ──────────────────────────

// PeriodicTaskSource 周期任务配置读写接缝（由 wiring 注入）。
type PeriodicTaskSource struct {
	// Load 读当前配置（nil 视为默认全启用）。
	Load func() (task.PeriodicConfig, error)
	// Save 校验 + 落盘（nil 时为只读）。
	Save func(task.PeriodicConfig) error
}

// PeriodicTaskService 周期任务管理 BFF。
type PeriodicTaskService struct {
	adminV1.PeriodicTaskServiceHTTPServer

	log    *log.Helper
	source *PeriodicTaskSource
}

func NewPeriodicTaskService(ctx *bootstrap.Context, source *PeriodicTaskSource) *PeriodicTaskService {
	return &PeriodicTaskService{
		log:    ctx.NewLoggerHelper("periodic-task/service/admin-service"),
		source: source,
	}
}

// listPeriodicTasks 按静态定义 + 当前配置拼装任务清单。
func listPeriodicTasks(cfg task.PeriodicConfig) []*adminV1.PeriodicTask {
	items := make([]*adminV1.PeriodicTask, 0, len(task.PeriodicTaskDefs))
	for _, def := range task.PeriodicTaskDefs {
		items = append(items, &adminV1.PeriodicTask{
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

func (s *PeriodicTaskService) loadConfig() task.PeriodicConfig {
	if s.source != nil && s.source.Load != nil {
		if cfg, err := s.source.Load(); err == nil {
			return cfg
		}
	}
	return task.DefaultPeriodicConfig()
}

// List 任务清单。
func (s *PeriodicTaskService) List(ctx context.Context, _ *emptypb.Empty) (*adminV1.ListPeriodicTasksResponse, error) {
	return &adminV1.ListPeriodicTasksResponse{
		Items:    listPeriodicTasks(s.loadConfig()),
		Editable: s.source != nil && s.source.Save != nil,
	}, nil
}

// SetEnabled 停/起单个任务（下一个执行周期生效）。
func (s *PeriodicTaskService) SetEnabled(ctx context.Context, req *adminV1.SetPeriodicTaskEnabledRequest) (*adminV1.ListPeriodicTasksResponse, error) {
	if req == nil || req.GetName() == "" {
		return nil, adminV1.ErrorBadRequest("invalid parameter")
	}
	if s.source == nil || s.source.Save == nil {
		return nil, adminV1.ErrorBadRequest("PERIODIC_READONLY: periodic tasks are read-only")
	}

	cfg := s.loadConfig()
	switch req.GetName() {
	case "dynamic_group_reconcile":
		cfg.DynamicGroupEnabled = req.GetEnabled()
	case "privilege_elevation_expire":
		cfg.PrivilegeExpireEnabled = req.GetEnabled()
	case "directory_sync":
		cfg.DirectorySyncEnabled = req.GetEnabled()
	default:
		return nil, adminV1.ErrorNotFound("PERIODIC_NOT_FOUND: unknown periodic task: %s", req.GetName())
	}
	if err := task.ValidatePeriodicConfig(cfg); err != nil {
		return nil, adminV1.ErrorBadRequest("PERIODIC_CONFIG_ERROR: %s", err.Error())
	}
	if err := s.source.Save(cfg); err != nil {
		return nil, adminV1.ErrorInternalServerError("PERIODIC_SAVE_ERROR: %s", err.Error())
	}
	return &adminV1.ListPeriodicTasksResponse{Items: listPeriodicTasks(cfg), Editable: true}, nil
}
