// Package hook 是 Hook / Action 扩展点（事件钩子）接缝。
//
// 目标：在 IAM 的关键事件（用户创建/更新/删除、登录成功/失败、角色分配、
// 动态组重算、特权激活…）发生时，允许外部「动作」被触发，典型动作有：
//   - 调用外部 HTTP 端点（webhook / 集成 / 自动化流程）
//   - 写入审计/日志
//   - 自定义回调（企业版注入）
//
// 语义约定（fail-open）：Hook 是旁路增强，**绝不阻塞或回滚主流程**。
// 事件分发在请求链路内同步执行（超时可配），单个 action 失败只记录日志，
// 不影响业务结果；需要强一致的场景由调用方自行判断。
package hook

import (
	"context"
	"errors"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// EventType 事件类型（与 IAM 业务动作一一对应）。
type EventType string

const (
	// 用户生命周期
	EventUserCreated EventType = "user.created"
	EventUserUpdated EventType = "user.updated"
	EventUserDeleted EventType = "user.deleted"

	// 认证
	EventLoginSucceeded EventType = "login.succeeded"
	EventLoginFailed    EventType = "login.failed"
	EventLogout         EventType = "logout"
	// EventTokenIssued 令牌签发（OIDC 用户令牌：授权码/刷新；M2M 不派发）。
	EventTokenIssued EventType = "token.issued"

	// 权限
	EventRoleAssigned   EventType = "role.assigned"
	EventRoleUnassigned EventType = "role.unassigned"

	// 动态组
	EventDynamicGroupReconciled EventType = "dynamic_group.reconciled"

	// 特权激活（JIT）
	EventElevationRequested EventType = "elevation.requested"
	EventElevationApproved  EventType = "elevation.approved"
	EventElevationRevoked   EventType = "elevation.revoked"
	EventElevationExpired   EventType = "elevation.expired"
)

// AllEventTypes 全部已知事件类型（用于校验与文档生成）。
func AllEventTypes() []EventType {
	return []EventType{
		EventUserCreated, EventUserUpdated, EventUserDeleted,
		EventLoginSucceeded, EventLoginFailed, EventLogout, EventTokenIssued,
		EventRoleAssigned, EventRoleUnassigned,
		EventDynamicGroupReconciled,
		EventElevationRequested, EventElevationApproved,
		EventElevationRevoked, EventElevationExpired,
	}
}

// IsValidEventType 判断事件类型是否已知。
func IsValidEventType(t EventType) bool {
	for _, v := range AllEventTypes() {
		if v == t {
			return true
		}
	}
	return false
}

// Event 一次事件派发的上下文快照。
//
// Payload 为事件相关的业务数据（JSON 友好的 map），
// 不同事件类型的字段见各调用点的文档。
type Event struct {
	// Type 事件类型。
	Type EventType `json:"type"`
	// TenantID 事件发生的租户（0=平台级）。
	TenantID int64 `json:"tenant_id,omitempty"`
	// ActorID 触发事件的用户（操作者/登录者）。
	ActorID int64 `json:"actor_id,omitempty"`
	// SubjectID 事件主体（被创建的用户/被分配的角色ID 等）。
	SubjectID int64 `json:"subject_id,omitempty"`
	// OccurredAt 事件发生时间。
	OccurredAt time.Time `json:"occurred_at"`
	// Payload 事件附加数据（业务字段，JSON 友好）。
	Payload map[string]any `json:"payload,omitempty"`
}

// NewEvent 构造事件（OccurredAt 默认当前时间）。
func NewEvent(t EventType, tenantID, actorID, subjectID int64, payload map[string]any) Event {
	return Event{
		Type:       t,
		TenantID:   tenantID,
		ActorID:    actorID,
		SubjectID:  subjectID,
		OccurredAt: time.Now(),
		Payload:    payload,
	}
}

// Result 单个 action 的执行结果。
type Result struct {
	// Action 动作名称（便于日志定位）。
	Action string `json:"action"`
	// Err 执行错误；nil 表示成功。
	Err error `json:"-"`
	// ErrorMessage 错误信息（序列化用）。
	ErrorMessage string `json:"error,omitempty"`
	// Duration 执行耗时。
	Duration time.Duration `json:"duration_ms"`
}

// OK 是否成功。
func (r Result) OK() bool { return r.Err == nil }

// Action 一个事件动作（钩子处理函数）。
//
// 实现必须：
//   - 尊重 ctx 的取消/超时；
//   - 并发安全；
//   - 返回 nil 表示成功，返回 error 仅记录日志（不中断主流程）。
type Action interface {
	// Name 动作名称（唯一标识，用于日志与去重）。
	Name() string
	// Execute 执行动作。
	Execute(ctx context.Context, event Event) error
}

// ActionFunc 函数式动作（便于内联注册与测试）。
type ActionFunc struct {
	ActionName string
	Fn         func(ctx context.Context, event Event) error
}

func (a *ActionFunc) Name() string { return a.ActionName }

func (a *ActionFunc) Execute(ctx context.Context, event Event) error {
	if a.Fn == nil {
		return nil
	}
	return a.Fn(ctx, event)
}

// Filter 事件过滤谓词：返回 true 表示该 action 关心此事件。
type Filter func(event Event) bool

// Registration 一条注册记录：动作 + 关心的过滤条件。
type Registration struct {
	// Name 动作名（与 Action.Name() 一致，便于管理面按名启停）。
	Name   string
	Action Action
	// Filter 为 nil 时表示关心全部事件。
	Filter Filter
	// Enabled 为 false 时跳过（便于管理面开关）。
	Enabled bool
	// Events 关心的事件类型（空表示关心全部事件；仅供管理面展示）。
	Events []EventType
}

// ActionStats 单个动作的累计执行统计（供管理面观测）。
type ActionStats struct {
	// Action 动作名。
	Action string
	// Succeeded 成功次数。
	Succeeded int64
	// Failed 失败次数。
	Failed int64
	// LastError 最近一次失败的错误信息。
	LastError string
	// LastRunAt 最近一次执行时间（零值表示尚未执行）。
	LastRunAt time.Time
	// LastDurationMS 最近一次执行耗时（毫秒）。
	LastDurationMS int64
}

// Registry 动作注册表（并发安全）。
type Registry struct {
	mu    sync.RWMutex
	items []Registration
	// enabled 全局开关（false 时所有事件不分发）。
	enabled bool

	// 运行指标（原子计数，供 /metrics 观测）。
	dispatched atomic.Int64 // 已派发事件数
	succeeded  atomic.Int64 // 动作成功数
	failed     atomic.Int64 // 动作失败数

	// 按动作统计（管理面可观测：哪个钩子失败了）。
	statsMu sync.RWMutex
	stats   map[string]*ActionStats
}

// Metrics 钩子运行指标快照。
type Metrics struct {
	Actions    int
	Dispatched int64
	Succeeded  int64
	Failed     int64
}

// registryRef 返回当前注册表（加锁读）。
func (h *Handler) registryRef() *Registry {
	h.registryMu.RLock()
	defer h.registryMu.RUnlock()
	return h.registry
}

// Metrics 返回 Handler 的指标快照（供 /metrics 观测）。
func (h *Handler) Metrics() Metrics {
	if h == nil {
		return Metrics{}
	}
	if reg := h.registryRef(); reg != nil {
		return reg.Metrics()
	}
	return Metrics{}
}

// Registry 返回 Handler 持有的注册表。
func (h *Handler) Registry() *Registry {
	if h == nil {
		return nil
	}
	return h.registryRef()
}

// SetEnabled 设置全局开关（管理面可启停全部钩子）。
func (h *Handler) SetEnabled(enabled bool) {
	if h == nil {
		return
	}
	if reg := h.registryRef(); reg != nil {
		reg.SetEnabled(enabled)
	}
}

// Metrics 返回当前指标快照（供 /metrics 观测）。
func (r *Registry) Metrics() Metrics {
	if r == nil {
		return Metrics{}
	}
	r.mu.RLock()
	actions := len(r.items)
	r.mu.RUnlock()
	return Metrics{
		Actions:    actions,
		Dispatched: r.dispatched.Load(),
		Succeeded:  r.succeeded.Load(),
		Failed:     r.failed.Load(),
	}
}

// NewRegistry 创建注册表（默认启用）。
func NewRegistry() *Registry {
	return &Registry{enabled: true, stats: make(map[string]*ActionStats)}
}

// recordStat 记录一次动作执行结果。
func (r *Registry) recordStat(action string, err error, duration time.Duration, at time.Time) {
	if r == nil {
		return
	}
	r.statsMu.Lock()
	defer r.statsMu.Unlock()

	if r.stats == nil {
		r.stats = make(map[string]*ActionStats)
	}
	st, ok := r.stats[action]
	if !ok {
		st = &ActionStats{Action: action}
		r.stats[action] = st
	}
	if err != nil {
		st.Failed++
		st.LastError = err.Error()
	} else {
		st.Succeeded++
	}
	st.LastRunAt = at
	st.LastDurationMS = duration.Milliseconds()
}

// ActionStats 返回按动作的统计快照（按动作名排序，便于稳定输出）。
func (r *Registry) ActionStats() []ActionStats {
	if r == nil {
		return nil
	}
	r.statsMu.RLock()
	defer r.statsMu.RUnlock()

	out := make([]ActionStats, 0, len(r.stats))
	for _, st := range r.stats {
		out = append(out, *st)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Action < out[j].Action })
	return out
}

// SetEnabled 设置全局开关。
func (r *Registry) SetEnabled(enabled bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.enabled = enabled
}

// Enabled 全局开关是否打开。
func (r *Registry) Enabled() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.enabled
}

// Register 注册动作（Filter 为 nil 表示关心全部事件）。
func (r *Registry) Register(action Action, filter Filter) error {
	if action == nil {
		return errors.New("hook: action is nil")
	}
	if action.Name() == "" {
		return errors.New("hook: action name is empty")
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	for _, it := range r.items {
		if it.Action.Name() == action.Name() {
			return errors.New("hook: action already registered: " + action.Name())
		}
	}

	r.items = append(r.items, Registration{Name: action.Name(), Action: action, Filter: filter, Enabled: true})
	return nil
}

// RegisterFor 注册只关心指定事件类型的动作。
func (r *Registry) RegisterFor(events []EventType, action Action) error {
	want := make(map[EventType]struct{}, len(events))
	for _, e := range events {
		want[e] = struct{}{}
	}
	err := r.Register(action, func(event Event) bool {
		_, ok := want[event.Type]
		return ok
	})
	if err == nil {
		r.mu.Lock()
		for i := range r.items {
			if r.items[i].Name == action.Name() {
				r.items[i].Events = append([]EventType(nil), events...)
				break
			}
		}
		r.mu.Unlock()
	}
	return err
}

// Unregister 按名称移除动作。
func (r *Registry) Unregister(name string) {
	r.mu.Lock()
	defer r.mu.Unlock()

	out := r.items[:0]
	for _, it := range r.items {
		if it.Action.Name() == name {
			continue
		}
		out = append(out, it)
	}
	r.items = out
}

// Actions 列出全部已注册动作名。
func (r *Registry) Actions() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()

	out := make([]string, 0, len(r.items))
	for _, it := range r.items {
		out = append(out, it.Action.Name())
	}
	return out
}

// ActionEnabled 判断某动作是否启用（不存在返回 false, false）。
func (r *Registry) ActionEnabled(name string) (enabled bool, exists bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, it := range r.items {
		if it.Name == name {
			return it.Enabled, true
		}
	}
	return false, false
}

// SetActionEnabled 按名称启停某动作。
// 返回 false 表示动作不存在。
func (r *Registry) SetActionEnabled(name string, enabled bool) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := range r.items {
		if r.items[i].Name == name {
			r.items[i].Enabled = enabled
			return true
		}
	}
	return false
}

// ActionEvents 返回某动作关心的事件类型（空表示全部事件）。
func (r *Registry) ActionEvents(name string) ([]EventType, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, it := range r.items {
		if it.Name == name {
			return append([]EventType(nil), it.Events...), true
		}
	}
	return nil, false
}

// matching 返回关心该事件的动作列表（调用方需持有读锁）。
func (r *Registry) matching(event Event) []Registration {
	out := make([]Registration, 0, len(r.items))
	for _, it := range r.items {
		if !it.Enabled {
			continue
		}
		if it.Filter == nil || it.Filter(event) {
			out = append(out, it)
		}
	}
	return out
}

// Handler 事件分发器：把事件派发给所有匹配的 action，返回每个 action 的结果。
//
// 语义：
//   - 全局开关关闭或没有匹配动作时返回 nil（不产生开销）；
//   - 单个 action 失败不影响其他 action（并发执行，各自隔离）；
//   - 返回的 results 与匹配动作一一对应，便于调用方记录日志/观测。
type Handler struct {
	// registry 当前注册表（可被 ReplaceConfigs 整体替换，读写走 mu）。
	registryMu sync.RWMutex
	registry   *Registry
	// timeout 单个 action 的执行超时（0 表示不额外限制，沿用 ctx）。
	timeout time.Duration

	// 最近若干次派发记录（环形缓冲，供管理面观测）。
	historyMu sync.RWMutex
	history   []DeliveryRecord

	// sink 派发历史持久化出口（进程内环形缓冲之外的落库;由装配方注入,
	// 为 nil 时只写内存历史）。sink 内部自行 fail-open,不得阻塞派发。
	sink DeliverySink
}

// DeliverySink 派发历史持久化接缝：每次派发结束后收到一条完整记录
// （含各动作结果）。实现方自己兜错误，不影响分发主流程。
type DeliverySink interface {
	OnDispatch(rec DeliveryRecord)
}

// SetDeliverySink 注入持久化出口（wiring 在构造完成后调用）。
func (h *Handler) SetDeliverySink(s DeliverySink) {
	if h == nil {
		return
	}
	h.historyMu.Lock()
	defer h.historyMu.Unlock()
	h.sink = s
}

// DeliveryRecord 一次事件派发的记录（管理面可观测用）。
type DeliveryRecord struct {
	// EventType 事件类型。
	EventType EventType `json:"event_type"`
	// TenantID 事件所属租户。
	TenantID int64 `json:"tenant_id,omitempty"`
	// ActorID 触发事件的用户（操作者/登录者）。
	ActorID int64 `json:"actor_id,omitempty"`
	// SubjectID 事件主体。
	SubjectID int64 `json:"subject_id,omitempty"`
	// OccurredAt 事件发生时间。
	OccurredAt time.Time `json:"occurred_at"`
	// Results 各动作的执行结果。
	Results []RecordedResult `json:"results"`
}

// RecordedResult 单个动作的执行结果（历史记录用，可序列化）。
type RecordedResult struct {
	Action         string `json:"action"`
	OK             bool   `json:"ok"`
	ErrorMessage   string `json:"error,omitempty"`
	DurationMillis int64  `json:"duration_ms"`
}

// historyLimit 历史记录上限。
const historyLimit = 100

// NewHandler 创建事件分发器。
func NewHandler(registry *Registry, timeout time.Duration) *Handler {
	if registry == nil {
		registry = NewRegistry()
	}
	return &Handler{registry: registry, timeout: timeout}
}

// RegisterConfig 运行时注册一条 HTTP 动作（管理面动态增删钩子用）。
//
// 事件为空表示关心全部事件；同名动作已存在时返回错误。
func (h *Handler) RegisterConfig(cfg HookConfig) error {
	reg := h.registryRef()
	if h == nil || reg == nil {
		return errors.New("hook: handler registry is nil")
	}
	action, err := newHTTPActionFromConfig(cfg)
	if err != nil {
		return err
	}
	if cfg.Event == "" {
		return reg.Register(action, nil)
	}
	return reg.RegisterFor([]EventType{cfg.Event}, action)
}

// UnregisterConfig 按动作名移除一条 HTTP 动作。
func (h *Handler) UnregisterConfig(name string) {
	if h == nil {
		return
	}
	if reg := h.registryRef(); reg != nil {
		reg.Unregister(name)
	}
}

// ReplaceConfigs 用一份配置列表重建注册表（运行时整体替换钩子）。
//
// 任一配置非法时返回错误且不改变当前注册表（先建后换）。
func (h *Handler) ReplaceConfigs(configs []HookConfig) error {
	if h == nil {
		return errors.New("hook: handler is nil")
	}
	registry, err := BuildRegistry(configs)
	if err != nil {
		return err
	}
	h.registryMu.Lock()
	h.registry = registry
	h.registryMu.Unlock()
	return nil
}

// Dispatch 同步分发事件（并发执行匹配的 action），返回各 action 结果。
func (h *Handler) Dispatch(ctx context.Context, event Event) []Result {
	if h == nil {
		return nil
	}
	registry := h.registryRef()
	if registry == nil || !registry.Enabled() {
		return nil
	}
	if event.OccurredAt.IsZero() {
		event.OccurredAt = time.Now()
	}

	registry.mu.RLock()
	regs := registry.matching(event)
	registry.mu.RUnlock()

	if len(regs) == 0 {
		return nil
	}

	registry.dispatched.Add(1)

	results := make([]Result, len(regs))
	var wg sync.WaitGroup
	wg.Add(len(regs))

	for i, reg := range regs {
		go func(idx int, action Action) {
			defer wg.Done()

			actx := ctx
			if actx == nil {
				actx = context.Background()
			}
			var cancel context.CancelFunc
			if h.timeout > 0 {
				actx, cancel = context.WithTimeout(actx, h.timeout)
				defer cancel()
			}

			start := time.Now()
			err := safeExecute(actx, action, event)
			elapsed := time.Since(start)
			res := Result{
				Action:   action.Name(),
				Err:      err,
				Duration: elapsed,
			}
			if err != nil {
				res.ErrorMessage = err.Error()
				registry.failed.Add(1)
			} else {
				registry.succeeded.Add(1)
			}
			registry.recordStat(action.Name(), err, elapsed, start)
			results[idx] = res
		}(i, reg.Action)
	}

	wg.Wait()
	h.recordHistory(event, results)
	return results
}

// recordHistory 追加一次派发记录（超出上限时丢弃最旧）。
func (h *Handler) recordHistory(event Event, results []Result) {
	if h == nil || len(results) == 0 {
		return
	}

	rec := DeliveryRecord{
		EventType:  event.Type,
		TenantID:   event.TenantID,
		ActorID:    event.ActorID,
		SubjectID:  event.SubjectID,
		OccurredAt: event.OccurredAt,
		Results:    make([]RecordedResult, 0, len(results)),
	}
	for _, res := range results {
		rec.Results = append(rec.Results, RecordedResult{
			Action:         res.Action,
			OK:             res.OK(),
			ErrorMessage:   res.ErrorMessage,
			DurationMillis: res.Duration.Milliseconds(),
		})
	}

	h.historyMu.Lock()
	sink := h.sink
	h.history = append(h.history, rec)
	if len(h.history) > historyLimit {
		h.history = h.history[len(h.history)-historyLimit:]
	}
	h.historyMu.Unlock()

	// 持久化出口在锁外调用（sink 自行 fail-open）。
	if sink != nil {
		sink.OnDispatch(rec)
	}
}

// History 返回最近的事件派发记录（最新的在前，最多 100 条）。
func (h *Handler) History(limit int) []DeliveryRecord {
	if h == nil {
		return nil
	}
	h.historyMu.RLock()
	defer h.historyMu.RUnlock()

	n := len(h.history)
	if n == 0 {
		return nil
	}
	if limit <= 0 || limit > n {
		limit = n
	}

	out := make([]DeliveryRecord, 0, limit)
	for i := n - 1; i >= 0 && len(out) < limit; i-- {
		out = append(out, h.history[i])
	}
	return out
}

// safeExecute 执行 action 并兜住 panic（钩子不得拖垮主流程）。
func safeExecute(ctx context.Context, action Action, event Event) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = errors.New("hook: action panicked")
		}
	}()
	return action.Execute(ctx, event)
}

// Dispatch 包级便捷方法（用默认注册表）。
func (h *Handler) DispatchType(ctx context.Context, t EventType, tenantID, actorID, subjectID int64, payload map[string]any) []Result {
	return h.Dispatch(ctx, NewEvent(t, tenantID, actorID, subjectID, payload))
}

// 确保 EventType 校验可被外部使用。
var _ = IsValidEventType
