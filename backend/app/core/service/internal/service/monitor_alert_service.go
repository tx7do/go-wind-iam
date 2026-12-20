package service

import (
	"context"
	"fmt"
	"time"

	"github.com/go-kratos/kratos/v2/log"
	"github.com/redis/go-redis/v9"
	"github.com/tx7do/go-utils/trans"
	"github.com/tx7do/kratos-bootstrap/bootstrap"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/timestamppb"

	paginationV1 "github.com/tx7do/go-crud/api/gen/go/pagination/v1"

	internalMessageV1 "go-wind-iam/api/gen/go/internal_message/service/v1"
	monitorV1 "go-wind-iam/api/gen/go/monitor/service/v1"
	notificationV1 "go-wind-iam/api/gen/go/notification/service/v1"

	"go-wind-iam/app/core/service/internal/data"
	"go-wind-iam/app/core/service/internal/data/ent"
	"go-wind-iam/app/core/service/internal/data/ent/loginauditlog"
	"go-wind-iam/app/core/service/internal/data/ent/riskevent"
	appViewer "go-wind-iam/pkg/entgo/viewer"
	auth "go-wind-iam/pkg/middleware/auth"
	"go-wind-iam/pkg/task"
)

// MonitorAlertService 监控告警规则服务：
//   - 规则 CRUD（管理台经 admin BFF 代理到这里）；
//   - EvaluateMonitorMetrics：指标实时值 + 逐规则越限判定（不触发通知）；
//   - AsyncScan：asynq 周期任务「monitor_alert_scan」，越限且过冷却期即发
//     MONITOR_ALERT 站内信（消息体落站内信域 + 台账经 SendDirect 记账）。
//
// 事实源：登录审计/风控事件走 ent 直查；活跃会话数走 Redis SCAN 计数。
type MonitorAlertService struct {
	monitorV1.UnimplementedMonitorAlertRuleServiceServer

	log  *log.Helper
	repo *data.MonitorAlertRuleRepo

	entClient   *ent.Client
	redisClient *redis.Client

	// messages 站内信内容域（告警消息体落库），wiring 构造后注入。
	messages *InternalMessageService
	// notifier 投递出口（SendDirect 记台账 + INTERNAL 渠道挂收件人 + SSE 推送），同上注入。
	notifier Notifier

	periodicStore *task.PeriodicConfigStore
}

func NewMonitorAlertService(
	ctx *bootstrap.Context,
	repo *data.MonitorAlertRuleRepo,
	entClient *ent.Client,
	redisClient *redis.Client,
) *MonitorAlertService {
	return &MonitorAlertService{
		log:         ctx.NewLoggerHelper("monitor-alert/service/core-service"),
		repo:        repo,
		entClient:   entClient,
		redisClient: redisClient,
	}
}

// SetPeriodicStore 注入周期任务配置存储（wiring 构造完成后调用；扫描每次执行前现读开关）。
func (s *MonitorAlertService) SetPeriodicStore(store *task.PeriodicConfigStore) {
	s.periodicStore = store
}

// SetInternalMessages 注入站内信内容域与投递出口（wiring 构造完成后调用）。
func (s *MonitorAlertService) SetInternalMessages(messages *InternalMessageService, notifier Notifier) {
	s.messages = messages
	s.notifier = notifier
}

// ────────────────────────── CRUD ──────────────────────────

func (s *MonitorAlertService) ListMonitorAlertRules(ctx context.Context, req *paginationV1.PagingRequest) (*monitorV1.ListMonitorAlertRulesResponse, error) {
	return s.repo.List(ctx, req)
}

func (s *MonitorAlertService) GetMonitorAlertRule(ctx context.Context, req *monitorV1.GetMonitorAlertRuleRequest) (*monitorV1.MonitorAlertRule, error) {
	return s.repo.Get(ctx, req.GetId())
}

func (s *MonitorAlertService) CreateMonitorAlertRule(ctx context.Context, req *monitorV1.CreateMonitorAlertRuleRequest) (*monitorV1.MonitorAlertRule, error) {
	if req == nil || req.GetData() == nil {
		return nil, monitorV1.ErrorMonitorAlertBadRequest("invalid parameter")
	}
	if err := validateRule(req.GetData()); err != nil {
		return nil, err
	}
	operatorID := int64(0)
	if op, opErr := auth.FromContext(ctx); opErr == nil && op != nil {
		operatorID = op.UserId
	}
	return s.repo.Create(ctx, req.GetData(), operatorID)
}

func (s *MonitorAlertService) UpdateMonitorAlertRule(ctx context.Context, req *monitorV1.UpdateMonitorAlertRuleRequest) (*emptypb.Empty, error) {
	if req == nil || req.GetData() == nil {
		return nil, monitorV1.ErrorMonitorAlertBadRequest("invalid parameter")
	}
	if err := validateRule(req.GetData()); err != nil {
		return nil, err
	}
	operatorID := int64(0)
	if op, opErr := auth.FromContext(ctx); opErr == nil && op != nil {
		operatorID = op.UserId
	}
	if err := s.repo.Update(ctx, req, operatorID); err != nil {
		return nil, err
	}
	return &emptypb.Empty{}, nil
}

func (s *MonitorAlertService) DeleteMonitorAlertRule(ctx context.Context, req *monitorV1.DeleteMonitorAlertRuleRequest) (*emptypb.Empty, error) {
	if err := s.repo.Delete(ctx, req.GetId()); err != nil {
		return nil, err
	}
	return &emptypb.Empty{}, nil
}

func validateRule(rule *monitorV1.MonitorAlertRule) error {
	if rule.GetName() == "" {
		return monitorV1.ErrorMonitorAlertBadRequest("name is required")
	}
	if rule.GetMetric() == monitorV1.MetricType_METRIC_UNSPECIFIED {
		return monitorV1.ErrorMonitorAlertBadRequest("metric is required")
	}
	if rule.GetComparator() == monitorV1.Comparator_COMPARATOR_UNSPECIFIED {
		return monitorV1.ErrorMonitorAlertBadRequest("comparator is required")
	}
	if rule.GetWindowMinutes() < 1 || rule.GetWindowMinutes() > 1440 {
		return monitorV1.ErrorMonitorAlertBadRequest("window_minutes must be in [1, 1440]")
	}
	if rule.GetCooldownMinutes() < 0 || rule.GetCooldownMinutes() > 10080 {
		return monitorV1.ErrorMonitorAlertBadRequest("cooldown_minutes must be in [0, 10080]")
	}
	if rule.GetRecipientUserId() < 0 {
		return monitorV1.ErrorMonitorAlertBadRequest("recipient_user_id must be >= 0")
	}
	return nil
}

// ────────────────────────── 指标评估 ──────────────────────────

// EvaluateMonitorMetrics 各指标实时值 + 逐规则越限判定（管理页状态卡与「立即评估」用）。
func (s *MonitorAlertService) EvaluateMonitorMetrics(ctx context.Context, _ *monitorV1.EvaluateMonitorMetricsRequest) (*monitorV1.EvaluateMonitorMetricsResponse, error) {
	resp := &monitorV1.EvaluateMonitorMetricsResponse{
		Metrics: make([]*monitorV1.MetricValue, 0, 3),
		Rules:   []*monitorV1.RuleEvaluation{},
	}

	// 状态卡：固定口径 1 小时窗口（会话数为瞬时值）
	for _, m := range []monitorV1.MetricType{
		monitorV1.MetricType_METRIC_FAILED_LOGINS,
		monitorV1.MetricType_METRIC_HIGH_RISK_EVENTS,
		monitorV1.MetricType_METRIC_ACTIVE_SESSIONS,
	} {
		resp.Metrics = append(resp.Metrics, &monitorV1.MetricValue{
			Metric: m,
			Value:  s.metricValue(ctx, m, 60),
		})
	}

	rules, err := s.repo.ListEnabled(ctx)
	if err != nil {
		return nil, err
	}
	for _, r := range rules {
		cur := s.metricValue(ctx, r.GetMetric(), int(r.GetWindowMinutes()))
		resp.Rules = append(resp.Rules, &monitorV1.RuleEvaluation{
			RuleId:       r.GetId(),
			RuleName:     r.GetName(),
			Metric:       r.Metric,
			CurrentValue: cur,
			Breached:     breached(r, cur),
		})
	}

	return resp, nil
}

// metricValue 按指标取当前值。windowMinutes 只对审计类指标生效。
func (s *MonitorAlertService) metricValue(ctx context.Context, metric monitorV1.MetricType, windowMinutes int) int64 {
	switch metric {
	case monitorV1.MetricType_METRIC_FAILED_LOGINS:
		return s.countFailedLogins(ctx, windowMinutes)
	case monitorV1.MetricType_METRIC_HIGH_RISK_EVENTS:
		return s.countHighRiskEvents(ctx, windowMinutes)
	case monitorV1.MetricType_METRIC_ACTIVE_SESSIONS:
		return s.countActiveSessions(ctx)
	default:
		return 0
	}
}

// countFailedLogins 时间窗口内登录失败次数（sys_login_audit_logs.status=FAILED）。
func (s *MonitorAlertService) countFailedLogins(ctx context.Context, windowMinutes int) int64 {
	if windowMinutes <= 0 {
		windowMinutes = 60
	}
	since := time.Now().Add(-time.Duration(windowMinutes) * time.Minute)
	n, err := s.entClient.LoginAuditLog.Query().
		Where(
			loginauditlog.StatusEQ(loginauditlog.StatusFailed),
			loginauditlog.CreatedAtGTE(since),
		).
		Count(ctx)
	if err != nil {
		s.log.Warnf("count failed logins failed: %s", err.Error())
		return 0
	}
	return int64(n)
}

// countHighRiskEvents 时间窗口内高危风控事件数（sys_risk_events.level=high）。
func (s *MonitorAlertService) countHighRiskEvents(ctx context.Context, windowMinutes int) int64 {
	if windowMinutes <= 0 {
		windowMinutes = 60
	}
	since := time.Now().Add(-time.Duration(windowMinutes) * time.Minute)
	n, err := s.entClient.RiskEvent.Query().
		Where(
			riskevent.LevelEqualFold("high"),
			riskevent.CreatedAtGTE(since),
		).
		Count(ctx)
	if err != nil {
		s.log.Warnf("count high risk events failed: %s", err.Error())
		return 0
	}
	return int64(n)
}

// countActiveSessions 当前活跃会话数（Redis SCAN 计数，不含索引键）。
func (s *MonitorAlertService) countActiveSessions(ctx context.Context) int64 {
	if s.redisClient == nil {
		return 0
	}
	var count int64
	var cursor uint64
	for {
		batch, next, err := s.redisClient.Scan(ctx, cursor, "iam:oidc:sess:*", 200).Result()
		if err != nil {
			s.log.Warnf("scan sessions failed: %s", err.Error())
			break
		}
		count += int64(len(batch))
		cursor = next
		if cursor == 0 {
			break
		}
	}
	return count
}

// breached 规则是否越限。
func breached(rule *monitorV1.MonitorAlertRule, current int64) bool {
	threshold := int64(rule.GetThreshold())
	switch rule.GetComparator() {
	case monitorV1.Comparator_COMPARATOR_GT:
		return current > threshold
	case monitorV1.Comparator_COMPARATOR_GTE:
		return current >= threshold
	case monitorV1.Comparator_COMPARATOR_LT:
		return current < threshold
	case monitorV1.Comparator_COMPARATOR_LTE:
		return current <= threshold
	default:
		return false
	}
}

// ────────────────────────── 周期扫描 ──────────────────────────

// AsyncScan asynq 周期任务入口：逐条启用规则评估，越限且过冷却期发站内信。
func (s *MonitorAlertService) AsyncScan(taskType string, _ *task.MonitorAlertScanTaskData) error {
	if !periodicTaskEnabled(s.periodicStore, s.log, "monitor_alert_scan") {
		s.log.Infof("AsyncScan(%s): disabled by config, skip", taskType)
		return nil
	}
	if err := s.checkDeliveryWiring(); err != nil {
		s.log.Warnf("AsyncScan(%s): %s, skip", taskType, err.Error())
		return nil
	}

	ctx := appViewer.NewSystemViewerContext(context.Background())

	fired := 0
	if _, err := s.scanOnce(ctx, time.Now(), &fired); err != nil {
		s.log.Errorf("AsyncScan(%s): scan failed: %s", taskType, err.Error())
		return err
	}

	if fired > 0 {
		s.log.Infof("AsyncScan(%s): %d alert(s) fired", taskType, fired)
	}
	return nil
}

// checkDeliveryWiring 告警投递依赖（站内信域 + 投递出口）是否就绪。
func (s *MonitorAlertService) checkDeliveryWiring() error {
	if s.messages == nil || s.notifier == nil {
		return fmt.Errorf("internal message service / notifier not wired")
	}
	return nil
}

// scanOnce 执行一轮扫描；fired 输出实际发送的告警数。
func (s *MonitorAlertService) scanOnce(ctx context.Context, now time.Time, fired *int) ([]*monitorV1.RuleEvaluation, error) {
	rules, err := s.repo.ListEnabled(ctx)
	if err != nil {
		return nil, err
	}

	evaluations := make([]*monitorV1.RuleEvaluation, 0, len(rules))
	for _, rule := range rules {
		cur := s.metricValue(ctx, rule.GetMetric(), int(rule.GetWindowMinutes()))
		isBreached := breached(rule, cur)

		evaluations = append(evaluations, &monitorV1.RuleEvaluation{
			RuleId:       rule.GetId(),
			RuleName:     rule.GetName(),
			Metric:       rule.Metric,
			CurrentValue: cur,
			Breached:     isBreached,
		})

		if !isBreached {
			continue
		}
		if !cooldownPassed(rule, now) {
			continue
		}

		if err = s.fireAlert(ctx, rule, cur, now); err != nil {
			s.log.Warnf("fire alert for rule [%d] failed: %s", rule.GetId(), err.Error())
			continue
		}
		if err = s.repo.MarkFired(ctx, rule.GetId(), now); err != nil {
			s.log.Warnf("mark fired for rule [%d] failed: %s", rule.GetId(), err.Error())
		}
		*fired++
	}

	return evaluations, nil
}

// cooldownPassed 冷却期判定：上次触发在冷却窗口内则跳过（last_fired_at 为空视为可发）。
func cooldownPassed(rule *monitorV1.MonitorAlertRule, now time.Time) bool {
	last := rule.GetLastFiredAt()
	if last == nil {
		return true
	}
	cooldown := time.Duration(rule.GetCooldownMinutes()) * time.Minute
	if cooldown <= 0 {
		return true
	}
	return now.Sub(last.AsTime()) >= cooldown
}

// fireAlert 发一条 MONITOR_ALERT 站内信：先落消息体（站内信域），再经 SendDirect
// 以 INTERNAL 渠道挂收件人——台账 EventType=MONITOR_ALERT、related_id 指向
// 站内信消息行（与 InternalMessageSender 的 related_id 契约一致），收件人一行
// + SSE 尽力推送。接收人缺省为 admin（user 1）。
func (s *MonitorAlertService) fireAlert(ctx context.Context, rule *monitorV1.MonitorAlertRule, current int64, now time.Time) error {
	recipient := rule.GetRecipientUserId()
	if recipient <= 0 {
		recipient = 1 // 平台管理员 admin
	}

	title := fmt.Sprintf("[监控告警-%s] %s", rule.GetSeverity().String(), rule.GetName())
	content := fmt.Sprintf(
		"规则「%s」触发：当前值 %d %s 阈值 %d（统计窗口 %d 分钟）。请到 系统管理 → 监控告警 查看详情。",
		rule.GetName(), current, comparatorSymbol(rule.GetComparator()), rule.GetThreshold(), rule.GetWindowMinutes(),
	)

	msg, err := s.messages.CreateMessage(ctx, &internalMessageV1.CreateInternalMessageRequest{
		Data: &internalMessageV1.InternalMessage{
			Title:     &title,
			Content:   &content,
			Status:    trans.Ptr(internalMessageV1.InternalMessage_PUBLISHED),
			Type:      trans.Ptr(internalMessageV1.InternalMessage_NOTIFICATION),
			CreatedBy: trans.Ptr(int64(0)),
			CreatedAt: timestamppb.New(now),
		},
	})
	if err != nil {
		return err
	}

	if _, err = s.notifier.SendDirect(ctx, &notificationV1.SendDirectNotificationRequest{
		EventType:       notificationV1.EventType_MONITOR_ALERT,
		Channel:         notificationV1.Channel_INTERNAL.Enum(),
		Target:          fmt.Sprintf("user:%d", recipient),
		RecipientUserId: trans.Ptr(recipient),
		RelatedId:       trans.Ptr(msg.GetId()),
		Title:           title,
		Content:         content,
	}); err != nil {
		return err
	}

	s.log.Infof("monitor alert fired: rule [%d] %s current=%d threshold=%d -> recipient=%d",
		rule.GetId(), rule.GetName(), current, rule.GetThreshold(), recipient)
	return nil
}

// comparatorSymbol 比较器的展示符号。
func comparatorSymbol(c monitorV1.Comparator) string {
	switch c {
	case monitorV1.Comparator_COMPARATOR_GT:
		return ">"
	case monitorV1.Comparator_COMPARATOR_GTE:
		return ">="
	case monitorV1.Comparator_COMPARATOR_LT:
		return "<"
	case monitorV1.Comparator_COMPARATOR_LTE:
		return "<="
	default:
		return "?"
	}
}
