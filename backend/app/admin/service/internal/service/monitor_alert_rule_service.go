package service

import (
	"context"

	"github.com/go-kratos/kratos/v2/log"
	"github.com/tx7do/kratos-bootstrap/bootstrap"
	"google.golang.org/protobuf/types/known/emptypb"

	paginationV1 "github.com/tx7do/go-crud/api/gen/go/pagination/v1"

	adminV1 "go-wind-iam/api/gen/go/admin/service/v1"
	monitorV1 "go-wind-iam/api/gen/go/monitor/service/v1"
)

// MonitorAlertRuleService 监控告警规则管理 BFF（平台管理员）：
// 规则 CRUD 与指标实时评估代理到 core 的 MonitorAlertRuleService。
type MonitorAlertRuleService struct {
	log    *log.Helper
	client monitorV1.MonitorAlertRuleServiceClient
}

func NewMonitorAlertRuleService(ctx *bootstrap.Context, client monitorV1.MonitorAlertRuleServiceClient) *MonitorAlertRuleService {
	return &MonitorAlertRuleService{
		log:    ctx.NewLoggerHelper("monitor-alert-rule/service/admin-service"),
		client: client,
	}
}

// List 查询告警规则列表。
func (s *MonitorAlertRuleService) List(ctx context.Context, req *paginationV1.PagingRequest) (*adminV1.ListMonitorAlertRulesResponse, error) {
	if err := requirePlatformAdmin(ctx, s.log, "monitor alert rules"); err != nil {
		return nil, err
	}
	if s.client == nil {
		return nil, adminV1.ErrorInternalServerError("monitor alert service is not available")
	}

	resp, err := s.client.ListMonitorAlertRules(ctx, req)
	if err != nil {
		s.log.Errorf("list monitor alert rules failed: %s", err.Error())
		return nil, err
	}

	out := &adminV1.ListMonitorAlertRulesResponse{Total: resp.GetTotal()}
	for _, item := range resp.GetItems() {
		out.Items = append(out.Items, ruleToAdmin(item))
	}
	return out, nil
}

// Create 创建告警规则。
func (s *MonitorAlertRuleService) Create(ctx context.Context, req *adminV1.CreateMonitorAlertRuleRequest) (*adminV1.MonitorAlertRule, error) {
	if err := requirePlatformAdmin(ctx, s.log, "monitor alert rules"); err != nil {
		return nil, err
	}
	if s.client == nil {
		return nil, adminV1.ErrorInternalServerError("monitor alert service is not available")
	}

	resp, err := s.client.CreateMonitorAlertRule(ctx, &monitorV1.CreateMonitorAlertRuleRequest{
		Data: ruleFromAdmin(req.GetData()),
	})
	if err != nil {
		s.log.Errorf("create monitor alert rule failed: %s", err.Error())
		return nil, err
	}
	return ruleToAdmin(resp), nil
}

// Update 更新告警规则。
func (s *MonitorAlertRuleService) Update(ctx context.Context, req *adminV1.UpdateMonitorAlertRuleRequest) (*emptypb.Empty, error) {
	if err := requirePlatformAdmin(ctx, s.log, "monitor alert rules"); err != nil {
		return nil, err
	}
	if s.client == nil {
		return nil, adminV1.ErrorInternalServerError("monitor alert service is not available")
	}

	if _, err := s.client.UpdateMonitorAlertRule(ctx, &monitorV1.UpdateMonitorAlertRuleRequest{
		Id:   req.GetId(),
		Data: ruleFromAdmin(req.GetData()),
	}); err != nil {
		s.log.Errorf("update monitor alert rule [%d] failed: %s", req.GetId(), err.Error())
		return nil, err
	}
	return &emptypb.Empty{}, nil
}

// Delete 删除告警规则。
func (s *MonitorAlertRuleService) Delete(ctx context.Context, req *adminV1.DeleteMonitorAlertRuleRequest) (*emptypb.Empty, error) {
	if err := requirePlatformAdmin(ctx, s.log, "monitor alert rules"); err != nil {
		return nil, err
	}
	if s.client == nil {
		return nil, adminV1.ErrorInternalServerError("monitor alert service is not available")
	}

	if _, err := s.client.DeleteMonitorAlertRule(ctx, &monitorV1.DeleteMonitorAlertRuleRequest{Id: req.GetId()}); err != nil {
		s.log.Errorf("delete monitor alert rule [%d] failed: %s", req.GetId(), err.Error())
		return nil, err
	}
	return &emptypb.Empty{}, nil
}

// Status 指标实时评估（状态卡 + 逐规则越限判定）。
func (s *MonitorAlertRuleService) Status(ctx context.Context, _ *emptypb.Empty) (*adminV1.EvaluateMonitorMetricsResponse, error) {
	if err := requirePlatformAdmin(ctx, s.log, "monitor alert rules"); err != nil {
		return nil, err
	}
	if s.client == nil {
		return nil, adminV1.ErrorInternalServerError("monitor alert service is not available")
	}

	resp, err := s.client.EvaluateMonitorMetrics(ctx, &monitorV1.EvaluateMonitorMetricsRequest{})
	if err != nil {
		s.log.Errorf("evaluate monitor metrics failed: %s", err.Error())
		return nil, err
	}

	out := &adminV1.EvaluateMonitorMetricsResponse{}
	for _, m := range resp.GetMetrics() {
		out.Metrics = append(out.Metrics, &adminV1.MetricValue{Metric: adminV1.MetricType(m.GetMetric()), Value: m.GetValue()})
	}
	for _, r := range resp.GetRules() {
		out.Rules = append(out.Rules, &adminV1.RuleEvaluation{
			RuleId:       r.GetRuleId(),
			RuleName:     r.GetRuleName(),
			Metric:       metricToAdmin(r.Metric),
			CurrentValue: r.GetCurrentValue(),
			Breached:     r.GetBreached(),
		})
	}
	return out, nil
}

// ────────────────────────── 契约映射 ──────────────────────────
// admin 与 monitor 两个包的同名枚举/消息逐字段平移（两侧枚举值序号一致）。

func metricToAdmin(m *monitorV1.MetricType) *adminV1.MetricType {
	if m == nil {
		return nil
	}
	v := adminV1.MetricType(*m)
	return &v
}

func metricFromMonitor(m *adminV1.MetricType) *monitorV1.MetricType {
	if m == nil {
		return nil
	}
	v := monitorV1.MetricType(*m)
	return &v
}

func comparatorToAdmin(c *monitorV1.Comparator) *adminV1.Comparator {
	if c == nil {
		return nil
	}
	v := adminV1.Comparator(*c)
	return &v
}

func comparatorFromMonitor(c *adminV1.Comparator) *monitorV1.Comparator {
	if c == nil {
		return nil
	}
	v := monitorV1.Comparator(*c)
	return &v
}

func severityToAdmin(s *monitorV1.AlertSeverity) *adminV1.AlertSeverity {
	if s == nil {
		return nil
	}
	v := adminV1.AlertSeverity(*s)
	return &v
}

func severityFromMonitor(s *adminV1.AlertSeverity) *monitorV1.AlertSeverity {
	if s == nil {
		return nil
	}
	v := monitorV1.AlertSeverity(*s)
	return &v
}

func ruleToAdmin(r *monitorV1.MonitorAlertRule) *adminV1.MonitorAlertRule {
	if r == nil {
		return nil
	}
	return &adminV1.MonitorAlertRule{
		Id:              r.GetId(),
		Name:            r.GetName(),
		Metric:          metricToAdmin(r.Metric),
		Comparator:      comparatorToAdmin(r.Comparator),
		Threshold:       r.GetThreshold(),
		WindowMinutes:   r.GetWindowMinutes(),
		Severity:        severityToAdmin(r.Severity),
		CooldownMinutes: r.GetCooldownMinutes(),
		LastFiredAt:     r.GetLastFiredAt(),
		RecipientUserId: r.RecipientUserId,
		IsEnabled:       r.IsEnabled,
		Remark:          r.Remark,
		CreatedAt:       r.GetCreatedAt(),
		UpdatedAt:       r.GetUpdatedAt(),
	}
}

func ruleFromAdmin(r *adminV1.MonitorAlertRule) *monitorV1.MonitorAlertRule {
	if r == nil {
		return nil
	}
	return &monitorV1.MonitorAlertRule{
		Id:              r.GetId(),
		Name:            r.GetName(),
		Metric:          metricFromMonitor(r.Metric),
		Comparator:      comparatorFromMonitor(r.Comparator),
		Threshold:       r.GetThreshold(),
		WindowMinutes:   r.GetWindowMinutes(),
		Severity:        severityFromMonitor(r.Severity),
		CooldownMinutes: r.GetCooldownMinutes(),
		LastFiredAt:     r.GetLastFiredAt(),
		RecipientUserId: r.RecipientUserId,
		IsEnabled:       r.IsEnabled,
		Remark:          r.Remark,
	}
}
