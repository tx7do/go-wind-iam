package data

import (
	"context"
	"time"

	"entgo.io/ent/dialect/sql"
	paginationV1 "github.com/tx7do/go-crud/api/gen/go/pagination/v1"
	entCrud "github.com/tx7do/go-crud/entgo"
	"github.com/tx7do/go-utils/copierutil"
	"github.com/tx7do/go-utils/mapper"
	"github.com/tx7do/go-utils/trans"
	"github.com/tx7do/kratos-bootstrap/bootstrap"
	"github.com/go-kratos/kratos/v2/log"

	"go-wind-iam/app/core/service/internal/data/ent"
	"go-wind-iam/app/core/service/internal/data/ent/monitoralertrule"
	"go-wind-iam/app/core/service/internal/data/ent/predicate"

	adminV1 "go-wind-iam/api/gen/go/admin/service/v1"
	monitorV1 "go-wind-iam/api/gen/go/monitor/service/v1"
)

// MonitorAlertRuleRepo 监控告警规则仓储：指标 + 比较器 + 阈值判定式的 CRUD。
type MonitorAlertRuleRepo struct {
	entClient *entCrud.EntClient[*ent.Client]
	log       *log.Helper

	mapper *mapper.CopierMapper[monitorV1.MonitorAlertRule, ent.MonitorAlertRule]

	metricConverter     *mapper.EnumTypeConverter[monitorV1.MetricType, monitoralertrule.Metric]
	comparatorConverter *mapper.EnumTypeConverter[monitorV1.Comparator, monitoralertrule.Comparator]
	severityConverter   *mapper.EnumTypeConverter[monitorV1.AlertSeverity, monitoralertrule.Severity]

	repository *entCrud.Repository[
		ent.MonitorAlertRuleQuery, ent.MonitorAlertRuleSelect,
		ent.MonitorAlertRuleCreate, ent.MonitorAlertRuleCreateBulk,
		ent.MonitorAlertRuleUpdate, ent.MonitorAlertRuleUpdateOne,
		ent.MonitorAlertRuleDelete,
		predicate.MonitorAlertRule,
		monitorV1.MonitorAlertRule, ent.MonitorAlertRule,
	]
}

func NewMonitorAlertRuleRepo(ctx *bootstrap.Context, entClient *entCrud.EntClient[*ent.Client]) *MonitorAlertRuleRepo {
	return newMonitorAlertRuleRepo(ctx.NewLoggerHelper("monitor-alert-rule/repo/core-service"), entClient)
}

func newMonitorAlertRuleRepo(log *log.Helper, entClient *entCrud.EntClient[*ent.Client]) *MonitorAlertRuleRepo {
	repo := &MonitorAlertRuleRepo{
		log:       log,
		entClient: entClient,
		mapper:    mapper.NewCopierMapper[monitorV1.MonitorAlertRule, ent.MonitorAlertRule](),
		metricConverter: mapper.NewEnumTypeConverter[monitorV1.MetricType, monitoralertrule.Metric](
			monitorV1.MetricType_name, monitorV1.MetricType_value,
		),
		comparatorConverter: mapper.NewEnumTypeConverter[monitorV1.Comparator, monitoralertrule.Comparator](
			monitorV1.Comparator_name, monitorV1.Comparator_value,
		),
		severityConverter: mapper.NewEnumTypeConverter[monitorV1.AlertSeverity, monitoralertrule.Severity](
			monitorV1.AlertSeverity_name, monitorV1.AlertSeverity_value,
		),
	}

	repo.init()

	return repo
}

func (r *MonitorAlertRuleRepo) init() {
	r.repository = entCrud.NewRepository[
		ent.MonitorAlertRuleQuery, ent.MonitorAlertRuleSelect,
		ent.MonitorAlertRuleCreate, ent.MonitorAlertRuleCreateBulk,
		ent.MonitorAlertRuleUpdate, ent.MonitorAlertRuleUpdateOne,
		ent.MonitorAlertRuleDelete,
		predicate.MonitorAlertRule,
		monitorV1.MonitorAlertRule, ent.MonitorAlertRule,
	](r.mapper)

	r.mapper.AppendConverters(copierutil.NewTimeStringConverterPair())
	r.mapper.AppendConverters(copierutil.NewTimeTimestamppbConverterPair())

	// 字符串枚举列不过转换器的话 List 恒返回 0 值（见 api_repo 的同款处理）
	r.mapper.AppendConverters(r.metricConverter.NewConverterPair())
	r.mapper.AppendConverters(r.comparatorConverter.NewConverterPair())
	r.mapper.AppendConverters(r.severityConverter.NewConverterPair())
}

func (r *MonitorAlertRuleRepo) List(ctx context.Context, req *paginationV1.PagingRequest) (*monitorV1.ListMonitorAlertRulesResponse, error) {
	if req == nil {
		return nil, adminV1.ErrorBadRequest("invalid parameter")
	}

	builder := r.entClient.Client().MonitorAlertRule.Query()

	ret, err := r.repository.ListWithPaging(ctx, builder, builder.Clone(), req)
	if err != nil {
		return nil, err
	}
	if ret == nil {
		return &monitorV1.ListMonitorAlertRulesResponse{Total: 0, Items: nil}, nil
	}

	return &monitorV1.ListMonitorAlertRulesResponse{
		Total: ret.Total,
		Items: ret.Items,
	}, nil
}

// ListEnabled 取全部启用中的规则（扫描任务用，量级小不分页）。
func (r *MonitorAlertRuleRepo) ListEnabled(ctx context.Context) ([]*monitorV1.MonitorAlertRule, error) {
	entities, err := r.entClient.Client().MonitorAlertRule.Query().
		Where(monitoralertrule.IsEnabledEQ(true)).
		Order(ent.Asc(monitoralertrule.FieldID)).
		All(ctx)
	if err != nil {
		r.log.Errorf("list enabled monitor alert rules failed: %s", err.Error())
		return nil, adminV1.ErrorInternalServerError("list monitor alert rules failed")
	}

	items := make([]*monitorV1.MonitorAlertRule, 0, len(entities))
	for _, e := range entities {
		items = append(items, r.mapper.ToDTO(e))
	}
	return items, nil
}

func (r *MonitorAlertRuleRepo) Get(ctx context.Context, id int64) (*monitorV1.MonitorAlertRule, error) {
	if id == 0 {
		return nil, adminV1.ErrorBadRequest("id is required")
	}

	entity, err := r.entClient.Client().MonitorAlertRule.Get(ctx, id)
	if err != nil {
		r.log.Errorf("get monitor alert rule [%d] failed: %s", id, err.Error())
		return nil, adminV1.ErrorNotFound("monitor alert rule not found")
	}

	return r.mapper.ToDTO(entity), nil
}

func (r *MonitorAlertRuleRepo) Create(ctx context.Context, req *monitorV1.MonitorAlertRule, operatorID int64) (*monitorV1.MonitorAlertRule, error) {
	if req == nil {
		return nil, adminV1.ErrorBadRequest("invalid request")
	}
	if req.GetName() == "" {
		return nil, adminV1.ErrorBadRequest("name is required")
	}

	exist, err := r.entClient.Client().MonitorAlertRule.Query().
		Where(monitoralertrule.NameEQ(req.GetName())).
		Exist(ctx)
	if err != nil {
		r.log.Errorf("check duplicated rule name failed: %s", err.Error())
		return nil, adminV1.ErrorInternalServerError("check monitor alert rule failed")
	}
	if exist {
		return nil, adminV1.ErrorBadRequest("rule name [%s] already exists", req.GetName())
	}

	builder := r.entClient.Client().MonitorAlertRule.Create().
		SetName(req.GetName()).
		SetNillableMetric(r.metricConverter.ToEntity(req.Metric)).
		SetNillableComparator(r.comparatorConverter.ToEntity(req.Comparator)).
		SetThreshold(req.GetThreshold()).
		SetWindowMinutes(req.GetWindowMinutes()).
		SetNillableSeverity(r.severityConverter.ToEntity(req.Severity)).
		SetCooldownMinutes(req.GetCooldownMinutes()).
		SetRecipientUserID(req.GetRecipientUserId()).
		SetNillableIsEnabled(req.IsEnabled).
		SetNillableRemark(req.Remark).
		SetCreatedAt(time.Now())

	if operatorID != 0 {
		builder.SetCreatedBy(operatorID)
	}

	created, err := builder.Save(ctx)
	if err != nil {
		r.log.Errorf("insert monitor alert rule failed: %s", err.Error())
		return nil, adminV1.ErrorInternalServerError("insert monitor alert rule failed")
	}

	return r.mapper.ToDTO(created), nil
}

func (r *MonitorAlertRuleRepo) Update(ctx context.Context, req *monitorV1.UpdateMonitorAlertRuleRequest, operatorID int64) error {
	if req == nil || req.Data == nil {
		return adminV1.ErrorBadRequest("invalid request")
	}
	if req.GetId() == 0 {
		return adminV1.ErrorBadRequest("id is required")
	}

	builder := r.entClient.Client().MonitorAlertRule.Update()
	return r.repository.UpdateX(ctx, builder, req.Data, nil,
		func(dto *monitorV1.MonitorAlertRule) {
			builder.
				SetName(req.Data.GetName()).
				SetNillableMetric(r.metricConverter.ToEntity(req.Data.Metric)).
				SetNillableComparator(r.comparatorConverter.ToEntity(req.Data.Comparator)).
				SetThreshold(req.Data.GetThreshold()).
				SetWindowMinutes(req.Data.GetWindowMinutes()).
				SetNillableSeverity(r.severityConverter.ToEntity(req.Data.Severity)).
				SetCooldownMinutes(req.Data.GetCooldownMinutes()).
				SetRecipientUserID(req.Data.GetRecipientUserId()).
				SetNillableIsEnabled(req.Data.IsEnabled).
				SetNillableRemark(req.Data.Remark).
				SetNillableUpdatedBy(trans.Ptr(operatorID)).
				SetUpdatedAt(time.Now())
		},
		func(s *sql.Selector) {
			s.Where(sql.EQ(monitoralertrule.FieldID, req.GetId()))
		},
	)
}

func (r *MonitorAlertRuleRepo) Delete(ctx context.Context, id int64) error {
	if id == 0 {
		return adminV1.ErrorBadRequest("id is required")
	}

	if err := r.entClient.Client().MonitorAlertRule.DeleteOneID(id).Exec(ctx); err != nil {
		r.log.Errorf("delete monitor alert rule [%d] failed: %s", id, err.Error())
		return adminV1.ErrorInternalServerError("delete monitor alert rule failed")
	}

	return nil
}

// MarkFired 盖上次触发时间（冷却去重依据）。
func (r *MonitorAlertRuleRepo) MarkFired(ctx context.Context, id int64, at time.Time) error {
	if err := r.entClient.Client().MonitorAlertRule.UpdateOneID(id).
		SetLastFiredAt(at).
		SetUpdatedAt(at).
		Exec(ctx); err != nil {
		r.log.Errorf("mark fired for monitor alert rule [%d] failed: %s", id, err.Error())
		return adminV1.ErrorInternalServerError("mark monitor alert rule fired failed")
	}
	return nil
}

// CountAll 规则总行数。
func (r *MonitorAlertRuleRepo) CountAll(ctx context.Context) (int, error) {
	count, err := r.entClient.Client().MonitorAlertRule.Query().Count(ctx)
	if err != nil {
		r.log.Errorf("count monitor alert rules failed: %s", err.Error())
		return 0, adminV1.ErrorInternalServerError("count monitor alert rules failed")
	}
	return count, nil
}
