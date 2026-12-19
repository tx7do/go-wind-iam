package data

import (
	"context"

	"github.com/go-kratos/kratos/v2/log"
	paginationV1 "github.com/tx7do/go-crud/api/gen/go/pagination/v1"
	entCrud "github.com/tx7do/go-crud/entgo"
	"github.com/tx7do/go-utils/copierutil"
	"github.com/tx7do/go-utils/mapper"
	"github.com/tx7do/kratos-bootstrap/bootstrap"

	authenticationV1 "go-wind-iam/api/gen/go/authentication/service/v1"

	"go-wind-iam/app/core/service/internal/data/ent"
	"go-wind-iam/app/core/service/internal/data/ent/predicate"
)

// RiskEventRepo 自适应风控判定事件数据访问。
//
// 与登录审计互补：登录审计记「登录了没有」，这里记「风控为什么这么判」。
// 写入在登录链路里 fail-open（写失败不影响登录），读取供管理面回溯。
type RiskEventRepo struct {
	entClient *entCrud.EntClient[*ent.Client]
	log       *log.Helper

	mapper *mapper.CopierMapper[authenticationV1.RiskEvent, ent.RiskEvent]

	repository *entCrud.Repository[
		ent.RiskEventQuery, ent.RiskEventSelect,
		ent.RiskEventCreate, ent.RiskEventCreateBulk,
		ent.RiskEventUpdate, ent.RiskEventUpdateOne,
		ent.RiskEventDelete,
		predicate.RiskEvent, authenticationV1.RiskEvent, ent.RiskEvent,
	]
}

func NewRiskEventRepo(ctx *bootstrap.Context, entClient *entCrud.EntClient[*ent.Client]) *RiskEventRepo {
	repo := &RiskEventRepo{
		log:       ctx.NewLoggerHelper("risk-event/repo/core-service"),
		entClient: entClient,
		mapper:    mapper.NewCopierMapper[authenticationV1.RiskEvent, ent.RiskEvent](),
	}
	repo.init()
	return repo
}

func (r *RiskEventRepo) init() {
	r.repository = entCrud.NewRepository[
		ent.RiskEventQuery, ent.RiskEventSelect,
		ent.RiskEventCreate, ent.RiskEventCreateBulk,
		ent.RiskEventUpdate, ent.RiskEventUpdateOne,
		ent.RiskEventDelete,
		predicate.RiskEvent, authenticationV1.RiskEvent, ent.RiskEvent,
	](r.mapper)

	r.mapper.AppendConverters(copierutil.NewTimeStringConverterPair())
	r.mapper.AppendConverters(copierutil.NewTimeTimestamppbConverterPair())
}

// Create 落一行风控判定事件（调用方 fail-open，不阻断登录）。
func (r *RiskEventRepo) Create(ctx context.Context, item *authenticationV1.RiskEvent) error {
	if item == nil {
		return nil
	}
	builder := r.entClient.Client().RiskEvent.Create().
		SetTenantID(item.GetTenantId()).
		SetUserID(item.GetUserId()).
		SetUsername(item.GetUsername()).
		SetIP(item.GetIp()).
		SetUserAgent(item.GetUserAgent()).
		SetDeviceFingerprint(item.GetDeviceFingerprint()).
		SetLevel(item.GetLevel()).
		SetScore(item.GetScore()).
		SetReason(item.GetReason()).
		SetDeny(item.GetDeny()).
		SetRequireMfa(item.GetRequireMfa()).
		SetObserveOnly(item.GetObserveOnly())

	if _, err := builder.Save(ctx); err != nil {
		r.log.Errorf("create risk event failed: %s", err.Error())
		return err
	}
	return nil
}

// List 管理面分页查询（时间倒序；过滤经 paging 的 query/filter 传递，租户由 viewer 隔离）。
func (r *RiskEventRepo) List(ctx context.Context, req *paginationV1.PagingRequest) (*authenticationV1.ListRiskEventsResponse, error) {
	if req == nil {
		return nil, authenticationV1.ErrorBadRequest("invalid parameter")
	}

	builder := r.entClient.Client().RiskEvent.Query()

	ret, err := r.repository.ListWithPaging(ctx, builder, builder.Clone(), req)
	if err != nil {
		return nil, err
	}
	if ret == nil {
		return &authenticationV1.ListRiskEventsResponse{Total: 0, Items: nil}, nil
	}

	return &authenticationV1.ListRiskEventsResponse{
		Total: uint32(ret.Total),
		Items: ret.Items,
	}, nil
}
