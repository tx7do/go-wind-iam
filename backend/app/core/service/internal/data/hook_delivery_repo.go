package data

import (
	"context"

	"github.com/go-kratos/kratos/v2/log"
	"github.com/tx7do/kratos-bootstrap/bootstrap"
	"google.golang.org/protobuf/types/known/timestamppb"

	authenticationV1 "go-wind-iam/api/gen/go/authentication/service/v1"
	"go-wind-iam/app/core/service/internal/data/ent"
	"go-wind-iam/app/core/service/internal/data/ent/hookdelivery"
	appViewer "go-wind-iam/pkg/entgo/viewer"
	"go-wind-iam/pkg/hook"
)

// HookDeliveryRepo Hook/Action 派发记录数据访问。
//
// 实现 pkg/hook.DeliverySink：每次派发把每个动作结果落一行
// （一次派发 N 个动作 = N 行）。fail-open——落库失败只记日志，
// 绝不影响分发主流程（与环形缓冲互补，这里是持久化事实）。
type HookDeliveryRepo struct {
	entClient *ent.Client
	log       *log.Helper
}

func NewHookDeliveryRepo(ctx *bootstrap.Context, entClient *ent.Client) *HookDeliveryRepo {
	return &HookDeliveryRepo{
		entClient: entClient,
		log:       ctx.NewLoggerHelper("hook-delivery/repo/core-service"),
	}
}

// OnDispatch 实现 pkg/hook.DeliverySink：按动作逐行落库。
// 派发来自任意请求上下文（可能无 viewer），这里统一走系统 viewer——
// ent 租户隐私层对无 viewer 的写入直接拒绝，绝不能用裸 background。
func (r *HookDeliveryRepo) OnDispatch(rec hook.DeliveryRecord) {
	if r == nil || r.entClient == nil {
		return
	}
	ctx := appViewer.NewSystemViewerContext(context.Background())
	bulk := make([]*ent.HookDeliveryCreate, 0, len(rec.Results))
	for _, res := range rec.Results {
		bulk = append(bulk, r.entClient.HookDelivery.Create().
			SetTenantID(rec.TenantID).
			SetEventType(string(rec.EventType)).
			SetAction(res.Action).
			SetActorID(rec.ActorID).
			SetSubjectID(rec.SubjectID).
			SetSuccess(res.OK).
			SetError(res.ErrorMessage).
			SetDurationMs(res.DurationMillis))
	}
	if len(bulk) == 0 {
		return
	}
	if _, err := r.entClient.HookDelivery.CreateBulk(bulk...).Save(ctx); err != nil {
		r.log.Warnf("persist hook delivery failed: %s", err.Error())
	}
}

// List 按事件类型过滤、时间倒序分页查询（eventType 空 = 全部），返回 proto 条目。
func (r *HookDeliveryRepo) List(ctx context.Context, eventType string, page, pageSize int32) (int64, []*authenticationV1.HookDeliveryItem, error) {
	if r == nil || r.entClient == nil {
		return 0, nil, nil
	}
	if pageSize <= 0 {
		pageSize = 20
	}
	if pageSize > 100 {
		pageSize = 100
	}
	if page <= 0 {
		page = 1
	}

	q := r.entClient.HookDelivery.Query()
	if eventType != "" {
		q = q.Where(hookdelivery.EventTypeEQ(eventType))
	}

	total, err := q.Count(ctx)
	if err != nil {
		r.log.Errorf("count hook deliveries failed: %s", err.Error())
		return 0, nil, err
	}

	rows, err := q.
		Order(ent.Desc(hookdelivery.FieldCreatedAt)).
		Offset(int((page - 1) * pageSize)).
		Limit(int(pageSize)).
		All(ctx)
	if err != nil {
		r.log.Errorf("list hook deliveries failed: %s", err.Error())
		return 0, nil, err
	}

	items := make([]*authenticationV1.HookDeliveryItem, 0, len(rows))
	for _, row := range rows {
		item := &authenticationV1.HookDeliveryItem{
			EventType:  derefStr(row.EventType),
			Action:     derefStr(row.Action),
			ActorId:    derefInt64(row.ActorID),
			SubjectId:  derefInt64(row.SubjectID),
			Success:    derefBool(row.Success),
			Error:      derefStr(row.Error),
			DurationMs: derefInt64(row.DurationMs),
		}
		if row.TenantID != nil {
			item.TenantId = *row.TenantID
		}
		if row.CreatedAt != nil {
			item.CreatedAt = timestamppb.New(*row.CreatedAt)
		}
		items = append(items, item)
	}
	return int64(total), items, nil
}



// derefBool 可空布尔字段解引用（nil → false）。
func derefBool(v *bool) bool {
	if v == nil {
		return false
	}
	return *v
}
