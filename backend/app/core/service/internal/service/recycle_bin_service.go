package service

import (
	"context"
	"strings"
	"time"

	"github.com/go-kratos/kratos/v2/log"
	"github.com/tx7do/kratos-bootstrap/bootstrap"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/timestamppb"

	monitorV1 "go-wind-iam/api/gen/go/monitor/service/v1"

	"go-wind-iam/app/core/service/internal/data/ent"
	"go-wind-iam/app/core/service/internal/data/ent/application"
	"go-wind-iam/app/core/service/internal/data/ent/role"
	"go-wind-iam/app/core/service/internal/data/ent/tenant"
	"go-wind-iam/app/core/service/internal/data/ent/user"
	"go-wind-iam/app/core/service/internal/data/ent/usercredential"
	recyclable "go-wind-iam/pkg/entgo/interceptor"
	appViewer "go-wind-iam/pkg/entgo/viewer"
)

// RecycleBinService 回收站：跨实体类型的软删行集中查询 / 恢复 / 彻底删除。
//
// 仅覆盖纳入软删语义的四类实体（用户/角色/租户/应用）；列表查询走
// WithSoftDeletedVisible 绕行软删过滤拦截器（系统 viewer，无租户谓词——
// 平台管理员全量视图），其余业务查询照旧不可见已删行。
// 恢复 = 清 deleted_at/deleted_by；彻底删除 = ent 真实 Delete()（存在从属
// 数据时按数据库约束失败）。
type RecycleBinService struct {
	monitorV1.UnimplementedRecycleBinServiceServer

	log       *log.Helper
	entClient *ent.Client
}

func NewRecycleBinService(
	ctx *bootstrap.Context,
	entClient *ent.Client,
) *RecycleBinService {
	return &RecycleBinService{
		log:       ctx.NewLoggerHelper("recycle-bin/service/core-service"),
		entClient: entClient,
	}
}

func (s *RecycleBinService) ListRecycleBin(ctx context.Context, req *monitorV1.ListRecycleBinRequest) (*monitorV1.ListRecycleBinResponse, error) {
	// 系统 viewer + 可见已删行：回收站是平台管理员运维视图
	ctx = recyclable.WithSoftDeletedVisible(appViewer.NewSystemViewerContext(ctx))

	limit := int(req.GetLimit())
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	keyword := strings.TrimSpace(req.GetKeyword())

	out := &monitorV1.ListRecycleBinResponse{Items: []*monitorV1.RecycleBinItem{}}

	collect := func(want monitorV1.RecycleEntityType, enabled bool, add func()) {
		if req.EntityType != nil && req.GetEntityType() != monitorV1.RecycleEntityType_RECYCLE_ENTITY_UNSPECIFIED && req.GetEntityType() != want {
			return
		}
		if enabled {
			add()
		}
	}

	collect(monitorV1.RecycleEntityType_RECYCLE_ENTITY_USER, true, func() {
		q := s.entClient.User.Query().Where(user.DeletedAtNotNil())
		if keyword != "" {
			q.Where(user.Or(
				user.UsernameContainsFold(keyword),
				user.EmailContainsFold(keyword),
			))
		}
		rows, err := q.Limit(limit).All(ctx)
		if err != nil {
			s.log.Warnf("list deleted users failed: %s", err.Error())
			return
		}
		for _, u := range rows {
			out.Items = append(out.Items, &monitorV1.RecycleBinItem{
				EntityType: monitorV1.RecycleEntityType_RECYCLE_ENTITY_USER,
				Id:         u.ID,
				Name:       derefStr(u.Username),
				TenantId:   derefI64(u.TenantID),
				Extra:      derefStr(u.Email),
				DeletedAt:  tsOrNil(u.DeletedAt),
				DeletedBy:  int64Value(u.DeletedBy),
			})
		}
	})

	collect(monitorV1.RecycleEntityType_RECYCLE_ENTITY_ROLE, true, func() {
		q := s.entClient.Role.Query().Where(role.DeletedAtNotNil())
		if keyword != "" {
			q.Where(role.Or(
				role.CodeContainsFold(keyword),
				role.NameContainsFold(keyword),
			))
		}
		rows, err := q.Limit(limit).All(ctx)
		if err != nil {
			s.log.Warnf("list deleted roles failed: %s", err.Error())
			return
		}
		for _, r := range rows {
			out.Items = append(out.Items, &monitorV1.RecycleBinItem{
				EntityType: monitorV1.RecycleEntityType_RECYCLE_ENTITY_ROLE,
				Id:         r.ID,
				Name:       derefStr(r.Code),
				TenantId:   derefI64(r.TenantID),
				Extra:      derefStr(r.Name),
				DeletedAt:  tsOrNil(r.DeletedAt),
				DeletedBy:  int64Value(r.DeletedBy),
			})
		}
	})

	collect(monitorV1.RecycleEntityType_RECYCLE_ENTITY_TENANT, true, func() {
		q := s.entClient.Tenant.Query().Where(tenant.DeletedAtNotNil())
		if keyword != "" {
			q.Where(tenant.Or(
				tenant.NameContainsFold(keyword),
				tenant.CodeContainsFold(keyword),
			))
		}
		rows, err := q.Limit(limit).All(ctx)
		if err != nil {
			s.log.Warnf("list deleted tenants failed: %s", err.Error())
			return
		}
		for _, t := range rows {
			out.Items = append(out.Items, &monitorV1.RecycleBinItem{
				EntityType: monitorV1.RecycleEntityType_RECYCLE_ENTITY_TENANT,
				Id:         t.ID,
				Name:       derefStr(t.Name),
				Extra:      derefStr(t.Code),
				DeletedAt:  tsOrNil(t.DeletedAt),
				DeletedBy:  int64Value(t.DeletedBy),
			})
		}
	})

	collect(monitorV1.RecycleEntityType_RECYCLE_ENTITY_APPLICATION, true, func() {
		q := s.entClient.Application.Query().Where(application.DeletedAtNotNil())
		if keyword != "" {
			q.Where(application.Or(
				application.NameContainsFold(keyword),
				application.ClientIDContainsFold(keyword),
			))
		}
		rows, err := q.Limit(limit).All(ctx)
		if err != nil {
			s.log.Warnf("list deleted applications failed: %s", err.Error())
			return
		}
		for _, a := range rows {
			out.Items = append(out.Items, &monitorV1.RecycleBinItem{
				EntityType: monitorV1.RecycleEntityType_RECYCLE_ENTITY_APPLICATION,
				Id:         a.ID,
				Name:       a.Name,
				Extra:      a.ClientID,
				DeletedAt:  tsOrNil(a.DeletedAt),
				DeletedBy:  int64Value(a.DeletedBy),
			})
		}
	})

	// 按删除时间倒序
	items := out.Items
	for i := 0; i < len(items); i++ {
		for j := i + 1; j < len(items); j++ {
			ti, tj := deletedAtTime(items[i]), deletedAtTime(items[j])
			if tj.After(ti) {
				items[i], items[j] = items[j], items[i]
			}
		}
	}
	if len(items) > limit {
		items = items[:limit]
	}
	out.Items = items
	out.Total = int64(len(items))

	return out, nil
}

func (s *RecycleBinService) RestoreRecycleBinItem(ctx context.Context, req *monitorV1.RestoreRecycleBinItemRequest) (*emptypb.Empty, error) {
	// 系统 viewer：恢复是运维动作，无租户谓词
	ctx = appViewer.NewSystemViewerContext(ctx)
	now := time.Now()

	affected := 0
	var err error

	switch req.GetEntityType() {
	case monitorV1.RecycleEntityType_RECYCLE_ENTITY_USER:
		affected, err = s.entClient.User.Update().
			Where(user.IDEQ(req.GetId()), user.DeletedAtNotNil()).
			ClearDeletedAt().ClearDeletedBy().SetUpdatedAt(now).
			Save(ctx)
		if affected > 0 && err == nil {
			// 凭据行随用户联动恢复（软删时同步软删过）
			if _, cerr := s.entClient.UserCredential.Update().
				Where(usercredential.UserIDEQ(req.GetId()), usercredential.DeletedAtNotNil()).
				ClearDeletedAt().SetUpdatedAt(now).
				Save(ctx); cerr != nil {
				s.log.Warnf("restore user credentials failed: %s", cerr.Error())
			}
		}
	case monitorV1.RecycleEntityType_RECYCLE_ENTITY_ROLE:
		affected, err = s.entClient.Role.Update().
			Where(role.IDEQ(req.GetId()), role.DeletedAtNotNil()).
			ClearDeletedAt().ClearDeletedBy().SetUpdatedAt(now).
			Save(ctx)
	case monitorV1.RecycleEntityType_RECYCLE_ENTITY_TENANT:
		affected, err = s.entClient.Tenant.Update().
			Where(tenant.IDEQ(req.GetId()), tenant.DeletedAtNotNil()).
			ClearDeletedAt().ClearDeletedBy().SetUpdatedAt(now).
			Save(ctx)
	case monitorV1.RecycleEntityType_RECYCLE_ENTITY_APPLICATION:
		affected, err = s.entClient.Application.Update().
			Where(application.IDEQ(req.GetId()), application.DeletedAtNotNil()).
			ClearDeletedAt().ClearDeletedBy().SetUpdatedAt(now).
			Save(ctx)
	default:
		return nil, monitorV1.ErrorMonitorAlertBadRequest("unsupported entity type")
	}

	if err != nil {
		s.log.Errorf("restore %s [%d] failed: %s", req.GetEntityType(), req.GetId(), err.Error())
		if strings.Contains(err.Error(), "constraint") || strings.Contains(err.Error(), "duplicate") {
			// 典型场景：软删期间同名条目被重建，恢复会撞活行唯一约束
			return nil, monitorV1.ErrorMonitorAlertBadRequest(
				"cannot restore: a live entry with the same unique key exists")
		}
		return nil, monitorV1.ErrorMonitorAlertInternalError("restore failed")
	}
	if affected == 0 {
		return nil, monitorV1.ErrorMonitorAlertNotFound("item not found or already restored")
	}

	s.log.Infof("recycle bin: restored %s [%d]", req.GetEntityType(), req.GetId())
	return &emptypb.Empty{}, nil
}

func (s *RecycleBinService) PurgeRecycleBinItem(ctx context.Context, req *monitorV1.PurgeRecycleBinItemRequest) (*emptypb.Empty, error) {
	ctx = appViewer.NewSystemViewerContext(ctx)

	var err error
	switch req.GetEntityType() {
	case monitorV1.RecycleEntityType_RECYCLE_ENTITY_USER:
		// 先清凭据行（FK 依赖），再硬删用户
		if _, derr := s.entClient.UserCredential.Delete().
			Where(usercredential.UserIDEQ(req.GetId())).
			Exec(ctx); derr != nil {
			s.log.Warnf("purge user credentials failed: %s", derr.Error())
		}
		err = s.entClient.User.DeleteOneID(req.GetId()).Exec(ctx)
	case monitorV1.RecycleEntityType_RECYCLE_ENTITY_ROLE:
		err = s.entClient.Role.DeleteOneID(req.GetId()).Exec(ctx)
	case monitorV1.RecycleEntityType_RECYCLE_ENTITY_TENANT:
		err = s.entClient.Tenant.DeleteOneID(req.GetId()).Exec(ctx)
	case monitorV1.RecycleEntityType_RECYCLE_ENTITY_APPLICATION:
		err = s.entClient.Application.DeleteOneID(req.GetId()).Exec(ctx)
	default:
		return nil, monitorV1.ErrorMonitorAlertBadRequest("unsupported entity type")
	}

	if err != nil {
		s.log.Errorf("purge %s [%d] failed: %s", req.GetEntityType(), req.GetId(), err.Error())
		if strings.Contains(err.Error(), "constraint") || strings.Contains(err.Error(), "foreign key") {
			return nil, monitorV1.ErrorMonitorAlertBadRequest(
				"item has dependent data and cannot be purged")
		}
		return nil, monitorV1.ErrorMonitorAlertInternalError("purge failed")
	}

	s.log.Infof("recycle bin: purged %s [%d]", req.GetEntityType(), req.GetId())
	return &emptypb.Empty{}, nil
}

func tsOrNil(t *time.Time) *timestamppb.Timestamp {
	if t == nil {
		return nil
	}
	return timestamppb.New(*t)
}

func deletedAtTime(item *monitorV1.RecycleBinItem) time.Time {
	if item.GetDeletedAt() == nil {
		return time.Time{}
	}
	return item.GetDeletedAt().AsTime()
}

func int64Value(v *int64) int64 {
	if v == nil {
		return 0
	}
	return *v
}

func derefStr(v *string) string {
	if v == nil {
		return ""
	}
	return *v
}

func derefI64(v *int64) int64 {
	if v == nil {
		return 0
	}
	return *v
}
