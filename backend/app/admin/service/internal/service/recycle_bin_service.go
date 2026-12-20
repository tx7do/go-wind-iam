package service

import (
	"context"

	"github.com/go-kratos/kratos/v2/log"
	"github.com/tx7do/kratos-bootstrap/bootstrap"
	"google.golang.org/protobuf/types/known/emptypb"

	adminV1 "go-wind-iam/api/gen/go/admin/service/v1"
	monitorV1 "go-wind-iam/api/gen/go/monitor/service/v1"
)

// RecycleBinService 回收站管理 BFF（平台管理员）：软删行集中查询 / 恢复 / 彻底删除，
// 代理 core 的 RecycleBinService。
type RecycleBinService struct {
	log    *log.Helper
	client monitorV1.RecycleBinServiceClient
}

func NewRecycleBinService(ctx *bootstrap.Context, client monitorV1.RecycleBinServiceClient) *RecycleBinService {
	return &RecycleBinService{
		log:    ctx.NewLoggerHelper("recycle-bin/service/admin-service"),
		client: client,
	}
}

func (s *RecycleBinService) List(ctx context.Context, req *adminV1.ListRecycleBinRequest) (*adminV1.ListRecycleBinResponse, error) {
	if err := requirePlatformAdmin(ctx, s.log, "recycle bin"); err != nil {
		return nil, err
	}
	if s.client == nil {
		return nil, adminV1.ErrorInternalServerError("recycle bin service is not available")
	}

	var et *monitorV1.RecycleEntityType
	if req.EntityType != nil && req.GetEntityType() != monitorV1.RecycleEntityType_RECYCLE_ENTITY_UNSPECIFIED {
		v := *req.EntityType
		et = &v
	}

	resp, err := s.client.ListRecycleBin(ctx, &monitorV1.ListRecycleBinRequest{
		EntityType: et,
		Keyword:    req.Keyword,
		Limit:      req.GetLimit(),
	})
	if err != nil {
		s.log.Errorf("list recycle bin failed: %s", err.Error())
		return nil, err
	}

	// 条目消息直接复用 monitor.service.v1.RecycleBinItem（admin 契约同构引用）
	return &adminV1.ListRecycleBinResponse{
		Total: resp.GetTotal(),
		Items: resp.GetItems(),
	}, nil
}

func (s *RecycleBinService) Restore(ctx context.Context, req *adminV1.RestoreRecycleBinItemRequest) (*emptypb.Empty, error) {
	if err := requirePlatformAdmin(ctx, s.log, "recycle bin"); err != nil {
		return nil, err
	}
	if s.client == nil {
		return nil, adminV1.ErrorInternalServerError("recycle bin service is not available")
	}

	if _, err := s.client.RestoreRecycleBinItem(ctx, &monitorV1.RestoreRecycleBinItemRequest{
		EntityType: monitorV1.RecycleEntityType(req.GetEntityType()),
		Id:         req.GetId(),
	}); err != nil {
		s.log.Errorf("restore recycle bin item [%d/%s] failed: %s", req.GetId(), req.GetEntityType(), err.Error())
		return nil, err
	}
	return &emptypb.Empty{}, nil
}

func (s *RecycleBinService) Purge(ctx context.Context, req *adminV1.PurgeRecycleBinItemRequest) (*emptypb.Empty, error) {
	if err := requirePlatformAdmin(ctx, s.log, "recycle bin"); err != nil {
		return nil, err
	}
	if s.client == nil {
		return nil, adminV1.ErrorInternalServerError("recycle bin service is not available")
	}

	if _, err := s.client.PurgeRecycleBinItem(ctx, &monitorV1.PurgeRecycleBinItemRequest{
		EntityType: monitorV1.RecycleEntityType(req.GetEntityType()),
		Id:         req.GetId(),
	}); err != nil {
		s.log.Errorf("purge recycle bin item [%d/%s] failed: %s", req.GetId(), req.GetEntityType(), err.Error())
		return nil, err
	}
	return &emptypb.Empty{}, nil
}
