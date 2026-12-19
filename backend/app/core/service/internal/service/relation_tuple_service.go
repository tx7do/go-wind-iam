package service

import (
	"context"

	"github.com/go-kratos/kratos/v2/log"
	paginationV1 "github.com/tx7do/go-crud/api/gen/go/pagination/v1"
	"github.com/tx7do/kratos-bootstrap/bootstrap"
	"google.golang.org/protobuf/types/known/emptypb"

	permissionV1 "go-wind-iam/api/gen/go/permission/service/v1"

	"go-wind-iam/app/core/service/internal/data"
)

// RelationTupleService 关系元组（ReBAC / Zanzibar 子集）服务。
type RelationTupleService struct {
	permissionV1.UnimplementedRelationTupleServiceServer

	log *log.Helper

	relationTupleRepo *data.RelationTupleRepo
}

func NewRelationTupleService(
	ctx *bootstrap.Context,
	relationTupleRepo *data.RelationTupleRepo,
) *RelationTupleService {
	return &RelationTupleService{
		log:               ctx.NewLoggerHelper("relation-tuple/service/core-service"),
		relationTupleRepo: relationTupleRepo,
	}
}

func (s *RelationTupleService) List(ctx context.Context, req *paginationV1.PagingRequest) (*permissionV1.ListRelationTupleResponse, error) {
	return s.relationTupleRepo.List(ctx, req)
}

func (s *RelationTupleService) Get(ctx context.Context, req *permissionV1.GetRelationTupleRequest) (*permissionV1.RelationTuple, error) {
	if req == nil {
		return nil, permissionV1.ErrorBadRequest("invalid parameter")
	}
	return s.relationTupleRepo.Get(ctx, req)
}

func (s *RelationTupleService) Create(ctx context.Context, req *permissionV1.CreateRelationTupleRequest) (*emptypb.Empty, error) {
	if req == nil || req.Data == nil {
		return nil, permissionV1.ErrorBadRequest("invalid parameter")
	}
	if req.Data.GetObject() == "" || req.Data.GetRelation() == "" || req.Data.GetUser() == "" {
		return nil, permissionV1.ErrorBadRequest("object, relation and user are required")
	}
	if err := s.relationTupleRepo.Create(ctx, req); err != nil {
		return nil, err
	}
	return &emptypb.Empty{}, nil
}

func (s *RelationTupleService) Update(ctx context.Context, req *permissionV1.UpdateRelationTupleRequest) (*emptypb.Empty, error) {
	if req == nil || req.Data == nil || req.Data.GetId() <= 0 {
		return nil, permissionV1.ErrorBadRequest("invalid parameter")
	}
	if err := s.relationTupleRepo.Update(ctx, req); err != nil {
		return nil, err
	}
	return &emptypb.Empty{}, nil
}

func (s *RelationTupleService) Delete(ctx context.Context, req *permissionV1.DeleteRelationTupleRequest) (*emptypb.Empty, error) {
	if req == nil || req.GetId() <= 0 {
		return nil, permissionV1.ErrorBadRequest("invalid parameter")
	}
	if err := s.relationTupleRepo.Delete(ctx, req); err != nil {
		return nil, err
	}
	return &emptypb.Empty{}, nil
}

func (s *RelationTupleService) Check(ctx context.Context, req *permissionV1.CheckRelationTupleRequest) (*permissionV1.CheckRelationTupleResponse, error) {
	if req == nil {
		return nil, permissionV1.ErrorBadRequest("invalid parameter")
	}
	allowed, err := s.relationTupleRepo.Check(ctx, req.GetObject(), req.GetRelation(), req.GetUser())
	if err != nil {
		return nil, err
	}
	return &permissionV1.CheckRelationTupleResponse{Allowed: allowed}, nil
}

// BulkWrite 批量写入元组（导入;重复跳过,幂等）。
func (s *RelationTupleService) BulkWrite(ctx context.Context, req *permissionV1.BulkWriteRelationTuplesRequest) (*permissionV1.BulkWriteRelationTuplesResponse, error) {
	if req == nil || len(req.GetItems()) == 0 {
		return nil, permissionV1.ErrorBadRequest("invalid parameter")
	}
	if len(req.GetItems()) > 1000 {
		return nil, permissionV1.ErrorBadRequest("too many items (max 1000 per batch)")
	}
	written, skipped, err := s.relationTupleRepo.BulkWrite(ctx, req.GetItems())
	if err != nil {
		return nil, err
	}
	return &permissionV1.BulkWriteRelationTuplesResponse{Written: written, Skipped: skipped}, nil
}

// Export 导出全部启用的元组（不分页,量大时注意）。
func (s *RelationTupleService) Export(ctx context.Context, _ *emptypb.Empty) (*permissionV1.ExportRelationTuplesResponse, error) {
	items, err := s.relationTupleRepo.ExportAll(ctx)
	if err != nil {
		return nil, err
	}
	return &permissionV1.ExportRelationTuplesResponse{Items: items}, nil
}

// ListUsersForObject 反向查询：谁对该对象拥有该关系（含组展开与 parent 继承）。
func (s *RelationTupleService) ListUsersForObject(ctx context.Context, req *permissionV1.ListUsersForObjectRequest) (*permissionV1.ListUsersForObjectResponse, error) {
	if req == nil {
		return nil, permissionV1.ErrorBadRequest("invalid parameter")
	}
	users, err := s.relationTupleRepo.ListUsersForObject(ctx, req.GetObject(), req.GetRelation())
	if err != nil {
		return nil, err
	}
	return &permissionV1.ListUsersForObjectResponse{Users: users}, nil
}
