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
