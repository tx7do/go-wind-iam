package service

import (
	"context"

	"github.com/go-kratos/kratos/v2/log"
	paginationV1 "github.com/tx7do/go-crud/api/gen/go/pagination/v1"
	"github.com/tx7do/kratos-bootstrap/bootstrap"
	"google.golang.org/protobuf/types/known/emptypb"

	adminV1 "go-wind-iam/api/gen/go/admin/service/v1"
	permissionV1 "go-wind-iam/api/gen/go/permission/service/v1"
)

// RelationTupleService 关系元组（ReBAC / Zanzibar 子集）管理 BFF。
type RelationTupleService struct {
	adminV1.RelationTupleServiceHTTPServer

	log *log.Helper

	relationTupleServiceClient permissionV1.RelationTupleServiceClient
	roleService                *RoleService
}

func NewRelationTupleService(
	ctx *bootstrap.Context,
	relationTupleServiceClient permissionV1.RelationTupleServiceClient,
	roleService *RoleService,
) *RelationTupleService {
	return &RelationTupleService{
		log:                        ctx.NewLoggerHelper("relation-tuple/service/admin-service"),
		relationTupleServiceClient: relationTupleServiceClient,
		roleService:                roleService,
	}
}

func (s *RelationTupleService) List(ctx context.Context, req *paginationV1.PagingRequest) (*permissionV1.ListRelationTupleResponse, error) {
	return s.relationTupleServiceClient.List(ctx, req)
}

func (s *RelationTupleService) Get(ctx context.Context, req *permissionV1.GetRelationTupleRequest) (*permissionV1.RelationTuple, error) {
	return s.relationTupleServiceClient.Get(ctx, req)
}

func (s *RelationTupleService) Create(ctx context.Context, req *permissionV1.CreateRelationTupleRequest) (*emptypb.Empty, error) {
	if req.GetData() == nil {
		return nil, adminV1.ErrorBadRequest("invalid parameter")
	}
	resp, err := s.relationTupleServiceClient.Create(ctx, req)
	if err != nil {
		return nil, err
	}
	s.roleService.resetPolicies(ctx)
	return resp, nil
}

func (s *RelationTupleService) Update(ctx context.Context, req *permissionV1.UpdateRelationTupleRequest) (*emptypb.Empty, error) {
	if req.GetData() == nil || req.GetData().GetId() <= 0 {
		return nil, adminV1.ErrorBadRequest("invalid parameter")
	}
	resp, err := s.relationTupleServiceClient.Update(ctx, req)
	if err != nil {
		return nil, err
	}
	s.roleService.resetPolicies(ctx)
	return resp, nil
}

func (s *RelationTupleService) Delete(ctx context.Context, req *permissionV1.DeleteRelationTupleRequest) (*emptypb.Empty, error) {
	if req.GetId() <= 0 {
		return nil, adminV1.ErrorBadRequest("invalid parameter")
	}
	resp, err := s.relationTupleServiceClient.Delete(ctx, req)
	if err != nil {
		return nil, err
	}
	s.roleService.resetPolicies(ctx)
	return resp, nil
}

func (s *RelationTupleService) Check(ctx context.Context, req *permissionV1.CheckRelationTupleRequest) (*permissionV1.CheckRelationTupleResponse, error) {
	if req.GetObject() == "" || req.GetRelation() == "" || req.GetUser() == "" {
		return nil, adminV1.ErrorBadRequest("invalid parameter")
	}
	return s.relationTupleServiceClient.Check(ctx, req)
}
