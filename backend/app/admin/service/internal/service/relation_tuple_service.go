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

// ── 批量导入 / 导出 / 反向查询 ──

// BulkWrite 批量写入元组（导入;重复跳过,幂等）。
func (s *RelationTupleService) BulkWrite(ctx context.Context, req *permissionV1.BulkWriteRelationTuplesRequest) (*permissionV1.BulkWriteRelationTuplesResponse, error) {
	if req == nil || len(req.GetItems()) == 0 {
		return nil, adminV1.ErrorBadRequest("invalid parameter")
	}
	return s.relationTupleServiceClient.BulkWrite(ctx, req)
}

// Export 导出全部启用的元组。
func (s *RelationTupleService) Export(ctx context.Context, _ *emptypb.Empty) (*permissionV1.ExportRelationTuplesResponse, error) {
	return s.relationTupleServiceClient.Export(ctx, &emptypb.Empty{})
}

// ListUsersForObject 反向查询：谁对该对象拥有该关系。
func (s *RelationTupleService) ListUsersForObject(ctx context.Context, req *permissionV1.ListUsersForObjectRequest) (*permissionV1.ListUsersForObjectResponse, error) {
	if req == nil || req.GetObject() == "" || req.GetRelation() == "" {
		return nil, adminV1.ErrorBadRequest("object and relation are required")
	}
	return s.relationTupleServiceClient.ListUsersForObject(ctx, req)
}
