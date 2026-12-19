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

// DynamicGroupService 动态组管理 BFF。
type DynamicGroupService struct {
	adminV1.DynamicGroupServiceHTTPServer

	log *log.Helper

	dynamicGroupServiceClient permissionV1.DynamicGroupServiceClient
	roleService               *RoleService
}

func NewDynamicGroupService(
	ctx *bootstrap.Context,
	dynamicGroupServiceClient permissionV1.DynamicGroupServiceClient,
	roleService *RoleService,
) *DynamicGroupService {
	return &DynamicGroupService{
		log:                       ctx.NewLoggerHelper("dynamic-group/service/admin-service"),
		dynamicGroupServiceClient: dynamicGroupServiceClient,
		roleService:               roleService,
	}
}

func (s *DynamicGroupService) List(ctx context.Context, req *paginationV1.PagingRequest) (*permissionV1.ListDynamicGroupResponse, error) {
	return s.dynamicGroupServiceClient.List(ctx, req)
}

func (s *DynamicGroupService) Get(ctx context.Context, req *permissionV1.GetDynamicGroupRequest) (*permissionV1.DynamicGroup, error) {
	return s.dynamicGroupServiceClient.Get(ctx, req)
}

func (s *DynamicGroupService) Create(ctx context.Context, req *permissionV1.CreateDynamicGroupRequest) (*emptypb.Empty, error) {
	if req.GetData() == nil {
		return nil, adminV1.ErrorBadRequest("invalid parameter")
	}
	resp, err := s.dynamicGroupServiceClient.Create(ctx, req)
	if err != nil {
		return nil, err
	}
	s.roleService.resetPolicies(ctx)
	return resp, nil
}

func (s *DynamicGroupService) Update(ctx context.Context, req *permissionV1.UpdateDynamicGroupRequest) (*emptypb.Empty, error) {
	if req.GetData() == nil || req.GetData().GetId() <= 0 {
		return nil, adminV1.ErrorBadRequest("invalid parameter")
	}
	resp, err := s.dynamicGroupServiceClient.Update(ctx, req)
	if err != nil {
		return nil, err
	}
	s.roleService.resetPolicies(ctx)
	return resp, nil
}

func (s *DynamicGroupService) Delete(ctx context.Context, req *permissionV1.DeleteDynamicGroupRequest) (*emptypb.Empty, error) {
	if req.GetId() <= 0 {
		return nil, adminV1.ErrorBadRequest("invalid parameter")
	}
	resp, err := s.dynamicGroupServiceClient.Delete(ctx, req)
	if err != nil {
		return nil, err
	}
	s.roleService.resetPolicies(ctx)
	return resp, nil
}

func (s *DynamicGroupService) Reconcile(ctx context.Context, req *permissionV1.ReconcileDynamicGroupRequest) (*permissionV1.ReconcileDynamicGroupResponse, error) {
	if req.GetId() <= 0 {
		return nil, adminV1.ErrorBadRequest("invalid parameter")
	}
	resp, err := s.dynamicGroupServiceClient.Reconcile(ctx, req)
	if err != nil {
		return nil, err
	}
	s.roleService.resetPolicies(ctx)
	return resp, nil
}

func (s *DynamicGroupService) ReconcileAll(ctx context.Context, req *permissionV1.ReconcileAllDynamicGroupsRequest) (*permissionV1.ReconcileAllDynamicGroupsResponse, error) {
	resp, err := s.dynamicGroupServiceClient.ReconcileAll(ctx, req)
	if err != nil {
		return nil, err
	}
	s.roleService.resetPolicies(ctx)
	return resp, nil
}

func (s *DynamicGroupService) Preview(ctx context.Context, req *permissionV1.PreviewDynamicGroupRequest) (*permissionV1.PreviewDynamicGroupResponse, error) {
	if req.GetRule() == "" {
		return nil, adminV1.ErrorBadRequest("invalid parameter")
	}
	return s.dynamicGroupServiceClient.Preview(ctx, req)
}

func (s *DynamicGroupService) ListGroupsForUser(ctx context.Context, req *permissionV1.ListDynamicGroupsForUserRequest) (*permissionV1.ListDynamicGroupsForUserResponse, error) {
	if req.GetUserId() <= 0 {
		return nil, adminV1.ErrorBadRequest("invalid parameter")
	}
	return s.dynamicGroupServiceClient.ListGroupsForUser(ctx, req)
}

func (s *DynamicGroupService) ReconcileUser(ctx context.Context, req *permissionV1.ReconcileDynamicGroupUserRequest) (*permissionV1.ReconcileDynamicGroupUserResponse, error) {
	if req.GetUserId() <= 0 {
		return nil, adminV1.ErrorBadRequest("invalid parameter")
	}
	resp, err := s.dynamicGroupServiceClient.ReconcileUser(ctx, req)
	if err != nil {
		return nil, err
	}
	s.roleService.resetPolicies(ctx)
	return resp, nil
}
