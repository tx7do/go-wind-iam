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

// PermissionPolicyService 权限策略（ABAC 条件收窄）管理 BFF。
type PermissionPolicyService struct {
	adminV1.PermissionPolicyServiceHTTPServer

	log *log.Helper

	permissionPolicyServiceClient permissionV1.PermissionPolicyServiceClient
	roleService                   *RoleService
}

func NewPermissionPolicyService(
	ctx *bootstrap.Context,
	permissionPolicyServiceClient permissionV1.PermissionPolicyServiceClient,
	roleService *RoleService,
) *PermissionPolicyService {
	return &PermissionPolicyService{
		log:                           ctx.NewLoggerHelper("permission-policy/service/admin-service"),
		permissionPolicyServiceClient: permissionPolicyServiceClient,
		roleService:                   roleService,
	}
}

func (s *PermissionPolicyService) List(ctx context.Context, req *paginationV1.PagingRequest) (*permissionV1.ListPermissionPolicyResponse, error) {
	return s.permissionPolicyServiceClient.List(ctx, req)
}

func (s *PermissionPolicyService) Get(ctx context.Context, req *permissionV1.GetPermissionPolicyRequest) (*permissionV1.PermissionPolicy, error) {
	return s.permissionPolicyServiceClient.Get(ctx, req)
}

func (s *PermissionPolicyService) Create(ctx context.Context, req *permissionV1.CreatePermissionPolicyRequest) (*emptypb.Empty, error) {
	if req.GetData() == nil {
		return nil, adminV1.ErrorBadRequest("invalid parameter")
	}
	resp, err := s.permissionPolicyServiceClient.Create(ctx, req)
	if err != nil {
		return nil, err
	}
	// 策略变更后重载授权引擎（ABAC 条件即时生效）。
	s.roleService.resetPolicies(ctx)
	return resp, nil
}

func (s *PermissionPolicyService) Update(ctx context.Context, req *permissionV1.UpdatePermissionPolicyRequest) (*emptypb.Empty, error) {
	if req.GetData() == nil || req.GetData().GetId() <= 0 {
		return nil, adminV1.ErrorBadRequest("invalid parameter")
	}
	resp, err := s.permissionPolicyServiceClient.Update(ctx, req)
	if err != nil {
		return nil, err
	}
	s.roleService.resetPolicies(ctx)
	return resp, nil
}

func (s *PermissionPolicyService) Delete(ctx context.Context, req *permissionV1.DeletePermissionPolicyRequest) (*emptypb.Empty, error) {
	if req.GetId() <= 0 {
		return nil, adminV1.ErrorBadRequest("invalid parameter")
	}
	resp, err := s.permissionPolicyServiceClient.Delete(ctx, req)
	if err != nil {
		return nil, err
	}
	s.roleService.resetPolicies(ctx)
	return resp, nil
}
