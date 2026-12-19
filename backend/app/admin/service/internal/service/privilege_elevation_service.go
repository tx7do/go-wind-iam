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

// PrivilegeElevationService 特权激活（JIT / PIM 式）管理 BFF。
type PrivilegeElevationService struct {
	adminV1.PrivilegeElevationServiceHTTPServer

	log *log.Helper

	privilegeElevationServiceClient permissionV1.PrivilegeElevationServiceClient
	roleService                     *RoleService
}

func NewPrivilegeElevationService(
	ctx *bootstrap.Context,
	privilegeElevationServiceClient permissionV1.PrivilegeElevationServiceClient,
	roleService *RoleService,
) *PrivilegeElevationService {
	return &PrivilegeElevationService{
		log:                             ctx.NewLoggerHelper("privilege-elevation/service/admin-service"),
		privilegeElevationServiceClient: privilegeElevationServiceClient,
		roleService:                     roleService,
	}
}

func (s *PrivilegeElevationService) List(ctx context.Context, req *paginationV1.PagingRequest) (*permissionV1.ListPrivilegeElevationResponse, error) {
	return s.privilegeElevationServiceClient.List(ctx, req)
}

func (s *PrivilegeElevationService) Get(ctx context.Context, req *permissionV1.GetPrivilegeElevationRequest) (*permissionV1.PrivilegeElevation, error) {
	if req.GetId() <= 0 {
		return nil, adminV1.ErrorBadRequest("invalid parameter")
	}
	return s.privilegeElevationServiceClient.Get(ctx, req)
}

func (s *PrivilegeElevationService) Create(ctx context.Context, req *permissionV1.CreatePrivilegeElevationRequest) (*permissionV1.PrivilegeElevation, error) {
	if req.GetData() == nil {
		return nil, adminV1.ErrorBadRequest("invalid parameter")
	}
	resp, err := s.privilegeElevationServiceClient.Create(ctx, req)
	if err != nil {
		return nil, err
	}
	s.roleService.resetPolicies(ctx)
	return resp, nil
}

func (s *PrivilegeElevationService) Approve(ctx context.Context, req *permissionV1.ApprovePrivilegeElevationRequest) (*emptypb.Empty, error) {
	if req.GetId() <= 0 {
		return nil, adminV1.ErrorBadRequest("invalid parameter")
	}
	resp, err := s.privilegeElevationServiceClient.Approve(ctx, req)
	if err != nil {
		return nil, err
	}
	s.roleService.resetPolicies(ctx)
	return resp, nil
}

func (s *PrivilegeElevationService) Revoke(ctx context.Context, req *permissionV1.RevokePrivilegeElevationRequest) (*emptypb.Empty, error) {
	if req.GetId() <= 0 {
		return nil, adminV1.ErrorBadRequest("invalid parameter")
	}
	resp, err := s.privilegeElevationServiceClient.Revoke(ctx, req)
	if err != nil {
		return nil, err
	}
	s.roleService.resetPolicies(ctx)
	return resp, nil
}

func (s *PrivilegeElevationService) ListActiveForUser(ctx context.Context, req *permissionV1.ListActivePrivilegeElevationsRequest) (*permissionV1.ListPrivilegeElevationResponse, error) {
	if req.GetUserId() <= 0 {
		return nil, adminV1.ErrorBadRequest("invalid parameter")
	}
	return s.privilegeElevationServiceClient.ListActiveForUser(ctx, req)
}

func (s *PrivilegeElevationService) Expire(ctx context.Context, req *permissionV1.ExpirePrivilegeElevationsRequest) (*permissionV1.ExpirePrivilegeElevationsResponse, error) {
	resp, err := s.privilegeElevationServiceClient.Expire(ctx, req)
	if err != nil {
		return nil, err
	}
	s.roleService.resetPolicies(ctx)
	return resp, nil
}
