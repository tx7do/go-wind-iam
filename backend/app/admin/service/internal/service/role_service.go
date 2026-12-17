package service

import (
	"context"

	"github.com/go-kratos/kratos/v2/log"
	paginationV1 "github.com/tx7do/go-crud/api/gen/go/pagination/v1"
	"github.com/tx7do/go-utils/trans"
	"github.com/tx7do/kratos-bootstrap/bootstrap"
	"go-wind-iam/pkg/authorizer"
	"google.golang.org/protobuf/types/known/emptypb"

	adminV1 "go-wind-iam/api/gen/go/admin/service/v1"
	identityV1 "go-wind-iam/api/gen/go/identity/service/v1"
	permissionV1 "go-wind-iam/api/gen/go/permission/service/v1"

	"go-wind-iam/pkg/middleware/auth"
	"go-wind-iam/pkg/utils"
)

type RoleService struct {
	adminV1.RoleServiceHTTPServer

	log *log.Helper

	// authorizer 角色变更后热更新授权引擎策略(装载来自 core 的端点快照)。
	// 为 nil(如测试装配)时跳过热更新,不阻塞主流程。
	authorizer *authorizer.Authorizer

	roleServiceClient   permissionV1.RoleServiceClient
	tenantServiceClient identityV1.TenantServiceClient
}

func NewRoleService(
	ctx *bootstrap.Context,
	authorizer *authorizer.Authorizer,
	roleServiceClient permissionV1.RoleServiceClient,
	tenantServiceClient identityV1.TenantServiceClient,
) *RoleService {
	l := log.NewHelper(log.With(ctx.GetLogger(), "module", "role/service/admin-service"))
	return &RoleService{
		log:                 l,
		authorizer:          authorizer,
		roleServiceClient:   roleServiceClient,
		tenantServiceClient: tenantServiceClient,
	}
}

// resetPolicies 角色或其权限绑定变更后重载授权引擎策略(失败仅记日志,
// 不回滚业务变更;下次变更会再次触发)。
func (s *RoleService) resetPolicies(ctx context.Context) {
	if s.authorizer == nil {
		return
	}
	if err := s.authorizer.ResetPolicies(ctx); err != nil {
		s.log.Errorf("reset policies error: %v", err)
	}
}

func (s *RoleService) List(ctx context.Context, req *paginationV1.PagingRequest) (*permissionV1.ListRoleResponse, error) {
	resp, err := s.roleServiceClient.List(ctx, req)
	if err != nil {
		return nil, err
	}

	return resp, nil
}

func (s *RoleService) Count(ctx context.Context, req *paginationV1.PagingRequest) (*permissionV1.CountRoleResponse, error) {
	return s.roleServiceClient.Count(ctx, req)
}

func (s *RoleService) Get(ctx context.Context, req *permissionV1.GetRoleRequest) (*permissionV1.Role, error) {
	resp, err := s.roleServiceClient.Get(ctx, req)
	if err != nil {
		return nil, err
	}

	return resp, nil
}

func (s *RoleService) Create(ctx context.Context, req *permissionV1.CreateRoleRequest) (*emptypb.Empty, error) {
	if req == nil || req.Data == nil {
		return nil, adminV1.ErrorBadRequest("invalid request")
	}

	operator, err := auth.FromContext(ctx)
	if err != nil {
		return nil, err
	}

	req.Data.CreatedBy = trans.Ptr(operator.GetUserId())

	if operator.GetTenantId() > 0 && req.Data.GetType() != permissionV1.Role_TENANT {
		req.Data.Type = trans.Ptr(permissionV1.Role_TENANT)
	}

	_, err = s.roleServiceClient.Create(ctx, req)
	if err == nil {
		s.resetPolicies(ctx)
	}

	return &emptypb.Empty{}, err
}

func (s *RoleService) Update(ctx context.Context, req *permissionV1.UpdateRoleRequest) (*emptypb.Empty, error) {
	if req == nil || req.Data == nil {
		return nil, adminV1.ErrorBadRequest("invalid request")
	}

	operator, err := auth.FromContext(ctx)
	if err != nil {
		return nil, err
	}

	req.Data.Id = trans.Ptr(req.GetId())

	req.Data.UpdatedBy = trans.Ptr(operator.GetUserId())
	if req.UpdateMask != nil {
		req.UpdateMask.Paths = append(req.UpdateMask.Paths, "updated_by")
	}

	if operator.GetTenantId() > 0 && req.Data.GetType() != permissionV1.Role_TENANT {
		req.Data.Type = trans.Ptr(permissionV1.Role_TENANT)
	}

	r, err := s.roleServiceClient.Get(ctx, &permissionV1.GetRoleRequest{
		QueryBy: &permissionV1.GetRoleRequest_Id{
			Id: req.Data.GetId(),
		},
	})
	if err != nil {
		return nil, err
	}

	// 非系统管理员禁止修改系统角色
	if r.GetType() == permissionV1.Role_SYSTEM && operator.GetTenantId() > 0 {
		return nil, adminV1.ErrorForbidden("no permission to update system role")
	}

	// 保护角色字段不可修改
	if r.GetIsProtected() {
		if len(req.GetUpdateMask().Paths) > 0 {
			req.GetUpdateMask().Paths = utils.FilterBlacklist(req.GetUpdateMask().Paths, []string{
				"is_protected",
				"type",
				"status",
				"code",
			})
		} else {
			req.Data.IsProtected = nil
			req.Data.Type = nil
			req.Data.Status = nil
			req.Data.Code = nil
		}
	}

	if _, err = s.roleServiceClient.Update(ctx, req); err != nil {
		return &emptypb.Empty{}, err
	}
	s.resetPolicies(ctx)

	return &emptypb.Empty{}, nil
}

func (s *RoleService) Delete(ctx context.Context, req *permissionV1.DeleteRoleRequest) (*emptypb.Empty, error) {
	if req == nil {
		return nil, adminV1.ErrorBadRequest("invalid request")
	}

	if _, err := s.roleServiceClient.Delete(ctx, req); err != nil {
		return &emptypb.Empty{}, err
	}
	s.resetPolicies(ctx)

	return &emptypb.Empty{}, nil
}
