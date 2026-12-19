package service

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/go-kratos/kratos/v2/log"
	paginationV1 "github.com/tx7do/go-crud/api/gen/go/pagination/v1"
	"github.com/tx7do/kratos-bootstrap/bootstrap"
	"google.golang.org/protobuf/types/known/emptypb"

	"go-wind-iam/app/core/service/internal/data"

	permissionV1 "go-wind-iam/api/gen/go/permission/service/v1"
)

// PermissionPolicyService 权限点动态策略（ABAC 条件收窄）管理。
//
// 策略定义（definition）是一个 JSON 对象，字段约定：
//
//	{"condition": "tenant_id == 1 && hour >= 9 && hour <= 18"}
//
// condition 为条件表达式（DSL 见 pkg/authorizer/abac.go）；空则视为无条件。
// 授权引擎装载时把同一权限点下的全部启用策略按 eval_order 升序合并，
// 条件以 && 连接（多策略同时生效）。
type PermissionPolicyService struct {
	permissionV1.UnimplementedPermissionPolicyServiceServer

	log *log.Helper

	permissionPolicyRepo *data.PermissionPolicyRepo
}

func NewPermissionPolicyService(
	ctx *bootstrap.Context,
	permissionPolicyRepo *data.PermissionPolicyRepo,
) *PermissionPolicyService {
	return &PermissionPolicyService{
		log:                  ctx.NewLoggerHelper("permission-policy/service/core-service"),
		permissionPolicyRepo: permissionPolicyRepo,
	}
}

func (s *PermissionPolicyService) List(ctx context.Context, req *paginationV1.PagingRequest) (*permissionV1.ListPermissionPolicyResponse, error) {
	resp, err := s.permissionPolicyRepo.List(ctx, req)
	if err != nil {
		return nil, err
	}

	return resp, nil
}

func (s *PermissionPolicyService) Get(ctx context.Context, req *permissionV1.GetPermissionPolicyRequest) (*permissionV1.PermissionPolicy, error) {
	resp, err := s.permissionPolicyRepo.Get(ctx, req)
	if err != nil {
		return nil, err
	}

	return resp, nil
}

func (s *PermissionPolicyService) Create(ctx context.Context, req *permissionV1.CreatePermissionPolicyRequest) (*emptypb.Empty, error) {
	if req == nil || req.Data == nil {
		return nil, permissionV1.ErrorBadRequest("invalid parameter")
	}
	if req.Data.GetPermissionId() <= 0 {
		return nil, permissionV1.ErrorBadRequest("permission_id is required")
	}
	if err := validatePolicyDefinition(req.Data.Definition); err != nil {
		return nil, err
	}

	if err := s.permissionPolicyRepo.Create(ctx, req); err != nil {
		return nil, err
	}

	return &emptypb.Empty{}, nil
}

func (s *PermissionPolicyService) Update(ctx context.Context, req *permissionV1.UpdatePermissionPolicyRequest) (*emptypb.Empty, error) {
	if req == nil || req.Data == nil {
		return nil, permissionV1.ErrorBadRequest("invalid parameter")
	}
	if req.Data.GetId() <= 0 {
		return nil, permissionV1.ErrorBadRequest("id is required")
	}
	if err := validatePolicyDefinition(req.Data.Definition); err != nil {
		return nil, err
	}

	if err := s.permissionPolicyRepo.Update(ctx, req); err != nil {
		return nil, err
	}

	return &emptypb.Empty{}, nil
}

func (s *PermissionPolicyService) Delete(ctx context.Context, req *permissionV1.DeletePermissionPolicyRequest) (*emptypb.Empty, error) {
	if req == nil || req.GetId() <= 0 {
		return nil, permissionV1.ErrorBadRequest("invalid parameter")
	}

	if err := s.permissionPolicyRepo.Delete(ctx, req); err != nil {
		return nil, err
	}

	return &emptypb.Empty{}, nil
}

// validatePolicyDefinition 校验策略定义 JSON：必须为对象，condition 若非空须为字符串。
func validatePolicyDefinition(def *string) error {
	if def == nil || strings.TrimSpace(*def) == "" {
		return nil
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(*def), &m); err != nil {
		return permissionV1.ErrorBadRequest("definition must be a JSON object: %v", err)
	}
	if cond, ok := m["condition"]; ok {
		if _, isStr := cond.(string); !isStr {
			return permissionV1.ErrorBadRequest("definition.condition must be a string")
		}
	}
	return nil
}
