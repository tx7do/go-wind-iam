package service

import (
	"context"

	"github.com/go-kratos/kratos/v2/log"
	"github.com/tx7do/kratos-bootstrap/bootstrap"

	paginationV1 "github.com/tx7do/go-crud/api/gen/go/pagination/v1"
	"google.golang.org/protobuf/types/known/emptypb"

	"go-wind-iam/app/core/service/internal/data"

	permissionV1 "go-wind-iam/api/gen/go/permission/service/v1"
	resourceV1 "go-wind-iam/api/gen/go/resource/service/v1"

	"go-wind-iam/pkg/constants"
	appViewer "go-wind-iam/pkg/entgo/viewer"
)

type ApiService struct {
	resourceV1.UnimplementedApiServiceServer

	log *log.Helper

	apiRepo        *data.ApiRepo
	permissionRepo *data.PermissionRepo
}

func NewApiService(
	ctx *bootstrap.Context,
	repo *data.ApiRepo,
	permissionRepo *data.PermissionRepo,
) *ApiService {
	svc := &ApiService{
		log:            ctx.NewLoggerHelper("api/service/core-service"),
		apiRepo:        repo,
		permissionRepo: permissionRepo,
	}

	svc.init()

	return svc
}

func (s *ApiService) init() {
}

func (s *ApiService) List(ctx context.Context, req *paginationV1.PagingRequest) (*resourceV1.ListApiResponse, error) {
	return s.apiRepo.List(ctx, req)
}

func (s *ApiService) Count(ctx context.Context, req *paginationV1.PagingRequest) (*resourceV1.CountApiResponse, error) {
	return s.apiRepo.Count(ctx, req)
}

func (s *ApiService) Get(ctx context.Context, req *resourceV1.GetApiRequest) (*resourceV1.Api, error) {
	return s.apiRepo.Get(ctx, req)
}

func (s *ApiService) Create(ctx context.Context, req *resourceV1.CreateApiRequest) (*emptypb.Empty, error) {
	if req.Data == nil {
		return nil, resourceV1.ErrorBadRequest("invalid parameter")
	}

	if err := s.apiRepo.Create(ctx, req); err != nil {
		return nil, err
	}

	return &emptypb.Empty{}, nil
}

func (s *ApiService) Update(ctx context.Context, req *resourceV1.UpdateApiRequest) (*emptypb.Empty, error) {
	if req.Data == nil {
		return nil, resourceV1.ErrorBadRequest("invalid parameter")
	}

	if err := s.apiRepo.Update(ctx, req); err != nil {
		return nil, err
	}

	return &emptypb.Empty{}, nil
}

func (s *ApiService) Delete(ctx context.Context, req *resourceV1.DeleteApiRequest) (*emptypb.Empty, error) {
	if err := s.apiRepo.Delete(ctx, req); err != nil {
		return nil, err
	}

	return &emptypb.Empty{}, nil
}

func (s *ApiService) SyncApis(ctx context.Context, req *resourceV1.SyncApisRequest) (*emptypb.Empty, error) {
	if err := s.apiRepo.BatchCreate(ctx, req.GetApis()); err != nil {
		return nil, err
	}

	// 同步即收敛：端点全集变化后，把两个模板权限的端点绑定刷新到语义化全集
	// （平台管理员 = 全部端点；租户管理员 = 全集 − 平台专属黑名单）。
	// 权限尚未播种（极早期）时静默跳过，届时 createDefaultPermissions 会按
	// 当时的全集绑定。失败仅记日志，不阻断同步结果。
	s.resyncTemplatePermissionBindings(appViewer.NewSystemViewerContext(ctx))

	return &emptypb.Empty{}, nil
}

// resyncTemplatePermissionBindings 重建 sys:platform_admin / sys:tenant_manager
// 两个模板权限的 API 端点绑定（先清后绑；绑定存 (path, method) 快照）。
func (s *ApiService) resyncTemplatePermissionBindings(ctx context.Context) {
	apis, err := s.apiRepo.ListAll(ctx)
	if err != nil {
		s.log.Errorf("resync template bindings: list apis failed: %s", err.Error())
		return
	}
	allApiIDs := make([]int64, 0, len(apis))
	tenantApiIDs := make([]int64, 0, len(apis))
	for _, a := range apis {
		allApiIDs = append(allApiIDs, a.GetId())
		if !constants.IsTenantManagerDeniedApiPath(a.GetPath()) {
			tenantApiIDs = append(tenantApiIDs, a.GetId())
		}
	}

	bindings := map[string][]int64{
		constants.SystemPlatformAdminPermissionCode: allApiIDs,
		constants.SystemTenantManagerPermissionCode: tenantApiIDs,
	}
	for code, apiIDs := range bindings {
		perm, err := s.permissionRepo.Get(ctx, &permissionV1.GetPermissionRequest{
			QueryBy: &permissionV1.GetPermissionRequest_Code{Code: code},
		})
		if err != nil {
			// 权限未播种：跳过（播种链会按当时的全集绑定）
			continue
		}

		if err = s.permissionRepo.DeletePermissionApis(ctx, perm.GetId()); err != nil {
			s.log.Errorf("resync template bindings [%s]: clean old bindings failed: %s", code, err.Error())
			continue
		}
		if err = s.permissionRepo.AssignApis(ctx, perm.GetId(), apiIDs); err != nil {
			s.log.Errorf("resync template bindings [%s]: assign apis failed: %s", code, err.Error())
		} else {
			s.log.Infof("resynced template permission [%s] with [%d] api endpoints", code, len(apiIDs))
		}
	}
}
