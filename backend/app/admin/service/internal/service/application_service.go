package service

import (
	"context"

	"google.golang.org/protobuf/types/known/emptypb"

	"github.com/go-kratos/kratos/v2/log"

	paginationV1 "github.com/tx7do/go-crud/api/gen/go/pagination/v1"
	"github.com/tx7do/go-utils/trans"
	"github.com/tx7do/kratos-bootstrap/bootstrap"

	adminV1 "go-wind-iam/api/gen/go/admin/service/v1"
	applicationV1 "go-wind-iam/api/gen/go/application/service/v1"

	"go-wind-iam/pkg/middleware/auth"
)

// ApplicationService 接入应用(OIDC client 注册表)管理 BFF。
// 接入应用即信任边界(client secret 换取用户令牌),管理面仅平台管理员。
type ApplicationService struct {
	adminV1.ApplicationServiceHTTPServer

	log *log.Helper

	applicationServiceClient applicationV1.ApplicationServiceClient
}

func NewApplicationService(
	ctx *bootstrap.Context,
	applicationServiceClient applicationV1.ApplicationServiceClient,
) *ApplicationService {
	return &ApplicationService{
		log:                      ctx.NewLoggerHelper("application/service/admin-service"),
		applicationServiceClient: applicationServiceClient,
	}
}

func (s *ApplicationService) List(ctx context.Context, req *paginationV1.PagingRequest) (*applicationV1.ListApplicationResponse, error) {
	return s.applicationServiceClient.List(ctx, req)
}

func (s *ApplicationService) Count(ctx context.Context, req *paginationV1.PagingRequest) (*applicationV1.CountApplicationResponse, error) {
	return s.applicationServiceClient.Count(ctx, req)
}

func (s *ApplicationService) Get(ctx context.Context, req *applicationV1.GetApplicationRequest) (*applicationV1.Application, error) {
	return s.applicationServiceClient.Get(ctx, req)
}

func (s *ApplicationService) Create(ctx context.Context, req *applicationV1.CreateApplicationRequest) (*applicationV1.CreateApplicationResponse, error) {
	if req == nil || req.Data == nil {
		return nil, adminV1.ErrorBadRequest("invalid parameter")
	}

	if err := requirePlatformAdmin(ctx, s.log, "application management"); err != nil {
		return nil, err
	}

	if operator, err := auth.FromContext(ctx); err == nil && operator != nil {
		req.Data.CreatedBy = trans.Ptr(operator.GetUserId())
	}

	return s.applicationServiceClient.Create(ctx, req)
}

func (s *ApplicationService) Update(ctx context.Context, req *applicationV1.UpdateApplicationRequest) (*emptypb.Empty, error) {
	if req == nil || req.Data == nil {
		return nil, adminV1.ErrorBadRequest("invalid parameter")
	}

	if err := requirePlatformAdmin(ctx, s.log, "application management"); err != nil {
		return nil, err
	}

	if operator, err := auth.FromContext(ctx); err == nil && operator != nil {
		req.Data.Id = trans.Ptr(req.GetId())
		req.Data.UpdatedBy = trans.Ptr(operator.GetUserId())
		if req.UpdateMask != nil {
			req.UpdateMask.Paths = append(req.UpdateMask.Paths, "updated_by")
		}
	}

	return s.applicationServiceClient.Update(ctx, req)
}

func (s *ApplicationService) Delete(ctx context.Context, req *applicationV1.DeleteApplicationRequest) (*emptypb.Empty, error) {
	if err := requirePlatformAdmin(ctx, s.log, "application management"); err != nil {
		return nil, err
	}

	return s.applicationServiceClient.Delete(ctx, req)
}

func (s *ApplicationService) ResetClientSecret(ctx context.Context, req *applicationV1.ResetClientSecretRequest) (*applicationV1.ResetClientSecretResponse, error) {
	if err := requirePlatformAdmin(ctx, s.log, "application management"); err != nil {
		return nil, err
	}

	return s.applicationServiceClient.ResetClientSecret(ctx, req)
}

// DebugOidcFlow 调试:模拟一次授权码流程（平台管理员;密钥明文仅本次校验使用）。
func (s *ApplicationService) DebugOidcFlow(ctx context.Context, req *applicationV1.DebugOidcFlowRequest) (*applicationV1.DebugOidcFlowResponse, error) {
	if err := requirePlatformAdmin(ctx, s.log, "application debugging"); err != nil {
		return nil, err
	}

	return s.applicationServiceClient.DebugOidcFlow(ctx, req)
}
