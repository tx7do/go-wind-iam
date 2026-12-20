package service

import (
	"context"

	"github.com/go-kratos/kratos/v2/log"
	"github.com/tx7do/kratos-bootstrap/bootstrap"
	"google.golang.org/protobuf/types/known/emptypb"

	adminV1 "go-wind-iam/api/gen/go/admin/service/v1"
	authenticationV1 "go-wind-iam/api/gen/go/authentication/service/v1"
)

// ApiTokenService Scoped 管理 API 令牌的 admin BFF 门面（HTTP → core gRPC）。
type ApiTokenService struct {
	adminV1.ApiTokenServiceHTTPServer

	log              *log.Helper
	apiTokenClient   authenticationV1.ApiTokenServiceClient
}

func NewApiTokenService(
	ctx *bootstrap.Context,
	apiTokenClient authenticationV1.ApiTokenServiceClient,
) *ApiTokenService {
	return &ApiTokenService{
		log:            ctx.NewLoggerHelper("api-token/service/admin-service"),
		apiTokenClient: apiTokenClient,
	}
}

// Create 创建令牌（明文只在响应里返回一次）。
func (s *ApiTokenService) Create(ctx context.Context, req *authenticationV1.CreateApiTokenRequest) (*authenticationV1.CreateApiTokenResponse, error) {
	return s.apiTokenClient.Create(ctx, req)
}

// List 列令牌。
func (s *ApiTokenService) List(ctx context.Context, req *authenticationV1.ListApiTokensRequest) (*authenticationV1.ListApiTokensResponse, error) {
	return s.apiTokenClient.List(ctx, req)
}

// Delete 删除令牌。
func (s *ApiTokenService) Delete(ctx context.Context, req *authenticationV1.DeleteApiTokenRequest) (*emptypb.Empty, error) {
	return s.apiTokenClient.Delete(ctx, req)
}

// UpdateStatus 启/停令牌。
func (s *ApiTokenService) UpdateStatus(ctx context.Context, req *authenticationV1.UpdateApiTokenStatusRequest) (*emptypb.Empty, error) {
	return s.apiTokenClient.UpdateStatus(ctx, req)
}
