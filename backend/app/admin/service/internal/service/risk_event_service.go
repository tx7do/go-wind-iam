package service

import (
	"context"

	"github.com/go-kratos/kratos/v2/log"
	"github.com/tx7do/kratos-bootstrap/bootstrap"

	paginationV1 "github.com/tx7do/go-crud/api/gen/go/pagination/v1"

	adminV1 "go-wind-iam/api/gen/go/admin/service/v1"
	authenticationV1 "go-wind-iam/api/gen/go/authentication/service/v1"
)

// RiskEventService 风控判定事件管理 BFF（事实源 core 的 sys_risk_events,这里代理）。
type RiskEventService struct {
	adminV1.RiskEventServiceHTTPServer

	log *log.Helper

	authenticationServiceClient authenticationV1.AuthenticationServiceClient
}

func NewRiskEventService(
	ctx *bootstrap.Context,
	authenticationServiceClient authenticationV1.AuthenticationServiceClient,
) *RiskEventService {
	return &RiskEventService{
		log:                         ctx.NewLoggerHelper("risk-event/service/admin-service"),
		authenticationServiceClient: authenticationServiceClient,
	}
}

// List 查询风控判定事件（分页,过滤经 paging 的 query/filter 传递）。
func (s *RiskEventService) List(ctx context.Context, req *paginationV1.PagingRequest) (*authenticationV1.ListRiskEventsResponse, error) {
	return s.authenticationServiceClient.ListRiskEvents(ctx, req)
}
