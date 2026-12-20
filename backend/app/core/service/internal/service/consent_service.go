package service

import (
	"context"

	"github.com/go-kratos/kratos/v2/log"
	"github.com/tx7do/kratos-bootstrap/bootstrap"
	"google.golang.org/protobuf/types/known/emptypb"

	monitorV1 "go-wind-iam/api/gen/go/monitor/service/v1"

	auth "go-wind-iam/pkg/middleware/auth"
)

// ConsentService 授权同意自助管理：用户查看/撤销自己给第三方应用的授权。
type ConsentService struct {
	monitorV1.UnimplementedConsentServiceServer

	log  *log.Helper
	oidc *OidcService
}

func NewConsentService(
	ctx *bootstrap.Context,
	oidc *OidcService,
) *ConsentService {
	return &ConsentService{
		log:  ctx.NewLoggerHelper("consent/service/core-service"),
		oidc: oidc,
	}
}

func (s *ConsentService) ListMyAuthorizedApps(ctx context.Context, _ *emptypb.Empty) (*monitorV1.ListMyAuthorizedAppsResponse, error) {
	operator, err := auth.FromContext(ctx)
	if err != nil {
		return nil, monitorV1.ErrorMonitorAlertUnauthorized("authentication required")
	}

	consents, err := s.oidc.ListConsents(ctx, int64(operator.GetTenantId()), int64(operator.GetUserId()))
	if err != nil {
		s.log.Errorf("list consents for user [%d] failed: %s", operator.GetUserId(), err.Error())
		return nil, monitorV1.ErrorMonitorAlertInternalError("list authorized apps failed")
	}

	out := &monitorV1.ListMyAuthorizedAppsResponse{Items: []*monitorV1.AuthorizedApp{}}
	for _, c := range consents {
		item := &monitorV1.AuthorizedApp{
			ClientId:  c.ClientID,
			Scope:     c.Scope,
			GrantedAt: tsOrNil(&c.GrantedAt),
		}
		if app, aerr := s.oidc.ApplicationRepo().GetByClientID(ctx, c.ClientID); aerr == nil && app != nil {
			item.AppName = app.Name
			item.LogoUrl = derefStr(app.LogoURL)
		} else {
			// 应用已删除：仍展示记录，名称退化为 client_id
			item.AppName = c.ClientID
		}
		out.Items = append(out.Items, item)
	}
	return out, nil
}

func (s *ConsentService) RevokeMyAuthorizedApp(ctx context.Context, req *monitorV1.RevokeMyAuthorizedAppRequest) (*emptypb.Empty, error) {
	operator, err := auth.FromContext(ctx)
	if err != nil {
		return nil, monitorV1.ErrorMonitorAlertUnauthorized("authentication required")
	}
	if req.GetClientId() == "" {
		return nil, monitorV1.ErrorMonitorAlertBadRequest("client_id is required")
	}

	ok, err := s.oidc.RevokeConsent(ctx, int64(operator.GetTenantId()), int64(operator.GetUserId()), req.GetClientId())
	if err != nil {
		s.log.Errorf("revoke consent [%s] for user [%d] failed: %s", req.GetClientId(), operator.GetUserId(), err.Error())
		return nil, monitorV1.ErrorMonitorAlertInternalError("revoke authorized app failed")
	}
	if !ok {
		return nil, monitorV1.ErrorMonitorAlertNotFound("authorization not found")
	}

	s.log.Infof("consent revoked: user [%d] revoked app [%s]", operator.GetUserId(), req.GetClientId())
	return &emptypb.Empty{}, nil
}

