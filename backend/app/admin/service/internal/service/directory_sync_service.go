package service

import (
	"context"

	"github.com/go-kratos/kratos/v2/log"
	"github.com/tx7do/kratos-bootstrap/bootstrap"
	"google.golang.org/protobuf/types/known/emptypb"

	adminV1 "go-wind-iam/api/gen/go/admin/service/v1"
	identityV1 "go-wind-iam/api/gen/go/identity/service/v1"
)

// DirectorySyncService 目录同步 BFF（LDAP / AD 惰性导入）。
//
// 同步引擎在 core 的 DirectorySyncService；这里只做鉴权收敛与转发。
type DirectorySyncService struct {
	adminV1.DirectorySyncServiceHTTPServer

	log *log.Helper

	client identityV1.DirectorySyncServiceClient
}

func NewDirectorySyncService(
	ctx *bootstrap.Context,
	client identityV1.DirectorySyncServiceClient,
) *DirectorySyncService {
	return &DirectorySyncService{
		log:    log.NewHelper(log.With(ctx.GetLogger(), "module", "directory-sync/service/admin-service")),
		client: client,
	}
}

// ListDirectoryConnectors 已注册的连接器名称。
func (s *DirectorySyncService) ListDirectoryConnectors(ctx context.Context, _ *emptypb.Empty) (*adminV1.ListDirectoryConnectorsResponse, error) {
	resp, err := s.client.ListDirectoryConnectors(ctx, &emptypb.Empty{})
	if err != nil {
		return nil, err
	}
	return &adminV1.ListDirectoryConnectorsResponse{Names: resp.GetNames()}, nil
}

// SyncDirectory 触发一次目录同步。
func (s *DirectorySyncService) SyncDirectory(ctx context.Context, req *adminV1.SyncDirectoryRequest) (*adminV1.SyncDirectoryResponse, error) {
	resp, err := s.client.SyncDirectory(ctx, &identityV1.SyncDirectoryRequest{
		TenantId:   tenantIDFromOperator(ctx),
		ProviderId: req.GetProviderId(),
		Full:       req.GetFull(),
	})
	if err != nil {
		return nil, err
	}
	return &adminV1.SyncDirectoryResponse{
		OrgUnitsCreated: resp.GetOrgUnitsCreated(),
		OrgUnitsUpdated: resp.GetOrgUnitsUpdated(),
		UsersCreated:    resp.GetUsersCreated(),
		UsersUpdated:    resp.GetUsersUpdated(),
		UsersDisabled:   resp.GetUsersDisabled(),
		LinksCreated:    resp.GetLinksCreated(),
		Errors:          resp.GetErrors(),
	}, nil
}
