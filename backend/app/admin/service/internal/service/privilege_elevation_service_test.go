package service

import (
	"context"
	"testing"

	"github.com/go-kratos/kratos/v2/log"
	"github.com/stretchr/testify/require"

	adminV1 "go-wind-iam/api/gen/go/admin/service/v1"
	permissionV1 "go-wind-iam/api/gen/go/permission/service/v1"
)

func newTestPrivilegeElevationService() *PrivilegeElevationService {
	return &PrivilegeElevationService{log: log.NewHelper(log.DefaultLogger)}
}

func TestPrivilegeElevationService_BFFValidation(t *testing.T) {
	svc := newTestPrivilegeElevationService()
	ctx := context.Background()

	_, err := svc.Get(ctx, nil)
	require.Error(t, err)

	_, err = svc.Get(ctx, &permissionV1.GetPrivilegeElevationRequest{})
	require.True(t, adminV1.IsBadRequest(err))

	_, err = svc.Create(ctx, nil)
	require.True(t, adminV1.IsBadRequest(err))

	_, err = svc.Create(ctx, &permissionV1.CreatePrivilegeElevationRequest{})
	require.True(t, adminV1.IsBadRequest(err))

	_, err = svc.Approve(ctx, nil)
	require.True(t, adminV1.IsBadRequest(err))

	_, err = svc.Approve(ctx, &permissionV1.ApprovePrivilegeElevationRequest{})
	require.True(t, adminV1.IsBadRequest(err))

	_, err = svc.Revoke(ctx, nil)
	require.True(t, adminV1.IsBadRequest(err))

	_, err = svc.Revoke(ctx, &permissionV1.RevokePrivilegeElevationRequest{})
	require.True(t, adminV1.IsBadRequest(err))

	_, err = svc.ListActiveForUser(ctx, nil)
	require.True(t, adminV1.IsBadRequest(err))

	_, err = svc.ListActiveForUser(ctx, &permissionV1.ListActivePrivilegeElevationsRequest{})
	require.True(t, adminV1.IsBadRequest(err))
}
