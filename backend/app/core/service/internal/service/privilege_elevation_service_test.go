package service

import (
	"testing"

	"github.com/stretchr/testify/require"

	permissionV1 "go-wind-iam/api/gen/go/permission/service/v1"
)

func TestPrivilegeElevationService_Validation(t *testing.T) {
	svc := &PrivilegeElevationService{}

	_, err := svc.Get(t.Context(), nil)
	require.True(t, permissionV1.IsBadRequest(err))

	_, err = svc.Create(t.Context(), nil)
	require.True(t, permissionV1.IsBadRequest(err))

	// user_id / role_id 必填
	_, err = svc.Create(t.Context(), &permissionV1.CreatePrivilegeElevationRequest{
		Data: &permissionV1.PrivilegeElevation{},
	})
	require.True(t, permissionV1.IsBadRequest(err))

	uid := int64(1)
	_, err = svc.Create(t.Context(), &permissionV1.CreatePrivilegeElevationRequest{
		Data: &permissionV1.PrivilegeElevation{UserId: &uid},
	})
	require.True(t, permissionV1.IsBadRequest(err))

	_, err = svc.Approve(t.Context(), nil)
	require.True(t, permissionV1.IsBadRequest(err))

	_, err = svc.Approve(t.Context(), &permissionV1.ApprovePrivilegeElevationRequest{})
	require.True(t, permissionV1.IsBadRequest(err))

	_, err = svc.Revoke(t.Context(), nil)
	require.True(t, permissionV1.IsBadRequest(err))

	_, err = svc.Revoke(t.Context(), &permissionV1.RevokePrivilegeElevationRequest{})
	require.True(t, permissionV1.IsBadRequest(err))

	_, err = svc.ListActiveForUser(t.Context(), nil)
	require.True(t, permissionV1.IsBadRequest(err))

	_, err = svc.ListActiveForUser(t.Context(), &permissionV1.ListActivePrivilegeElevationsRequest{})
	require.True(t, permissionV1.IsBadRequest(err))

	_, err = svc.SyncTemporaryRole(t.Context(), nil)
	require.True(t, permissionV1.IsBadRequest(err))

	_, err = svc.SyncTemporaryRole(t.Context(), &permissionV1.SyncTemporaryRoleRequest{})
	require.True(t, permissionV1.IsBadRequest(err))

	_, err = svc.SyncTemporaryRole(t.Context(), &permissionV1.SyncTemporaryRoleRequest{
		UserId: uid, RoleId: 2, Grant: true,
	})
	require.True(t, permissionV1.IsBadRequest(err))
}
