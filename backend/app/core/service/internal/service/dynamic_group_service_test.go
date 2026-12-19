package service

import (
	"testing"

	"github.com/stretchr/testify/require"

	permissionV1 "go-wind-iam/api/gen/go/permission/service/v1"
)

func TestDynamicGroupService_Validation(t *testing.T) {
	svc := &DynamicGroupService{}

	_, err := svc.Get(t.Context(), nil)
	require.True(t, permissionV1.IsBadRequest(err))

	_, err = svc.Create(t.Context(), nil)
	require.True(t, permissionV1.IsBadRequest(err))

	// code 必填
	_, err = svc.Create(t.Context(), &permissionV1.CreateDynamicGroupRequest{
		Data: &permissionV1.DynamicGroup{},
	})
	require.True(t, permissionV1.IsBadRequest(err))

	// role_id 必填
	code := "eng"
	_, err = svc.Create(t.Context(), &permissionV1.CreateDynamicGroupRequest{
		Data: &permissionV1.DynamicGroup{Code: &code},
	})
	require.True(t, permissionV1.IsBadRequest(err))

	// 规则非法
	rule := "{oops"
	roleID := int64(1)
	_, err = svc.Create(t.Context(), &permissionV1.CreateDynamicGroupRequest{
		Data: &permissionV1.DynamicGroup{Code: &code, RoleId: &roleID, Rule: &rule},
	})
	require.True(t, permissionV1.IsBadRequest(err))

	// 无条件
	badRule := `{"match":"all","conditions":[]}`
	_, err = svc.Create(t.Context(), &permissionV1.CreateDynamicGroupRequest{
		Data: &permissionV1.DynamicGroup{Code: &code, RoleId: &roleID, Rule: &badRule},
	})
	require.True(t, permissionV1.IsBadRequest(err))

	_, err = svc.Update(t.Context(), &permissionV1.UpdateDynamicGroupRequest{})
	require.True(t, permissionV1.IsBadRequest(err))

	_, err = svc.Update(t.Context(), &permissionV1.UpdateDynamicGroupRequest{
		Data: &permissionV1.DynamicGroup{Id: ptrInt64(1), Rule: &rule},
	})
	require.True(t, permissionV1.IsBadRequest(err))

	_, err = svc.Delete(t.Context(), &permissionV1.DeleteDynamicGroupRequest{})
	require.True(t, permissionV1.IsBadRequest(err))

	_, err = svc.Reconcile(t.Context(), &permissionV1.ReconcileDynamicGroupRequest{})
	require.True(t, permissionV1.IsBadRequest(err))

	_, err = svc.Preview(t.Context(), &permissionV1.PreviewDynamicGroupRequest{})
	require.True(t, permissionV1.IsBadRequest(err))

	_, err = svc.Preview(t.Context(), &permissionV1.PreviewDynamicGroupRequest{Rule: "{oops"})
	require.True(t, permissionV1.IsBadRequest(err))

	_, err = svc.ListGroupsForUser(t.Context(), &permissionV1.ListDynamicGroupsForUserRequest{})
	require.True(t, permissionV1.IsBadRequest(err))

	_, err = svc.ReconcileUser(t.Context(), &permissionV1.ReconcileDynamicGroupUserRequest{})
	require.True(t, permissionV1.IsBadRequest(err))
}

func ptrInt64(v int64) *int64 { return &v }
