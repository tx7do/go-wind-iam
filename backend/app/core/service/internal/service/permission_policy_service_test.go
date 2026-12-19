package service

import (
	"testing"

	"github.com/stretchr/testify/require"

	permissionV1 "go-wind-iam/api/gen/go/permission/service/v1"
)

// 条件合并的纯函数在 role_service.go 中；这里直接覆盖 extractPolicyCondition。

func TestValidatePolicyDefinition(t *testing.T) {
	str := func(s string) *string { return &s }

	// 空/未设置：合法（无条件）
	require.NoError(t, validatePolicyDefinition(nil))
	require.NoError(t, validatePolicyDefinition(str("")))
	require.NoError(t, validatePolicyDefinition(str("   ")))

	// 合法 JSON 对象
	require.NoError(t, validatePolicyDefinition(str(`{"condition":"tenant_id == 1"}`)))
	require.NoError(t, validatePolicyDefinition(str(`{"foo":"bar"}`)))
	require.NoError(t, validatePolicyDefinition(str(`{}`)))

	// 非 JSON
	err := validatePolicyDefinition(str(`not-json`))
	require.Error(t, err)
	require.True(t, permissionV1.IsBadRequest(err))
}

func TestValidatePolicyDefinition_ConditionType(t *testing.T) {
	bad := `{"condition": 123}`
	err := validatePolicyDefinition(&bad)
	require.Error(t, err)
	require.True(t, permissionV1.IsBadRequest(err))

	ok := `{"condition": "hour >= 9 && hour <= 18"}`
	require.NoError(t, validatePolicyDefinition(&ok))
}

func TestExtractPolicyCondition(t *testing.T) {
	str := func(s string) *string { return &s }

	require.Equal(t, "", extractPolicyCondition(nil))
	require.Equal(t, "", extractPolicyCondition(str("")))
	require.Equal(t, "tenant_id == 1", extractPolicyCondition(str(`{"condition":"tenant_id == 1"}`)))
	// 裸字符串表达式（兼容）
	require.Equal(t, "hour >= 9", extractPolicyCondition(str("hour >= 9")))
	// 无 condition 字段
	require.Equal(t, "", extractPolicyCondition(str(`{"foo":"bar"}`)))
}

func TestPermissionPolicyService_Validation(t *testing.T) {
	svc := &PermissionPolicyService{}

	_, err := svc.Create(t.Context(), &permissionV1.CreatePermissionPolicyRequest{})
	require.True(t, permissionV1.IsBadRequest(err))

	_, err = svc.Create(t.Context(), &permissionV1.CreatePermissionPolicyRequest{
		Data: &permissionV1.PermissionPolicy{},
	})
	require.True(t, permissionV1.IsBadRequest(err))

	_, err = svc.Update(t.Context(), &permissionV1.UpdatePermissionPolicyRequest{})
	require.True(t, permissionV1.IsBadRequest(err))

	_, err = svc.Delete(t.Context(), &permissionV1.DeletePermissionPolicyRequest{})
	require.True(t, permissionV1.IsBadRequest(err))
}
