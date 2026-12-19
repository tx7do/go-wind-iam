package authorizer

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
	authzEngine "github.com/tx7do/kratos-authz/engine"
)

// failingAuthorizer 内层返回错误的桩（完整接口）。
type failingAuthorizer struct {
	stubAuthorizer
	err error
}

func (f *failingAuthorizer) IsAuthorized(context.Context, authzEngine.Subject, authzEngine.Action, authzEngine.Resource, authzEngine.Project) (bool, error) {
	return false, f.err
}

// TestIsAuthorizedWithCondition 条件收窄独立入口的全分支：
// 内层拒绝原样透传/内层放行+无条件放行/有条件无上下文保守拒绝/条件通过放行。
func TestIsAuthorizedWithCondition(t *testing.T) {
	ctx := WithAuthContext(context.Background(), &AuthContext{
		TenantID: 1, UserID: 9, Method: "GET", Path: "/p",
	})

	// 内层错误透传
	allowed, err := IsAuthorizedWithCondition(ctx, &failingAuthorizer{err: errors.New("boom")}, "r1", "GET", "/p", "*", "proj")
	require.Error(t, err)
	require.False(t, allowed)

	// 内层拒绝 → 原样（不求值条件）
	allowed, err = IsAuthorizedWithCondition(ctx, &stubAuthorizer{allow: false}, "r1", "GET", "/p", "*", "tenant_id == 1")
	require.NoError(t, err)
	require.False(t, allowed)

	// 内层放行 + 空条件 → 放行
	allowed, err = IsAuthorizedWithCondition(ctx, &stubAuthorizer{allow: true}, "r1", "GET", "/p", "*", "")
	require.NoError(t, err)
	require.True(t, allowed)

	// 内层放行 + 有条件 + 无上下文 → 保守拒绝
	allowed, err = IsAuthorizedWithCondition(context.Background(), &stubAuthorizer{allow: true}, "r1", "GET", "/p", "*", "tenant_id == 1")
	require.NoError(t, err)
	require.False(t, allowed, "有条件但无上下文必须保守拒绝")

	// 内层放行 + 条件通过 → 放行
	allowed, err = IsAuthorizedWithCondition(ctx, &stubAuthorizer{allow: true}, "r1", "GET", "/p", "*", "tenant_id == 1")
	require.NoError(t, err)
	require.True(t, allowed)

	// 内层放行 + 条件不通过 → 拒绝
	allowed, err = IsAuthorizedWithCondition(ctx, &stubAuthorizer{allow: true}, "r1", "GET", "/p", "*", "tenant_id == 2")
	require.NoError(t, err)
	require.False(t, allowed)
}

// TestConditionString 调试打印。
func TestConditionString(t *testing.T) {
	require.Equal(t, "tenant_id == 1", Condition{Field: "tenant_id", Op: "==", Value: "1"}.String())
}
