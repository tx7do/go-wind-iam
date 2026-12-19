package viewer

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	identityV1 "go-wind-iam/api/gen/go/identity/service/v1"
	crudViewer "github.com/tx7do/go-crud/viewer"
)

// TestUserViewer 用户 viewer 的字段与上下文分类。
func TestUserViewer(t *testing.T) {
	v := NewUserViewer(42, 1, 7, "trace-1", identityV1.DataScope_UNIT_ONLY)
	require.EqualValues(t, 42, v.UserID())
	require.EqualValues(t, 1, v.TenantID())
	require.EqualValues(t, 7, v.OrgUnitID())
	require.Equal(t, "trace-1", v.TraceID())
	require.False(t, v.IsPlatformContext())
	require.True(t, v.IsTenantContext(), "用户 viewer 是租户上下文")
	require.False(t, v.IsSystemContext())

	scopes := v.DataScope()
	require.Len(t, scopes, 1)
	require.Equal(t, crudViewer.ScopeTypeUnit, scopes[0].ScopeType)

	multi := NewUserViewerWithDataScopes(1, 1, 0, "", []crudViewer.DataScope{
		{ScopeType: crudViewer.ScopeTypeSelf},
	})
	require.Len(t, multi.DataScope(), 1)
	require.Equal(t, crudViewer.ScopeTypeSelf, multi.DataScope()[0].ScopeType)

	// viewer.WithContext → FromContext 回读
	ctx := crudViewer.WithContext(context.Background(), v)
	got, ok := crudViewer.FromContext(ctx)
	require.True(t, ok)
	require.EqualValues(t, 42, got.UserID())
}

// TestConvertDataScope 数据域枚举映射全分支。
func TestConvertDataScope(t *testing.T) {
	require.Equal(t, crudViewer.ScopeTypeAll, ConvertDataScope(identityV1.DataScope_ALL).ScopeType)
	require.Equal(t, crudViewer.ScopeTypeUnit, ConvertDataScope(identityV1.DataScope_UNIT_ONLY).ScopeType)
	require.Equal(t, crudViewer.ScopeTypeUnit, ConvertDataScope(identityV1.DataScope_UNIT_AND_CHILD).ScopeType)
	require.Equal(t, crudViewer.ScopeTypeSelf, ConvertDataScope(identityV1.DataScope_SELF).ScopeType)
	require.Equal(t, crudViewer.ScopeTypeNone, ConvertDataScope(identityV1.DataScope(99)).ScopeType)
}

// TestSystemViewer 系统 viewer：租户 0、非审计、系统上下文标记。
func TestSystemViewer(t *testing.T) {
	v := NewSystemViewer()
	require.EqualValues(t, 0, v.TenantID())
	require.EqualValues(t, 0, v.UserID())
	require.False(t, v.ShouldAudit())
	require.True(t, v.IsPlatformContext(), "系统 viewer 按平台视图放行(代码语义)")

	ctx := NewSystemViewerContext(context.Background())
	got, ok := crudViewer.FromContext(ctx)
	require.True(t, ok)
	require.EqualValues(t, 0, got.TenantID())
}
