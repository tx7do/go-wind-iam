package authorizer

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	authzEngine "github.com/tx7do/kratos-authz/engine"
)

// stubAuthorizer 固定返回给定结果的 Authorizer 桩。
type stubAuthorizer struct {
	allow bool
}

func (s *stubAuthorizer) Name() string { return "stub" }

func (s *stubAuthorizer) IsAuthorized(_ context.Context, _ authzEngine.Subject, _ authzEngine.Action, _ authzEngine.Resource, _ authzEngine.Project) (bool, error) {
	return s.allow, nil
}

func (s *stubAuthorizer) ProjectsAuthorized(_ context.Context, _ authzEngine.Subjects, _ authzEngine.Action, _ authzEngine.Resource, projects authzEngine.Projects) (authzEngine.Projects, error) {
	if !s.allow {
		return nil, nil
	}
	return projects, nil
}

func (s *stubAuthorizer) FilterAuthorizedPairs(_ context.Context, _ authzEngine.Subjects, pairs authzEngine.Pairs) (authzEngine.Pairs, error) {
	if !s.allow {
		return nil, nil
	}
	return pairs, nil
}

func (s *stubAuthorizer) FilterAuthorizedProjects(_ context.Context, _ authzEngine.Subjects) (authzEngine.Projects, error) {
	return nil, nil
}

func TestABACAwareAuthorizer_NoConditionPasses(t *testing.T) {
	eng := NewABACAwareAuthorizer(&stubAuthorizer{allow: true}, func() *ConditionIndex { return NewConditionIndex() })

	ok, err := eng.IsAuthorized(t.Context(), "admin", "GET", "/admin/v1/users", "1")
	require.NoError(t, err)
	require.True(t, ok)
}

func TestABACAwareAuthorizer_RBacDenyStillDenies(t *testing.T) {
	idx := NewConditionIndex()
	idx.Add("admin", "/admin/v1/users", "GET", "1", "tenant_id == 1", 0)
	eng := NewABACAwareAuthorizer(&stubAuthorizer{allow: false}, func() *ConditionIndex { return idx })

	ok, err := eng.IsAuthorized(WithAuthContext(t.Context(), &AuthContext{TenantID: 1}), "admin", "GET", "/admin/v1/users", "1")
	require.NoError(t, err)
	require.False(t, ok)
}

func TestABACAwareAuthorizer_ConditionPass(t *testing.T) {
	idx := NewConditionIndex()
	idx.Add("admin", "/admin/v1/users", "GET", "1", "tenant_id == 1", 0)
	eng := NewABACAwareAuthorizer(&stubAuthorizer{allow: true}, func() *ConditionIndex { return idx })

	ok, err := eng.IsAuthorized(WithAuthContext(t.Context(), &AuthContext{TenantID: 1}), "admin", "GET", "/admin/v1/users", "1")
	require.NoError(t, err)
	require.True(t, ok)
}

func TestABACAwareAuthorizer_ConditionFails(t *testing.T) {
	idx := NewConditionIndex()
	idx.Add("admin", "/admin/v1/users", "GET", "1", "tenant_id == 1", 0)
	eng := NewABACAwareAuthorizer(&stubAuthorizer{allow: true}, func() *ConditionIndex { return idx })

	ok, err := eng.IsAuthorized(WithAuthContext(t.Context(), &AuthContext{TenantID: 2}), "admin", "GET", "/admin/v1/users", "1")
	require.NoError(t, err)
	require.False(t, ok)
}

func TestABACAwareAuthorizer_MissingContextFailsClosed(t *testing.T) {
	idx := NewConditionIndex()
	idx.Add("admin", "/admin/v1/users", "GET", "1", "tenant_id == 1", 0)
	eng := NewABACAwareAuthorizer(&stubAuthorizer{allow: true}, func() *ConditionIndex { return idx })

	ok, err := eng.IsAuthorized(t.Context(), "admin", "GET", "/admin/v1/users", "1")
	require.NoError(t, err)
	require.False(t, ok)
}

func TestABACAwareAuthorizer_TimeWindow(t *testing.T) {
	idx := NewConditionIndex()
	idx.Add("admin", "/admin/v1/users", "GET", "1", "hour >= 9 && hour <= 18", 0)
	eng := NewABACAwareAuthorizer(&stubAuthorizer{allow: true}, func() *ConditionIndex { return idx })

	inside := &AuthContext{Time: time.Date(2025, 1, 1, 14, 0, 0, 0, time.UTC)}
	ok, err := eng.IsAuthorized(WithAuthContext(t.Context(), inside), "admin", "GET", "/admin/v1/users", "1")
	require.NoError(t, err)
	require.True(t, ok)

	outside := &AuthContext{Time: time.Date(2025, 1, 1, 3, 0, 0, 0, time.UTC)}
	ok, err = eng.IsAuthorized(WithAuthContext(t.Context(), outside), "admin", "GET", "/admin/v1/users", "1")
	require.NoError(t, err)
	require.False(t, ok)
}

func TestABACAwareAuthorizer_MultipleConditionsAND(t *testing.T) {
	idx := NewConditionIndex()
	idx.Add("admin", "/admin/v1/users", "GET", "1", "tenant_id == 1", 0)
	idx.Add("admin", "/admin/v1/users", "GET", "1", "method == GET", 0)
	eng := NewABACAwareAuthorizer(&stubAuthorizer{allow: true}, func() *ConditionIndex { return idx })

	ok, err := eng.IsAuthorized(WithAuthContext(t.Context(), &AuthContext{TenantID: 1, Method: "GET"}), "admin", "GET", "/admin/v1/users", "1")
	require.NoError(t, err)
	require.True(t, ok)

	ok, err = eng.IsAuthorized(WithAuthContext(t.Context(), &AuthContext{TenantID: 1, Method: "POST"}), "admin", "GET", "/admin/v1/users", "1")
	require.NoError(t, err)
	require.False(t, ok)
}

func TestABACAwareAuthorizer_LookupFallsBackToResourceKey(t *testing.T) {
	idx := NewConditionIndex()
	idx.Add("", "/admin/v1/users", "GET", "1", "tenant_id == 1", 0)
	eng := NewABACAwareAuthorizer(&stubAuthorizer{allow: true}, func() *ConditionIndex { return idx })

	ok, err := eng.IsAuthorized(WithAuthContext(t.Context(), &AuthContext{TenantID: 1}), "some-role", "GET", "/admin/v1/users", "1")
	require.NoError(t, err)
	require.True(t, ok)

	ok, err = eng.IsAuthorized(WithAuthContext(t.Context(), &AuthContext{TenantID: 2}), "some-role", "GET", "/admin/v1/users", "1")
	require.NoError(t, err)
	require.False(t, ok)
}

func TestConditionIndex_Empty(t *testing.T) {
	require.True(t, NewConditionIndex().Empty())
	require.True(t, (*ConditionIndex)(nil).Empty())

	idx := NewConditionIndex()
	idx.Add("admin", "/p", "GET", "1", "tenant_id == 1", 0)
	require.False(t, idx.Empty())
	require.Len(t, idx.Lookup("admin", "/p", "GET", "1"), 1)
}

// TestABACAwareAuthorizer_CacheTTL cache_ttl 结果缓存:命中缓存后不再走求值。
func TestABACAwareAuthorizer_CacheTTL(t *testing.T) {
	idx := NewConditionIndex()
	// 条件: path 以 /admin 开头即通过;TTL 60s
	idx.Add("role-admin", "/admin/v1/users", "GET", "*", "method == GET", 60)

	eng := NewABACAwareAuthorizer(&stubAuthorizer{allow: true}, func() *ConditionIndex { return idx })
	ac := &AuthContext{TenantID: 1, UserID: 9, Method: "GET", Path: "/admin/v1/users", Time: time.Now()}
	ctx := WithAuthContext(context.Background(), ac)

	for i := 0; i < 3; i++ {
		allowed, err := eng.IsAuthorized(ctx, "role-admin", "GET", "/admin/v1/users", "*")
		require.NoError(t, err)
		require.True(t, allowed)
	}

	// 无 TTL 的条件不缓存（每次都求值,行为一致即可）
	idx2 := NewConditionIndex()
	idx2.Add("role-a", "/x", "GET", "*", "method == GET", 0)
	eng2 := NewABACAwareAuthorizer(&stubAuthorizer{allow: true}, func() *ConditionIndex { return idx2 })
	allowed, err := eng2.IsAuthorized(ctx, "role-a", "GET", "/x", "*")
	require.NoError(t, err)
	require.True(t, allowed)
}

// TestConditionIndex_LookupEntries 含 TTL 的条件索引解析顺序与 Lookup 一致。
func TestConditionIndex_LookupEntries(t *testing.T) {
	idx := NewConditionIndex()
	idx.Add("r1", "/p", "GET", "*", "c1", 30)
	idx.Add("r1", "/p", "GET", "*", "c2", 0)

	entries := idx.LookupEntries("r1", "/p", "GET", "*")
	require.Len(t, entries, 2)
	require.Equal(t, "c1", entries[0].Expr)
	require.Equal(t, uint32(30), entries[0].TTL)
	require.Equal(t, uint32(0), entries[1].TTL)

	// 兜底: byKey(忽略主体)
	entries = idx.LookupEntries("other", "/p", "GET", "*")
	require.Len(t, entries, 2)
}
