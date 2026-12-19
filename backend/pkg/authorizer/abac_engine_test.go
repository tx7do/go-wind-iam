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
	eng := NewABACAwareAuthorizer(&stubAuthorizer{allow: true}, NewConditionIndex())

	ok, err := eng.IsAuthorized(t.Context(), "admin", "GET", "/admin/v1/users", "1")
	require.NoError(t, err)
	require.True(t, ok)
}

func TestABACAwareAuthorizer_RBacDenyStillDenies(t *testing.T) {
	idx := NewConditionIndex()
	idx.Add("admin", "/admin/v1/users", "GET", "1", "tenant_id == 1")
	eng := NewABACAwareAuthorizer(&stubAuthorizer{allow: false}, idx)

	ok, err := eng.IsAuthorized(WithAuthContext(t.Context(), &AuthContext{TenantID: 1}), "admin", "GET", "/admin/v1/users", "1")
	require.NoError(t, err)
	require.False(t, ok)
}

func TestABACAwareAuthorizer_ConditionPass(t *testing.T) {
	idx := NewConditionIndex()
	idx.Add("admin", "/admin/v1/users", "GET", "1", "tenant_id == 1")
	eng := NewABACAwareAuthorizer(&stubAuthorizer{allow: true}, idx)

	ok, err := eng.IsAuthorized(WithAuthContext(t.Context(), &AuthContext{TenantID: 1}), "admin", "GET", "/admin/v1/users", "1")
	require.NoError(t, err)
	require.True(t, ok)
}

func TestABACAwareAuthorizer_ConditionFails(t *testing.T) {
	idx := NewConditionIndex()
	idx.Add("admin", "/admin/v1/users", "GET", "1", "tenant_id == 1")
	eng := NewABACAwareAuthorizer(&stubAuthorizer{allow: true}, idx)

	ok, err := eng.IsAuthorized(WithAuthContext(t.Context(), &AuthContext{TenantID: 2}), "admin", "GET", "/admin/v1/users", "1")
	require.NoError(t, err)
	require.False(t, ok)
}

func TestABACAwareAuthorizer_MissingContextFailsClosed(t *testing.T) {
	idx := NewConditionIndex()
	idx.Add("admin", "/admin/v1/users", "GET", "1", "tenant_id == 1")
	eng := NewABACAwareAuthorizer(&stubAuthorizer{allow: true}, idx)

	ok, err := eng.IsAuthorized(t.Context(), "admin", "GET", "/admin/v1/users", "1")
	require.NoError(t, err)
	require.False(t, ok)
}

func TestABACAwareAuthorizer_TimeWindow(t *testing.T) {
	idx := NewConditionIndex()
	idx.Add("admin", "/admin/v1/users", "GET", "1", "hour >= 9 && hour <= 18")
	eng := NewABACAwareAuthorizer(&stubAuthorizer{allow: true}, idx)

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
	idx.Add("admin", "/admin/v1/users", "GET", "1", "tenant_id == 1")
	idx.Add("admin", "/admin/v1/users", "GET", "1", "method == GET")
	eng := NewABACAwareAuthorizer(&stubAuthorizer{allow: true}, idx)

	ok, err := eng.IsAuthorized(WithAuthContext(t.Context(), &AuthContext{TenantID: 1, Method: "GET"}), "admin", "GET", "/admin/v1/users", "1")
	require.NoError(t, err)
	require.True(t, ok)

	ok, err = eng.IsAuthorized(WithAuthContext(t.Context(), &AuthContext{TenantID: 1, Method: "POST"}), "admin", "GET", "/admin/v1/users", "1")
	require.NoError(t, err)
	require.False(t, ok)
}

func TestABACAwareAuthorizer_LookupFallsBackToResourceKey(t *testing.T) {
	idx := NewConditionIndex()
	idx.Add("", "/admin/v1/users", "GET", "1", "tenant_id == 1")
	eng := NewABACAwareAuthorizer(&stubAuthorizer{allow: true}, idx)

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
	idx.Add("admin", "/p", "GET", "1", "tenant_id == 1")
	require.False(t, idx.Empty())
	require.Len(t, idx.Lookup("admin", "/p", "GET", "1"), 1)
}
