package authorizer

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	authzEngine "github.com/tx7do/kratos-authz/engine"
)

func TestZanzibarEngine_Name(t *testing.T) {
	require.Equal(t, "zanzibar", NewZanzibarEngine().Name())
}

func TestZanzibarEngine_TuplesDirect(t *testing.T) {
	e := NewZanzibarEngine()
	require.NoError(t, e.SetPolicies(t.Context(), authzEngine.PolicyMap{
		"tuples": []string{
			"document:readme#viewer@user:42",
			"document:readme#owner@user:7",
		},
	}, nil))

	require.True(t, e.(*zanzibarEngine).Check("user:42", "viewer", "document:readme"))
	require.False(t, e.(*zanzibarEngine).Check("user:42", "owner", "document:readme"))
	require.True(t, e.(*zanzibarEngine).Check("user:7", "owner", "document:readme"))
	require.False(t, e.(*zanzibarEngine).Check("user:99", "viewer", "document:readme"))
}

func TestZanzibarEngine_UsersetGroup(t *testing.T) {
	e := NewZanzibarEngine()
	require.NoError(t, e.SetPolicies(t.Context(), authzEngine.PolicyMap{
		"tuples": []string{
			"document:readme#viewer@group:eng#member",
			"group:eng#member@user:42",
		},
	}, nil))

	require.True(t, e.(*zanzibarEngine).Check("user:42", "viewer", "document:readme"))
	require.False(t, e.(*zanzibarEngine).Check("user:43", "viewer", "document:readme"))
}

func TestZanzibarEngine_ParentInheritance(t *testing.T) {
	e := NewZanzibarEngine()
	require.NoError(t, e.SetPolicies(t.Context(), authzEngine.PolicyMap{
		"tuples": []string{
			"document:readme#parent@folder:docs",
			"folder:docs#viewer@user:42",
		},
	}, nil))

	require.True(t, e.(*zanzibarEngine).Check("user:42", "viewer", "document:readme"))
	require.False(t, e.(*zanzibarEngine).Check("user:43", "viewer", "document:readme"))
}

func TestZanzibarEngine_CycleSafe(t *testing.T) {
	e := NewZanzibarEngine()
	require.NoError(t, e.SetPolicies(t.Context(), authzEngine.PolicyMap{
		"tuples": []string{
			"folder:a#parent@folder:b",
			"folder:b#parent@folder:a",
		},
	}, nil))

	require.False(t, e.(*zanzibarEngine).Check("user:1", "viewer", "folder:a"))
}

func TestZanzibarEngine_RoutePolicies(t *testing.T) {
	e := NewZanzibarEngine()
	require.NoError(t, e.SetPolicies(t.Context(),
		authzEngine.PolicyMap{},
		authzEngine.RoleMap{
			"admin": []PermissionData{
				{Path: "/admin/v1/users", Method: "GET"},
				{Path: "/admin/v1/users/{id}", Method: "DELETE"},
				{Path: "/admin/v1/roles/*", Method: "GET"},
			},
		},
	))

	ok, err := e.IsAuthorized(t.Context(), "admin", "GET", "/admin/v1/users", "")
	require.NoError(t, err)
	require.True(t, ok)

	ok, err = e.IsAuthorized(t.Context(), "admin", "DELETE", "/admin/v1/users/42", "")
	require.NoError(t, err)
	require.True(t, ok)

	ok, err = e.IsAuthorized(t.Context(), "admin", "POST", "/admin/v1/users", "")
	require.NoError(t, err)
	require.False(t, ok)

	ok, err = e.IsAuthorized(t.Context(), "admin", "GET", "/admin/v1/roles/9", "")
	require.NoError(t, err)
	require.True(t, ok)

	ok, err = e.IsAuthorized(t.Context(), "viewer", "GET", "/admin/v1/users", "")
	require.NoError(t, err)
	require.False(t, ok)
}

func TestZanzibarEngine_ObjectLevelCheck(t *testing.T) {
	e := NewZanzibarEngine()
	require.NoError(t, e.SetPolicies(t.Context(), authzEngine.PolicyMap{
		"tuples": []string{"document:readme#viewer@user:42"},
	}, nil))

	// 对象级：resource=document:readme action=viewer subject=user:42
	ok, err := e.IsAuthorized(t.Context(), "user:42", "viewer", "document:readme", "")
	require.NoError(t, err)
	require.True(t, ok)

	ok, err = e.IsAuthorized(t.Context(), "user:43", "viewer", "document:readme", "")
	require.NoError(t, err)
	require.False(t, ok)
}

func TestZanzibarEngine_ProjectsAndFilters(t *testing.T) {
	e := NewZanzibarEngine()
	require.NoError(t, e.SetPolicies(t.Context(), authzEngine.PolicyMap{
		"tuples": []string{
			"document:readme#viewer@user:42",
			"document:guide#viewer@user:42",
		},
	}, authzEngine.RoleMap{
		"admin": []PermissionData{{Path: "/admin/v1/users", Method: "GET", Domain: "1"}},
	}))

	projects, err := e.ProjectsAuthorized(t.Context(), authzEngine.Subjects{"user:42"}, "viewer", "document:readme", authzEngine.Projects{"1", "2"})
	require.NoError(t, err)
	require.Equal(t, authzEngine.Projects{"1", "2"}, projects)

	projects, err = e.ProjectsAuthorized(t.Context(), authzEngine.Subjects{"admin"}, "GET", "/admin/v1/users", authzEngine.Projects{"1"})
	require.NoError(t, err)
	require.Equal(t, authzEngine.Projects{"1"}, projects)

	pairs, err := e.FilterAuthorizedPairs(t.Context(), authzEngine.Subjects{"user:42"}, authzEngine.Pairs{
		{Resource: "document:readme", Action: "viewer"},
		{Resource: "document:other", Action: "viewer"},
	})
	require.NoError(t, err)
	require.Len(t, pairs, 1)
	require.Equal(t, authzEngine.Resource("document:readme"), pairs[0].Resource)

	all, err := e.FilterAuthorizedProjects(t.Context(), authzEngine.Subjects{"admin"})
	require.NoError(t, err)
	require.Equal(t, authzEngine.Projects{"1"}, all)
}

func TestParseTupleString(t *testing.T) {
	tup, ok := parseTupleString("document:readme#viewer@user:42")
	require.True(t, ok)
	require.Equal(t, Tuple{Object: "document:readme", Relation: "viewer", User: "user:42"}, tup)
	require.Equal(t, "document:readme#viewer@user:42", tup.String())

	_, ok = parseTupleString("invalid")
	require.False(t, ok)
	_, ok = parseTupleString("a#b")
	require.False(t, ok)
	_, ok = parseTupleString("#b@c")
	require.False(t, ok)
	_, ok = parseTupleString("a#@c")
	require.False(t, ok)
	_, ok = parseTupleString("a#b@")
	require.False(t, ok)
	_, ok = parseTupleString("")
	require.False(t, ok)
}

func TestPathMatch(t *testing.T) {
	require.True(t, pathMatch("/admin/v1/users", "/admin/v1/users"))
	require.True(t, pathMatch("/admin/v1/users/{id}", "/admin/v1/users/42"))
	require.True(t, pathMatch("/admin/v1/users/:id", "/admin/v1/users/42"))
	require.True(t, pathMatch("/admin/v1/roles/*", "/admin/v1/roles/9/perms"))
	require.False(t, pathMatch("/admin/v1/users/{id}", "/admin/v1/roles/42"))
	require.False(t, pathMatch("", "/admin/v1/users"))
}

func TestAuthorizer_ZanzibarEngine(t *testing.T) {
	provider := &stubProvider{data: PermissionDataMap{
		"role:admin": {
			{Path: "document:readme#viewer@user:42"},
			{Path: "/admin/v1/users", Method: "GET", Domain: "1"},
		},
	}}
	a := NewAuthorizer(t.Context(), nil, &EngineConfig{Type: "zanzibar"}, provider)
	require.NotNil(t, a.Engine())
	require.Equal(t, "zanzibar", a.Engine().Name())
	require.NoError(t, a.ResetPolicies(t.Context()))

	eng := a.Engine()
	ok, err := eng.IsAuthorized(t.Context(), "user:42", "viewer", "document:readme", "")
	require.NoError(t, err)
	require.True(t, ok)

	ok, err = eng.IsAuthorized(t.Context(), "role:admin", "GET", "/admin/v1/users", "1")
	require.NoError(t, err)
	require.True(t, ok)

	ok, err = eng.IsAuthorized(t.Context(), "role:admin", "POST", "/admin/v1/users", "1")
	require.NoError(t, err)
	require.False(t, ok)
}

// stubProvider 固定返回数据的 Provider 桩。
type stubProvider struct {
	data PermissionDataMap
}

func (p *stubProvider) ProvideModels(_ string) ModelDataMap { return nil }

func (p *stubProvider) ProvidePolicies(_ context.Context) (PermissionDataMap, error) {
	return p.data, nil
}

func TestAuthorizer_ZanzibarTuplesKey(t *testing.T) {
	provider := &stubProvider{data: PermissionDataMap{
		ZanzibarTuplesKey: {
			{Path: "document:readme#viewer@user:42"},
			{Path: "group:eng#member@user:43"},
		},
		"role:admin": {
			{Path: "document:readme#viewer@group:eng#member"},
			{Path: "/admin/v1/users", Method: "GET", Domain: "1"},
		},
	}}
	a := NewAuthorizer(t.Context(), nil, &EngineConfig{Type: "zanzibar"}, provider)
	require.NoError(t, a.ResetPolicies(t.Context()))

	eng := a.Engine()
	ok, err := eng.IsAuthorized(t.Context(), "user:42", "viewer", "document:readme", "")
	require.NoError(t, err)
	require.True(t, ok)

	// 组展开：user:43 经 group:eng#member 命中
	ok, err = eng.IsAuthorized(t.Context(), "user:43", "viewer", "document:readme", "")
	require.NoError(t, err)
	require.True(t, ok)

	ok, err = eng.IsAuthorized(t.Context(), "role:admin", "GET", "/admin/v1/users", "1")
	require.NoError(t, err)
	require.True(t, ok)

	// 元组键不进入角色路由
	ok, err = eng.IsAuthorized(t.Context(), ZanzibarTuplesKey, "GET", "/admin/v1/users", "1")
	require.NoError(t, err)
	require.False(t, ok)
}
