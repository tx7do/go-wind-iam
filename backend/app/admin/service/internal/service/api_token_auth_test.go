package service

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	kratosTransport "github.com/go-kratos/kratos/v2/transport"

	authzEngine "github.com/tx7do/kratos-authz/engine"

	authenticationV1 "go-wind-iam/api/gen/go/authentication/service/v1"
)

// fakeTransporter / testHeader:kratos 传输上下文的测试桩(带 Authorization 头)。
type fakeTransporter struct {
	operation string
	header    kratosTransport.Header
}

func (f *fakeTransporter) Kind() kratosTransport.Kind            { return kratosTransport.KindGRPC }
func (f *fakeTransporter) Endpoint() string                      { return "fake://apitoken-test" }
func (f *fakeTransporter) Operation() string                     { return f.operation }
func (f *fakeTransporter) RequestHeader() kratosTransport.Header { return f.header }
func (f *fakeTransporter) ReplyHeader() kratosTransport.Header   { return nil }

type testHeader struct{ m map[string][]string }

func (h *testHeader) Get(key string) string {
	if vs, ok := h.m[key]; ok && len(vs) > 0 {
		return vs[0]
	}
	return ""
}
func (h *testHeader) Set(key, value string) {
	if h.m == nil {
		h.m = map[string][]string{}
	}
	h.m[key] = []string{value}
}
func (h *testHeader) Add(key, value string) {
	if h.m == nil {
		h.m = map[string][]string{}
	}
	h.m[key] = append(h.m[key], value)
}
func (h *testHeader) Keys() []string { return nil }
func (h *testHeader) Values(key string) []string { return h.m[key] }

// withApiTokenAuthorization 构造带 Authorization 头的传输上下文。
func withApiTokenAuthorization(ctx context.Context, authHeader string) context.Context {
	tr := &fakeTransporter{operation: "test", header: &testHeader{}}
	if authHeader != "" {
		tr.header.Set("Authorization", authHeader)
	}
	return kratosTransport.NewServerContext(ctx, tr)
}

// TestScopeMatches scope→path 匹配全分支：精确 / /* 前缀 / * 通配 / 不命中。
func TestScopeMatches(t *testing.T) {
	cases := []struct {
		path   string
		scopes []string
		want   bool
	}{
		{"", []string{"*"}, true},
		{"/admin/v1/users", []string{"*"}, true},
		{"/admin/v1/users", []string{"/admin/v1/users"}, true},
		{"/admin/v1/users", []string{"/admin/v1/roles"}, false},
		{"/admin/v1/users", []string{"/admin/v1/users/*"}, true}, // 前缀模式含基路径（宽松前缀语义）
		{"/admin/v1/users/1002", []string{"/admin/v1/users/*"}, true},
		{"/admin/v1/users/1002/roles", []string{"/admin/v1/users/*"}, true},
		{"/admin/v1/users", []string{"", "  "}, false}, // 空白条目不匹配任何路径
		{"/admin/v1/users", nil, false},
		{"/admin/v1/users", []string{"/admin/v1/users", "/admin/v1/roles"}, true},
		{"", []string{"/admin/v1/users"}, false},
	}
	for _, c := range cases {
		require.Equal(t, c.want, scopeMatches(c.path, c.scopes),
			"path=%q scopes=%v", c.path, c.scopes)
	}
}

// stubChecker AccessTokenChecker 测试桩。
type stubChecker struct {
	isValidFn func(token string) (bool, *authenticationV1.UserTokenPayload)
}

func (c *stubChecker) IsValidAccessToken(_ context.Context, token string, _ bool) (bool, *authenticationV1.UserTokenPayload) {
	return c.isValidFn(token)
}

func (c *stubChecker) IsBlockedAccessToken(_ context.Context, _ string) bool { return false }

// TestApiTokenChecker_AtprefixDispatch at_ 前缀走 validate 注入，其余透传原链。
func TestApiTokenChecker_AtprefixDispatch(t *testing.T) {
	machinePayload := &authenticationV1.UserTokenPayload{Username: func() *string { s := "api-token:x"; return &s }()}
	checker := &apiTokenChecker{
		inner: &stubChecker{isValidFn: func(token string) (bool, *authenticationV1.UserTokenPayload) {
			if token == "jwt-ok" {
				return true, machinePayload
			}
			return false, nil
		}},
		validate: func(_ context.Context, token string) (*authenticationV1.UserTokenPayload, bool) {
			if token == "at_good" {
				return machinePayload, true
			}
			return nil, false
		},
	}

	// at_ 前缀：validate 命中即放行并注入机器载体
	valid, payload := checker.IsValidAccessToken(context.Background(), "at_good", false)
	require.True(t, valid)
	require.Same(t, machinePayload, payload)

	// at_ 前缀：validate 拒绝（摘要未命中/停用/过期）
	valid, payload = checker.IsValidAccessToken(context.Background(), "at_bad", false)
	require.False(t, valid)
	require.Nil(t, payload)

	// 非 at_：透传原 JWT 链
	valid, payload = checker.IsValidAccessToken(context.Background(), "jwt-ok", false)
	require.True(t, valid)
	require.Same(t, machinePayload, payload)

	valid, _ = checker.IsValidAccessToken(context.Background(), "jwt-broken", false)
	require.False(t, valid)

	// at_ 令牌无黑名单缓存：恒不阻止
	require.False(t, checker.IsBlockedAccessToken(context.Background(), "at_good"))
}

// TestApiTokenScopeAuthorizer at_ 请求按 scope 判定、非 at_ 透传 inner、无效令牌拒绝。
func TestApiTokenScopeAuthorizer(t *testing.T) {
	innerCalled := false
	inner := &stubAuthorizer{isAuthorizedFn: func() (bool, error) {
		innerCalled = true
		return true, nil
	}}

	authz := NewApiTokenScopeAuthorizer(inner,
		func(_ context.Context, token string) ([]string, bool) {
			if token == "at_ok" {
				return []string{"/admin/v1/users", "/admin/v1/roles/*"}, true
			}
			return nil, false
		})

	ctx := withApiTokenAuthorization(context.Background(), "Bearer at_ok")

	ok, err := authz.IsAuthorized(ctx, "s", "GET", "/admin/v1/users", "p")
	require.NoError(t, err)
	require.True(t, ok)

	// scope 外拒绝
	ok, err = authz.IsAuthorized(ctx, "s", "GET", "/admin/v1/tasks", "p")
	require.NoError(t, err)
	require.False(t, ok)

	// 前缀模式命中
	ok, err = authz.IsAuthorized(ctx, "s", "GET", "/admin/v1/roles/1002", "p")
	require.NoError(t, err)
	require.True(t, ok)

	// inner 未被触碰（at_ 请求短路）
	require.False(t, innerCalled)

	// 非 at_ 请求透传 inner
	ok, err = authz.IsAuthorized(context.Background(), "s", "GET", "/admin/v1/users", "p")
	require.NoError(t, err)
	require.True(t, ok)
	require.True(t, innerCalled)

	// 无效令牌：validate 返回 false → 拒绝
	badCtx := withApiTokenAuthorization(context.Background(), "Bearer at_invalid")
	ok, err = authz.IsAuthorized(badCtx, "s", "GET", "/admin/v1/users", "p")
	require.NoError(t, err)
	require.False(t, ok)

	// Name / SetPolicies / ProjectsAuthorized / FilterAuthorized* 覆盖
	require.Equal(t, "stub+api-token-scope", authz.Name())
	require.NoError(t, authz.SetPolicies(context.Background(), nil, nil))

	projects := authzEngine.Projects{"p1", "p2"}
	gotProj, err := authz.ProjectsAuthorized(ctx, nil, "GET", "/admin/v1/users", projects)
	require.NoError(t, err)
	require.Equal(t, projects, gotProj)
	gotProj, err = authz.ProjectsAuthorized(ctx, nil, "GET", "/admin/v1/forbidden", projects)
	require.NoError(t, err)
	require.Nil(t, gotProj)
	gotProj, err = authz.ProjectsAuthorized(badCtx, nil, "GET", "/admin/v1/users", projects)
	require.NoError(t, err)
	require.Nil(t, gotProj)

	pairs := authzEngine.Pairs{{Resource: "/a", Action: "GET"}}
	gotPairs, err := authz.FilterAuthorizedPairs(context.Background(), nil, pairs)
	require.NoError(t, err)
	require.Equal(t, pairs, gotPairs)
	gotProj, err = authz.FilterAuthorizedProjects(context.Background(), nil)
	require.NoError(t, err)
	require.Nil(t, gotProj)

	// inner == nil 分支安全兜底
	nilInner := NewApiTokenScopeAuthorizer(nil, func(context.Context, string) ([]string, bool) { return nil, false })
	require.Equal(t, "api-token-scope", nilInner.Name())
	ok, err = nilInner.IsAuthorized(context.Background(), "s", "GET", "/a", "p")
	require.NoError(t, err)
	require.False(t, ok)
	gotProj, err = nilInner.ProjectsAuthorized(context.Background(), nil, "GET", "/a", projects)
	require.NoError(t, err)
	require.Nil(t, gotProj)
	gotPairs, err = nilInner.FilterAuthorizedPairs(context.Background(), nil, pairs)
	require.NoError(t, err)
	require.Nil(t, gotPairs)
	gotProj, err = nilInner.FilterAuthorizedProjects(context.Background(), nil)
	require.NoError(t, err)
	require.Nil(t, gotProj)

	// WrapTokenCheckerWithApiToken + 非 at_ IsBlockedAccessToken 透传
	wrapped := WrapTokenCheckerWithApiToken(&stubChecker{
		isValidFn: func(string) (bool, *authenticationV1.UserTokenPayload) { return true, nil },
	}, func(context.Context, string) (*authenticationV1.UserTokenPayload, bool) { return nil, false })
	require.False(t, wrapped.IsBlockedAccessToken(context.Background(), "jwt-token"))
}

// stubAuthorizer 最小 Authorizer 桩：只实现 IsAuthorized 行为探针。
type stubAuthorizer struct {
	isAuthorizedFn func() (bool, error)
}

func (s *stubAuthorizer) Name() string { return "stub" }

func (s *stubAuthorizer) IsAuthorized(_ context.Context, _ authzEngine.Subject, _ authzEngine.Action, _ authzEngine.Resource, _ authzEngine.Project) (bool, error) {
	return s.isAuthorizedFn()
}

func (s *stubAuthorizer) ProjectsAuthorized(_ context.Context, _ authzEngine.Subjects, _ authzEngine.Action, _ authzEngine.Resource, projects authzEngine.Projects) (authzEngine.Projects, error) {
	return projects, nil
}

func (s *stubAuthorizer) FilterAuthorizedPairs(_ context.Context, _ authzEngine.Subjects, pairs authzEngine.Pairs) (authzEngine.Pairs, error) {
	return pairs, nil
}

func (s *stubAuthorizer) FilterAuthorizedProjects(_ context.Context, subjects authzEngine.Subjects) (authzEngine.Projects, error) {
	return nil, nil
}

func (s *stubAuthorizer) SetPolicies(_ context.Context, _ authzEngine.PolicyMap, _ authzEngine.RoleMap) error {
	return nil
}
