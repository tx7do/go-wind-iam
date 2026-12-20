package service

import (
	"context"
	"strings"

	kratosTransport "github.com/go-kratos/kratos/v2/transport"
	authzEngine "github.com/tx7do/kratos-authz/engine"

	authenticationV1 "go-wind-iam/api/gen/go/authentication/service/v1"
	"go-wind-iam/pkg/middleware/auth"
)

// apiTokenPrefixOpaque Scoped 管理 API 令牌的明文前缀（Bearer at_xxx）。
const apiTokenPrefixOpaque = "at_"

// apiTokenAuthInfo 从请求上下文取 Bearer 令牌（at_ 判定用）。
func apiTokenAuthInfo(ctx context.Context) string {
	if tr, ok := kratosTransport.FromServerContext(ctx); ok {
		if h := tr.RequestHeader(); h != nil {
			return strings.TrimPrefix(h.Get("Authorization"), "Bearer ")
		}
	}
	return ""
}

// apiTokenScopeAuthorizer scope 粒度的授权包装：at_ 令牌请求的判定改为
// 「请求 resource(path) 命中 scope 集合」——scope 条目支持精确 path、
// 结尾 /* 的前缀模式与通配 *；非 at_ 请求透传原引擎（角色/OPA 链不变）。
type apiTokenScopeAuthorizer struct {
	inner authzEngine.Engine
	// validate 返回 (scopes, ok)：ok=false 表示令牌无效（一律拒绝）。
	validate func(ctx context.Context, token string) ([]string, bool)
}

// NewApiTokenScopeAuthorizer 构造 scope 判定包装（代理 SetPolicies 透传装载）。
func NewApiTokenScopeAuthorizer(inner authzEngine.Engine, validate func(ctx context.Context, token string) ([]string, bool)) authzEngine.Engine {
	return &apiTokenScopeAuthorizer{inner: inner, validate: validate}
}

func (a *apiTokenScopeAuthorizer) SetPolicies(ctx context.Context, policies authzEngine.PolicyMap, roles authzEngine.RoleMap) error {
	return a.inner.SetPolicies(ctx, policies, roles)
}

// scopeMatches path 对 scope 集合的匹配：* 全通；条目结尾 /* 作前缀匹配；
// 其余精确相等。
func scopeMatches(path string, scopes []string) bool {
	for _, sc := range scopes {
		sc = strings.TrimSpace(sc)
		switch {
		case sc == "*":
			return true
		case strings.HasSuffix(sc, "/*"):
			if strings.HasPrefix(path, strings.TrimSuffix(sc, "/*")) {
				return true
			}
		case sc == path:
			return true
		}
	}
	return false
}

func (a *apiTokenScopeAuthorizer) Name() string {
	if a.inner != nil {
		return a.inner.Name() + "+api-token-scope"
	}
	return "api-token-scope"
}

func (a *apiTokenScopeAuthorizer) IsAuthorized(ctx context.Context, subject authzEngine.Subject, action authzEngine.Action, resource authzEngine.Resource, project authzEngine.Project) (bool, error) {
	token := apiTokenAuthInfo(ctx)
	if strings.HasPrefix(token, apiTokenPrefixOpaque) {
		scopes, ok := a.validate(ctx, token)
		if !ok {
			return false, nil
		}
		return scopeMatches(string(resource), scopes), nil
	}
	if a.inner == nil {
		return false, nil
	}
	return a.inner.IsAuthorized(ctx, subject, action, resource, project)
}

func (a *apiTokenScopeAuthorizer) ProjectsAuthorized(ctx context.Context, subjects authzEngine.Subjects, action authzEngine.Action, resource authzEngine.Resource, projects authzEngine.Projects) (authzEngine.Projects, error) {
	token := apiTokenAuthInfo(ctx)
	if strings.HasPrefix(token, apiTokenPrefixOpaque) {
		scopes, ok := a.validate(ctx, token)
		if !ok {
			return nil, nil
		}
		if scopeMatches(string(resource), scopes) {
			return projects, nil
		}
		return nil, nil
	}
	if a.inner == nil {
		return nil, nil
	}
	return a.inner.ProjectsAuthorized(ctx, subjects, action, resource, projects)
}

func (a *apiTokenScopeAuthorizer) FilterAuthorizedPairs(ctx context.Context, subjects authzEngine.Subjects, pairs authzEngine.Pairs) (authzEngine.Pairs, error) {
	if a.inner == nil {
		return nil, nil
	}
	return a.inner.FilterAuthorizedPairs(ctx, subjects, pairs)
}

func (a *apiTokenScopeAuthorizer) FilterAuthorizedProjects(ctx context.Context, subjects authzEngine.Subjects) (authzEngine.Projects, error) {
	if a.inner == nil {
		return nil, nil
	}
	return a.inner.FilterAuthorizedProjects(ctx, subjects)
}

// apiTokenChecker AccessTokenChecker 的 at_ 拦截包装：at_ 前缀走 ValidateApiToken
// （摘要命中+ENABLED+未过期，命中注入机器载体），其余走原 JWT 链。
type apiTokenChecker struct {
	inner auth.AccessTokenChecker
	// validate 返回 (payload, ok)：ok=false 表示令牌无效。
	validate func(ctx context.Context, token string) (*authenticationV1.UserTokenPayload, bool)
}

func (c *apiTokenChecker) IsValidAccessToken(ctx context.Context, accessToken string, skipRedis bool) (bool, *authenticationV1.UserTokenPayload) {
	if strings.HasPrefix(accessToken, apiTokenPrefixOpaque) {
		payload, ok := c.validate(ctx, accessToken)
		if !ok {
			return false, nil
		}
		return true, payload
	}
	return c.inner.IsValidAccessToken(ctx, accessToken, skipRedis)
}

func (c *apiTokenChecker) IsBlockedAccessToken(ctx context.Context, accessToken string) bool {
	if strings.HasPrefix(accessToken, apiTokenPrefixOpaque) {
		// at_ 令牌的吊销即查库（ENABLED/过期在 validate 里），无黑名单缓存
		return false
	}
	return c.inner.IsBlockedAccessToken(ctx, accessToken)
}

// WrapTokenCheckerWithApiToken 给 JWT 校验器套 at_ 拦截（返回包装后的 checker）。
func WrapTokenCheckerWithApiToken(
	inner auth.AccessTokenChecker,
	validate func(ctx context.Context, token string) (*authenticationV1.UserTokenPayload, bool),
) auth.AccessTokenChecker {
	return &apiTokenChecker{inner: inner, validate: validate}
}
