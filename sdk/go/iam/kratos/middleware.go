// Package kratos 提供 GoWind Kratos 服务的 IAM JWT 校验中间件。
//
// 资源端零回查:本地 JWKS 验签 IAM 签发的 access_token,claims 注入 context;
// 供 go-wind 矩阵服务以 external-iam 模式接入统一认证中心(可分可合切换件)。
package kratos

import (
	"context"
	"fmt"
	"strings"

	"github.com/go-kratos/kratos/v2/middleware"
	"github.com/go-kratos/kratos/v2/transport"

	iam "go-wind-iam/sdk/go/iam"
)

// contextKey claims 注入键。
type contextKey struct{}

// IDClaimsFromContext 从 context 取 IAM 验签后的 id/access claims。
func IDClaimsFromContext(ctx context.Context) (*iam.IDTokenClaims, bool) {
	claims, ok := ctx.Value(contextKey{}).(*iam.IDTokenClaims)
	return claims, ok && claims != nil
}

// Options 中间件选项。
type Options struct {
	// WhiteList 免鉴权 operation 集合(Kratos operation 名,如
	// "admin.service.v1.AuthenticationService/Login")。
	WhiteList map[string]struct{}
	// RequireRoles 可选:要求 subject 至少持有其中一角色(空 = 不限)。
	RequireRoles []string
}

// WithWhiteList 构建免鉴权白名单。
func WithWhiteList(operations ...string) *Options {
	o := &Options{WhiteList: make(map[string]struct{}, len(operations))}
	for _, op := range operations {
		o.WhiteList[op] = struct{}{}
	}
	return o
}

// Server IAM Bearer 校验中间件:
//   - 白名单命中直接放行(login/callback 等认证入口);
//   - 其余要求 Authorization: Bearer <IAM access_token>,本地 JWKS 验签,
//     通过后把 claims 注入 context(业务用 IDClaimsFromContext 取)。
func Server(c *iam.Client, opts *Options) middleware.Middleware {
	return func(handler middleware.Handler) middleware.Handler {
		return func(ctx context.Context, req interface{}) (interface{}, error) {
			if tr, ok := transport.FromServerContext(ctx); ok && opts != nil && opts.WhiteList != nil {
				if _, skip := opts.WhiteList[tr.Operation()]; skip {
					return handler(ctx, req)
				}
			}

			bearer := ""
			if tr, ok := transport.FromServerContext(ctx); ok {
				if h := tr.RequestHeader().Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
					bearer = strings.TrimPrefix(h, "Bearer ")
				}
			}
			if bearer == "" {
				return nil, fmt.Errorf("iam: missing bearer token")
			}

			// access_token 与 id_token 同签名密钥;claims 解析复用验签链路。
			claims, err := c.VerifyAccessToken(ctx, bearer)
			if err != nil {
				return nil, fmt.Errorf("iam: %w", err)
			}
			if opts != nil && len(opts.RequireRoles) > 0 && !claims.HasAnyRole(opts.RequireRoles) {
				return nil, fmt.Errorf("iam: forbidden (required roles %v)", opts.RequireRoles)
			}
			ctx = context.WithValue(ctx, contextKey{}, claims)
			return handler(ctx, req)
		}
	}
}
