package logging

import (
	"context"
	"time"

	"github.com/go-kratos/kratos/v2/middleware"
	"github.com/go-kratos/kratos/v2/transport"
	"github.com/go-kratos/kratos/v2/transport/http"

	adminV1 "go-wind-iam/api/gen/go/admin/service/v1"
)

// Server is an server logging middleware.
func Server(opts ...Option) middleware.Middleware {
	op := options{
		loginOperation:  adminV1.OperationAuthenticationServiceLogin,
		logoutOperation: adminV1.OperationAuthenticationServiceLogout,
		// MFA 第二段校验同样产生登录结果（Passkey/备份码只走这一步），
		// 一并纳入登录审计，否则这些登录方式在审计里完全缺失
		verifyMfaOperation: adminV1.OperationMfaServiceVerifyMFAChallenge,
		// 联邦登录回调（OIDC/OAuth2 走 GET，SAML 走 POST 表单）同样产生登录结果
		federationCallbackOperation:    adminV1.OperationFederationServiceCallback,
		federationCallbackGetOperation: adminV1.OperationFederationServiceCallbackGet,
	}
	for _, o := range opts {
		o(&op)
	}

	if op.ecPrivateKey == nil || op.ecPublicKey == nil {
		op.ecPrivateKey, op.ecPublicKey, _ = generateECDSAKeyPair()
	}

	loginAuditLogMiddleware := NewLoginAuditLogMiddleware(&op)
	apiAuditLogMiddleware := NewApiAuditLogMiddleware(&op)

	return func(handler middleware.Handler) middleware.Handler {
		return func(ctx context.Context, req interface{}) (reply interface{}, err error) {
			startTime := time.Now()

			reply, err = handler(ctx, req)

			// 统计耗时
			latencyMs := time.Since(startTime).Milliseconds()

			if tr, ok := transport.FromServerContext(ctx); ok {
				var htr *http.Transport
				if htr, ok = tr.(*http.Transport); ok {
					loginAuditLogMiddleware.HandleWithReply(ctx, htr, reply, err)
					apiAuditLogMiddleware.Handle(ctx, htr, err, latencyMs)
				}
			}

			return
		}
	}
}
