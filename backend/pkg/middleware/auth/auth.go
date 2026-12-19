package auth

import (
	"context"
	"time"

	"github.com/go-kratos/kratos/v2/log"
	"github.com/go-kratos/kratos/v2/middleware"
	"github.com/go-kratos/kratos/v2/transport"
	"github.com/go-kratos/kratos/v2/transport/http"

	"github.com/tx7do/go-crud/viewer"
	"go.opentelemetry.io/otel/trace"

	authenticationV1 "go-wind-iam/api/gen/go/authentication/service/v1"

	authnEngine "github.com/tx7do/kratos-authn/engine"
	authzEngine "github.com/tx7do/kratos-authz/engine"

	appViewer "go-wind-iam/pkg/entgo/viewer"
	"go-wind-iam/pkg/metadata"
	oidcLib "go-wind-iam/pkg/oidc"
)

var defaultAction = authzEngine.Action("ANY")

// Server 衔接认证和鉴权
func Server(opts ...Option) middleware.Middleware {
	op := options{
		log: log.NewHelper(log.With(log.DefaultLogger, "module", "auth/middleware")),

		injectOperatorId: false,
		injectTenantId:   false,
		enableAuthz:      true,
		injectEnt:        true,
		injectMetadata:   true,
	}
	for _, o := range opts {
		o(&op)
	}

	return func(handler middleware.Handler) middleware.Handler {
		return func(ctx context.Context, req any) (any, error) {
			//op.log.Debugf("auth middleware: processing request")

			tr, ok := transport.FromServerContext(ctx)
			if !ok {
				op.log.Errorf("auth middleware: missing transport in context")
				return nil, ErrWrongContext
			}

			token, err := authnEngine.AuthFromMD(ctx, authnEngine.BearerWord, authnEngine.ContextTypeKratosMetaData)
			if err != nil {
				return nil, ErrMissingBearerToken
			}

			if op.accessTokenChecker == nil {
				op.log.Errorf("auth middleware: access token checker is not configured")
				return nil, ErrAccessTokenCheckerNotConfigured
			}

			var tokenPayload *authenticationV1.UserTokenPayload
			var valid bool
			if valid, tokenPayload = op.accessTokenChecker.IsValidAccessToken(ctx, token, false); !valid {
				op.log.Errorf("auth middleware: invalid access token")
				return nil, ErrAccessTokenExpired
			}

			ctx = NewContext(ctx, tokenPayload)

			// DPoP 持有者绑定（RFC 9449 §4.3）：令牌带 cnf.jkt 时，请求必须携带
			// 与令牌公钥指纹匹配的 DPoP 证明，且 htm/htu 与实际请求一致。
			if tokenPayload.GetDpopJkt() != "" {
				if !op.dpopEnabled {
					op.log.Errorf("auth middleware: dpop-bound token rejected (dpop disabled)")
					return nil, ErrInvalidDPoPProof
				}
				if htr, ok := tr.(*http.Transport); ok && htr.Request() != nil {
					req := htr.Request()
					proof := req.Header.Get(oidcLib.HeaderDPoP)
					if proof == "" {
						return nil, ErrMissingDPoPProof
					}
					parsed, perr := oidcLib.ParseDPoPProof(proof, req.Method, requestURL(req), time.Now())
					if perr != nil {
						op.log.Errorf("auth middleware: invalid dpop proof: %v", perr)
						return nil, ErrInvalidDPoPProof
					}
					if parsed.JKT != tokenPayload.GetDpopJkt() {
						op.log.Errorf("auth middleware: dpop proof key mismatch")
						return nil, ErrDPoPKeyMismatch
					}
					// DPoP-Nonce 强制模式（RFC 9449 §5）：证明必须携带有效的
					// 服务端 nonce（一次性消费）;缺失/过期/重放 → use_dpop_nonce。
					if op.dpopNonceRequired && op.dpopNonce != nil {
						if !op.dpopNonce.Verify(parsed.Nonce) {
							return nil, ErrUseDPoPNonce
						}
					}
				}
			}

			// mTLS 证书绑定（RFC 8705 §3）：令牌带 cnf.x5t#S256 时，请求必须
			// 携带指纹一致的客户端证书（经网关转发头提供）。
			if tokenPayload.GetMtlsX5TS256() != "" {
				if !op.dpopEnabled {
					op.log.Errorf("auth middleware: mtls-bound token rejected (binding disabled)")
					return nil, ErrInvalidClientCert
				}
				if htr, ok := tr.(*http.Transport); ok && htr.Request() != nil {
					req := htr.Request()
					presented, cerr := oidcLib.ClientCertThumbprintFromHeaders(req.Header.Get)
					if cerr != nil || presented == "" {
						return nil, ErrMissingClientCert
					}
					if !oidcLib.VerifyCertThumbprint(tokenPayload.GetMtlsX5TS256(), presented) {
						op.log.Errorf("auth middleware: client certificate thumbprint mismatch")
						return nil, ErrClientCertMismatch
					}
				}
			}

			if op.injectOperatorId {
				if err = setRequestOperationId(req, tokenPayload); err != nil {
					op.log.Errorf("auth middleware: invalid token payload in context [%s]", err.Error())
					return nil, err
				}
			}
			if op.injectTenantId {
				if err = setRequestTenantId(req, tokenPayload); err != nil {
					op.log.Errorf("auth middleware: invalid token payload in context [%s]", err.Error())
					return nil, err
				}
			}

			if op.injectEnt {
				var traceID string
				spanContext := trace.SpanContextFromContext(ctx)
				if spanContext.HasTraceID() {
					traceID = spanContext.TraceID().String()
				}

				userViewer := appViewer.NewUserViewer(
					int64(tokenPayload.GetUserId()),
					int64(tokenPayload.GetTenantId()),
					int64(tokenPayload.GetOrgUnitId()),
					traceID,
					tokenPayload.GetDataScope(),
				)
				ctx = viewer.WithContext(ctx, userViewer)
			}

			if op.injectMetadata {
				//op.log.Debugf("auth middleware: injecting operator metadata into context")
				operator := metadata.NewUserOperator(
					int64(tokenPayload.GetUserId()),
					int64(tokenPayload.GetTenantId()),
					int64(tokenPayload.GetOrgUnitId()),
					tokenPayload.GetDataScope(),
				)
				ctx, err = metadata.NewContext(ctx, operator)
				if err != nil {
					op.log.Errorf("auth middleware: failed to inject operator metadata into context [%s]", err.Error())
					return nil, err
				}
				//op.log.Debugf("auth middleware: successfully injected operator metadata into context")
				if htr, ok := tr.(*http.Transport); ok {
					if err = metadata.SetOperatorToRequestHeader(htr.RequestHeader(), operator); err != nil {
						op.log.Errorf("auth middleware: failed to set operator metadata to request header [%s]", err.Error())
					}
				}
			}

			if op.enableAuthz {
				ctx, err = processAuthz(ctx, tr, tokenPayload)
				if err != nil {
					op.log.Errorf("auth middleware: authorization failed [%s]", err.Error())
					return nil, err
				}
			}

			return handler(ctx, req)
		}
	}
}
