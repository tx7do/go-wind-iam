package logging

import (
	"context"
	"net/http"
	"testing"

	"github.com/go-kratos/kratos/v2/errors"
	khttp "github.com/go-kratos/kratos/v2/transport/http"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	adminV1 "go-wind-iam/api/gen/go/admin/service/v1"
	auditV1 "go-wind-iam/api/gen/go/audit/service/v1"
)

// federationReplyStub 模拟联邦回调响应（只实现审计需要的两个 getter）。
type federationReplyStub struct {
	username string
	userId   int64
}

func (r federationReplyStub) GetUsername() string { return r.username }
func (r federationReplyStub) GetUserId() int64    { return r.userId }

// TestFederationCallbackLoginAudit 联邦回调应产出登录审计台账：
// 登录方式记第三方登录，用户名/用户 ID 从响应体补全。
func TestFederationCallbackLoginAudit(t *testing.T) {
	var captured *auditLoginLog
	lm := NewLoginAuditLogMiddleware(&options{
		loginOperation:                 testLoginOperation,
		logoutOperation:                testLogoutOperation,
		federationCallbackOperation:    "/iam/v1/federation/callback/{provider}",
		federationCallbackGetOperation: "/iam/v1/federation/callback/{provider}",
		writeLoginLogFunc: func(_ context.Context, data *auditLoginLog) error {
			captured = data
			return nil
		},
	})

	reply := federationReplyStub{username: "samluser", userId: 42}
	withKratosTransport(t, http.MethodPost, "/iam/v1/federation/callback/{provider}", map[string]string{
		"X-Forwarded-For": "203.0.113.9",
		"X-Request-ID":    "rid-fed-1",
	}, "SAMLResponse=abc&RelayState=xyz", func(htr *khttp.Transport) {
		lm.HandleWithReply(context.Background(), htr, reply, nil)
	})

	require.NotNil(t, captured, "联邦回调必须产出登录审计台账")
	assert.Equal(t, auditV1.LoginAuditLog_LOGIN, *captured.ActionType)
	assert.Equal(t, auditV1.LoginAuditLog_OIDC_SOCIAL, *captured.LoginMethod,
		"联邦登录应记为第三方登录")
	assert.Equal(t, "samluser", *captured.Username, "用户名应从响应体补全")
	assert.Equal(t, int64(42), *captured.UserId, "用户 ID 应从响应体补全")
	assert.Equal(t, auditV1.LoginAuditLog_SUCCESS, *captured.Status)
	assert.Equal(t, "203.0.113.9", *captured.IpAddress)
	assert.Equal(t, "rid-fed-1", *captured.RequestId)
	assert.NotEmpty(t, *captured.LogHash)
}

// TestFederationCallbackLoginAuditFailed 联邦回调失败也记台账（状态为 FAILED）。
func TestFederationCallbackLoginAuditFailed(t *testing.T) {
	var captured *auditLoginLog
	lm := NewLoginAuditLogMiddleware(&options{
		federationCallbackOperation: "/iam/v1/federation/callback/{provider}",
		writeLoginLogFunc: func(_ context.Context, data *auditLoginLog) error {
			captured = data
			return nil
		},
	})

	withKratosTransport(t, http.MethodGet, "/iam/v1/federation/callback/{provider}", nil, "", func(htr *khttp.Transport) {
		lm.HandleWithReply(context.Background(), htr, nil, errorsUnauthorized())
	})

	require.NotNil(t, captured)
	assert.Equal(t, auditV1.LoginAuditLog_FAILED, *captured.Status)
	assert.Equal(t, auditV1.LoginAuditLog_OIDC_SOCIAL, *captured.LoginMethod)
}

// TestFederationCallbackRealReplyType admin 侧真实响应类型应满足 getter 断言。
func TestFederationCallbackRealReplyType(t *testing.T) {
	var log auditV1.LoginAuditLog
	fillFederationLoginLog(&log, &adminV1.FederationCallbackResponse{
		Username: "alice",
		UserId:   7,
	})
	require.NotNil(t, log.Username)
	assert.Equal(t, "alice", *log.Username)
	require.NotNil(t, log.UserId)
	assert.Equal(t, int64(7), *log.UserId)
}

func errorsUnauthorized() error {
	return errors.Unauthorized("UNAUTHORIZED", "federation failed")
}
