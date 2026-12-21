package service

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/tx7do/go-utils/trans"

	identityV1 "go-wind-iam/api/gen/go/identity/service/v1"

	"go-wind-iam/pkg/hook"
)

func tmplTestUser() *identityV1.User {
	return &identityV1.User{
		Id:              trans.Ptr(int64(42)),
		TenantId:        trans.Ptr(int64(1)),
		Username:        trans.Ptr("alice"),
		Email:           trans.Ptr("alice@example.com"),
		Realname:        trans.Ptr("Alice Wang"),
		ExtraAttributes: trans.Ptr(`{"department":"platform","level":3}`),
	}
}

// TestRenderExtraClaimTemplates claims 模板：用户字段 / 自定义属性 / 静态值透传。
func TestRenderExtraClaimTemplates(t *testing.T) {
	data := buildClaimTemplateData(tmplTestUser(), []string{"editor"})

	extra := map[string]any{
		"email":      "{{.Email}}",
		"org":        "{{.Custom.department}}",
		"who":        "{{.Username}} <{{.Email}}>",
		"static":     "hello",
		"number":     float64(7),
		"broken":     "{{.NoSuchFunc}}", // 渲染失败保留原值
		"bad_syntax": "{{.Email",
	}
	got := renderExtraClaimTemplates(extra, data)

	require.Equal(t, "alice@example.com", got["email"])
	require.Equal(t, "platform", got["org"])
	require.Equal(t, "alice <alice@example.com>", got["who"])
	require.Equal(t, "hello", got["static"])
	require.Equal(t, float64(7), got["number"])
	require.Equal(t, "{{.NoSuchFunc}}", got["broken"], "执行失败保留原值")
	require.Equal(t, "{{.Email", got["bad_syntax"], "语法错误保留原值")
}

// TestBuildClaimTemplateData 上下文构造：extra_attributes 非法 JSON 静默为空。
func TestBuildClaimTemplateData(t *testing.T) {
	d := buildClaimTemplateData(tmplTestUser(), []string{"editor", "viewer"})
	require.Equal(t, int64(42), d.UserID)
	require.Equal(t, []string{"editor", "viewer"}, d.Roles)
	require.Equal(t, "platform", d.Custom["department"])

	u := tmplTestUser()
	u.ExtraAttributes = trans.Ptr("not-json")
	d2 := buildClaimTemplateData(u, nil)
	require.Empty(t, d2.Custom)
	require.Nil(t, d2.Roles)
}

// TestEmitTokenIssuedHook token.issued 旁路派发：nil 钩子安全、payload 完整。
func TestEmitTokenIssuedHook(t *testing.T) {
	var captured []hook.Event
	reg := hook.NewRegistry()
	require.NoError(t, reg.RegisterFor([]hook.EventType{hook.EventTokenIssued},
		&hook.ActionFunc{ActionName: "capture", Fn: func(_ context.Context, e hook.Event) error {
			captured = append(captured, e)
			return nil
		}}))
	h := hook.NewHandler(reg, 5*time.Second)

	s := &OidcService{hookHandler: h}
	s.emitTokenIssuedHook(t.Context(), "app-1", "authorization_code", "openid email", tmplTestUser())
	require.Len(t, captured, 1)
	require.Equal(t, hook.EventTokenIssued, captured[0].Type)
	require.Equal(t, "app-1", captured[0].Payload["client_id"])
	require.Equal(t, "authorization_code", captured[0].Payload["grant"])

	// nil 钩子 / nil 用户：静默
	var nilSvc *OidcService
	nilSvc.emitTokenIssuedHook(t.Context(), "app", "grant", "", tmplTestUser())
	s.hookHandler = nil
	s.emitTokenIssuedHook(t.Context(), "app", "grant", "", nil)
}
