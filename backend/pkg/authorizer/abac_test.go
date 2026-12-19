package authorizer

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestParseCondition_Empty(t *testing.T) {
	require.Empty(t, ParseCondition(""))
	require.Empty(t, ParseCondition("   "))
	require.True(t, EvaluateCondition(ParseCondition(""), &AuthContext{}))
	require.True(t, EvaluateConditionExpr("", &AuthContext{}))
}

func TestParseCondition_Equality(t *testing.T) {
	conds := ParseCondition("tenant_id == 1")
	require.Len(t, conds, 1)
	require.Equal(t, "tenant_id", conds[0].Field)
	require.Equal(t, "==", conds[0].Op)
	require.Equal(t, "1", conds[0].Value)

	require.True(t, EvaluateCondition(conds, &AuthContext{TenantID: 1}))
	require.False(t, EvaluateCondition(conds, &AuthContext{TenantID: 2}))
}

func TestParseCondition_Inequality(t *testing.T) {
	conds := ParseCondition("tenant_id != 0")
	require.True(t, EvaluateCondition(conds, &AuthContext{TenantID: 1}))
	require.False(t, EvaluateCondition(conds, &AuthContext{TenantID: 0}))
}

func TestParseCondition_In(t *testing.T) {
	conds := ParseCondition("method in GET,POST")
	require.Len(t, conds, 1)
	require.Equal(t, "in", conds[0].Op)

	require.True(t, EvaluateCondition(conds, &AuthContext{Method: "GET"}))
	require.True(t, EvaluateCondition(conds, &AuthContext{Method: "POST"}))
	require.False(t, EvaluateCondition(conds, &AuthContext{Method: "DELETE"}))
}

func TestParseCondition_Contains(t *testing.T) {
	conds := ParseCondition("path contains /admin")
	require.True(t, EvaluateCondition(conds, &AuthContext{Path: "/admin/v1/users"}))
	require.False(t, EvaluateCondition(conds, &AuthContext{Path: "/api/v1/users"}))
}

func TestParseCondition_NumericCompare(t *testing.T) {
	now := time.Date(2025, 1, 1, 14, 0, 0, 0, time.UTC)

	require.True(t, EvaluateCondition(ParseCondition("hour >= 9"), &AuthContext{Time: now}))
	require.True(t, EvaluateCondition(ParseCondition("hour <= 18"), &AuthContext{Time: now}))
	require.False(t, EvaluateCondition(ParseCondition("hour > 14"), &AuthContext{Time: now}))
	require.False(t, EvaluateCondition(ParseCondition("hour < 14"), &AuthContext{Time: now}))

	// 组合：工作时段
	expr := "hour >= 9 && hour <= 18"
	require.True(t, EvaluateConditionExpr(expr, &AuthContext{Time: now}))
	require.False(t, EvaluateConditionExpr(expr, &AuthContext{Time: time.Date(2025, 1, 1, 3, 0, 0, 0, time.UTC)}))
}

func TestParseCondition_Between(t *testing.T) {
	now := time.Date(2025, 1, 1, 14, 0, 0, 0, time.UTC)
	require.True(t, EvaluateConditionExpr("hour between 9,18", &AuthContext{Time: now}))
	require.False(t, EvaluateConditionExpr("hour between 0,6", &AuthContext{Time: now}))
}

func TestParseCondition_OrGroups(t *testing.T) {
	expr := "tenant_id == 1 || tenant_id == 2"
	require.True(t, EvaluateConditionExpr(expr, &AuthContext{TenantID: 1}))
	require.True(t, EvaluateConditionExpr(expr, &AuthContext{TenantID: 2}))
	require.False(t, EvaluateConditionExpr(expr, &AuthContext{TenantID: 3}))

	// 组内 AND + 组间 OR
	expr2 := "tenant_id == 1 && method == GET || tenant_id == 2"
	require.True(t, EvaluateConditionExpr(expr2, &AuthContext{TenantID: 1, Method: "GET"}))
	require.False(t, EvaluateConditionExpr(expr2, &AuthContext{TenantID: 1, Method: "POST"}))
	require.True(t, EvaluateConditionExpr(expr2, &AuthContext{TenantID: 2, Method: "POST"}))
}

func TestParseCondition_Invalid(t *testing.T) {
	// 无合法运算符：占位条件恒假（fail-closed），不误放行
	require.NotEmpty(t, ParseCondition("tenant_id 1"))
	require.False(t, EvaluateConditionExpr("tenant_id 1", &AuthContext{TenantID: 999}))
	// 未知运算符按不匹配处理
	require.False(t, EvaluateConditionExpr("tenant_id ~ 1", &AuthContext{TenantID: 1}))
	require.False(t, EvaluateConditionExpr("tenant_id == 1 && tenant_id ~ 1", &AuthContext{TenantID: 1}))
}

func TestSplitPolicyDomain(t *testing.T) {
	tenant, cond := SplitPolicyDomain("1|tenant_id == 1")
	require.Equal(t, "1", tenant)
	require.Equal(t, "tenant_id == 1", cond)

	tenant, cond = SplitPolicyDomain("42")
	require.Equal(t, "42", tenant)
	require.Empty(t, cond)

	tenant, cond = SplitPolicyDomain("tenant_id == 7")
	require.Empty(t, tenant)
	require.Equal(t, "tenant_id == 7", cond)

	tenant, cond = SplitPolicyDomain("")
	require.Empty(t, tenant)
	require.Empty(t, cond)
}

func TestConditionFromPolicy(t *testing.T) {
	conds := ConditionFromPolicy("1|tenant_id == 1 && hour >= 9")
	require.Len(t, conds, 2)
	require.Equal(t, "tenant_id", conds[0].Field)
	require.Equal(t, "hour", conds[1].Field)

	require.Empty(t, ConditionFromPolicy("1"))
}

func TestAuthContext_Get(t *testing.T) {
	ac := &AuthContext{
		TenantID:   5,
		UserID:     9,
		Method:     "POST",
		Path:       "/admin/v1/users",
		IP:         "10.0.0.1",
		Time:       time.Date(2025, 1, 1, 14, 0, 0, 0, time.UTC),
		Attributes: map[string]string{"header_x_role": "ops"},
	}

	require.Equal(t, "5", ac.Get("tenant_id"))
	require.Equal(t, "9", ac.Get("user_id"))
	require.Equal(t, "POST", ac.Get("method"))
	require.Equal(t, "/admin/v1/users", ac.Get("path"))
	require.Equal(t, "10.0.0.1", ac.Get("ip"))
	require.Equal(t, "14", ac.Get("hour"))
	require.Equal(t, "ops", ac.Get("header_x_role"))
	require.Equal(t, "", ac.Get("unknown"))

	var nilAC *AuthContext
	require.Equal(t, "", nilAC.Get("tenant_id"))
}

func TestWithAuthContext(t *testing.T) {
	require.Nil(t, AuthContextFromContext(nil))
	require.Nil(t, AuthContextFromContext(t.Context()))

	ac := &AuthContext{TenantID: 3}
	ctx := WithAuthContext(t.Context(), ac)
	require.Same(t, ac, AuthContextFromContext(ctx))
}
