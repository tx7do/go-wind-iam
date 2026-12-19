package constants

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestIsReservedRoleCode 保留角色码判定：内置身份码与保留命名空间全数命中，
// 普通码（含非内置的 tenant: 前缀值）放行。该判定是角色 CRUD 的越权闸门，
// 误放行会让自建角色伪装成内置身份（登录态管理员标志按码值精确匹配）。
func TestIsReservedRoleCode(t *testing.T) {
	cases := []struct {
		name string
		code string
		want bool
	}{
		{"exact platform admin", PlatformAdminRoleCode, true},
		{"exact tenant manager", TenantAdminRoleCode, true},
		{"exact tenant admin template", TenantAdminTemplateRoleCode, true},
		{"platform namespace", "platform:foo", true},
		{"platform namespace bare prefix", PlatformRoleCodePrefix, true},
		{"template namespace", "template:foo", true},
		{"template namespace bare prefix", TemplateRoleCodePrefix, true},
		{"tenant non-builtin allowed", "tenant:sales", false},
		{"tenant namespace bare prefix", TenantRoleCodePrefix, false},
		{"tenant prefix lookalike", "xtenant:manager", false},
		{"plain code", "admin", false},
		{"case sensitive", "Platform:admin", false},
		{"case sensitive builtin", "Tenant:Manager", false},
		{"empty", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, IsReservedRoleCode(tc.code))
		})
	}
}

// TestRoleCodePrefixPredicates 角色码前缀谓词与模板码提取（0% 缺口补齐）。
func TestRoleCodePrefixPredicates(t *testing.T) {
	require.True(t, IsPlatformRoleCode("platform:super"))
	require.False(t, IsPlatformRoleCode("tenant:super"))
	require.True(t, IsTenantRoleCode("tenant:ops"))
	require.False(t, IsTenantRoleCode("platform:ops"))
	require.True(t, IsTemplateRoleCode("template:tenant:admin"))
	require.False(t, IsTemplateRoleCode("tenant:admin"))

	// 模板码提取：非模板码原样返回
	require.Equal(t, "tenant:admin", ExtractRoleCodeFromTemplate("template:tenant:admin"))
	require.Equal(t, "custom-role", ExtractRoleCodeFromTemplate("custom-role"))
	require.Equal(t, "", ExtractRoleCodeFromTemplate(""))

	// 前缀是「前缀+分隔符」整体，部分匹配不算
	require.False(t, IsPlatformRoleCode("platformX:super"))
	require.False(t, IsTemplateRoleCode("templateX:admin"))
}

// TestTenantManagerDeniedApiPath 租户管理员黑名单前缀匹配。
func TestTenantManagerDeniedApiPath(t *testing.T) {
	require.True(t, IsTenantManagerDeniedApiPath("/admin/v1/apis"))
	require.True(t, IsTenantManagerDeniedApiPath("/admin/v1/apis/x"))
	require.True(t, IsTenantManagerDeniedApiPath("/admin/v1/dict"))
	require.False(t, IsTenantManagerDeniedApiPath("/admin/v1/users"))
	require.False(t, IsTenantManagerDeniedApiPath(""))
}
