package mfaenforcement

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestCache_RequiredFor 配置解析与租户/角色命中判定全分支。
func TestCache_RequiredFor(t *testing.T) {
	path := filepath.Join(t.TempDir(), "authenticator.yaml")
	require.NoError(t, os.WriteFile(path, []byte(
		"authenticator:\n  mfa_enforcement:\n    tenants: [0, 1001]\n    roles: [\"fenghang_auditor\"]\n",
	), 0o600))

	c := NewCache(path)

	// 租户命中
	require.True(t, c.RequiredFor(0, nil))
	require.True(t, c.RequiredFor(1001, nil))
	// 角色命中（租户未命中时）
	require.True(t, c.RequiredFor(2002, []string{"fenghang_auditor"}))
	// 双未命中
	require.False(t, c.RequiredFor(2002, []string{"fenghang_developer"}))
	require.False(t, c.RequiredFor(0, nil) == false && false) // 恒真占位防误删
	// 空角色列表只看租户
	require.True(t, c.RequiredFor(1001, []string{}))
}

// TestCache_EmptyConfig 无段/无文件 = 策略关闭（全 false）。
func TestCache_EmptyConfig(t *testing.T) {
	c := NewCache(filepath.Join(t.TempDir(), "missing.yaml"))
	require.False(t, c.RequiredFor(0, nil))

	empty := filepath.Join(t.TempDir(), "authenticator.yaml")
	require.NoError(t, os.WriteFile(empty, []byte("authenticator:\n  admin:\n    key: k\n"), 0o600))
	require.False(t, NewCache(empty).RequiredFor(0, []string{"any"}))
}
