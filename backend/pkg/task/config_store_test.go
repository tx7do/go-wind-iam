package task

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// writeAuthenticatorYaml 写一份带其它段的最小 authenticator.yaml（验证保存时保留其它段）。
func writeAuthenticatorYaml(t *testing.T, extra map[string]any) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "authenticator.yaml")
	doc := map[string]any{
		"authenticator": map[string]any{
			"encryption_key": "keep-me",
		},
	}
	for k, v := range extra {
		root := doc["authenticator"].(map[string]any)
		root[k] = v
	}
	raw, err := yaml.Marshal(doc)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, raw, 0o644))
	return path
}

// TestPeriodicConfigStore_MissingFile 文件不存在返回默认配置（全启用 + 内置 cron）。
func TestPeriodicConfigStore_MissingFile(t *testing.T) {
	store := NewPeriodicConfigStore(filepath.Join(t.TempDir(), "no-such.yaml"))
	cfg, err := store.Load()
	require.NoError(t, err)
	require.Equal(t, DefaultPeriodicConfig(), cfg)
}

// TestPeriodicConfigStore_EmptyPath 空路径退化为内存默认值，Save 是 no-op。
func TestPeriodicConfigStore_EmptyPath(t *testing.T) {
	store := NewPeriodicConfigStore("")
	cfg, err := store.Load()
	require.NoError(t, err)
	require.True(t, cfg.Enabled("directory_sync"))
	require.NoError(t, store.Save(DefaultPeriodicConfig()))
}

// TestPeriodicConfigStore_LoadAndSave 读写回环：改写 cron / 开关后 Load 得到相同值，
// 且文件里的其它段（encryption_key）不被破坏。
func TestPeriodicConfigStore_LoadAndSave(t *testing.T) {
	path := writeAuthenticatorYaml(t, nil)
	store := NewPeriodicConfigStore(path)

	cfg := DefaultPeriodicConfig()
	cfg.DirectorySyncEnabled = false
	cfg.DirectorySyncCron = "*/5 * * * *"
	require.NoError(t, ValidatePeriodicConfig(cfg))
	require.NoError(t, store.Save(cfg))

	got, err := store.Load()
	require.NoError(t, err)
	require.Equal(t, cfg, got)
	require.False(t, got.Enabled("directory_sync"))
	require.Equal(t, "*/5 * * * *", got.Cron("directory_sync"))
	require.True(t, got.Enabled("dynamic_group_reconcile"))

	// 其它段保留
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Contains(t, string(raw), "keep-me")
}

// TestPeriodicConfigStore_PartialSection 段缺失的键回退默认（cron 缺省回内置值）。
func TestPeriodicConfigStore_PartialSection(t *testing.T) {
	path := writeAuthenticatorYaml(t, map[string]any{
		"periodic": map[string]any{
			"directory_sync_enabled": false,
		},
	})
	store := NewPeriodicConfigStore(path)

	cfg, err := store.Load()
	require.NoError(t, err)
	require.False(t, cfg.Enabled("directory_sync"))
	require.Equal(t, DirectorySyncCronSpec, cfg.Cron("directory_sync"), "cron 缺省回内置值")
}

// TestValidatePeriodicConfig cron 必须是 5 段式且非空。
func TestValidatePeriodicConfig(t *testing.T) {
	require.NoError(t, ValidatePeriodicConfig(DefaultPeriodicConfig()))

	bad := DefaultPeriodicConfig()
	bad.DynamicGroupCron = "*/10 * * *"
	require.Error(t, ValidatePeriodicConfig(bad))

	bad2 := DefaultPeriodicConfig()
	bad2.PrivilegeExpireCron = ""
	require.Error(t, ValidatePeriodicConfig(bad2))
}
