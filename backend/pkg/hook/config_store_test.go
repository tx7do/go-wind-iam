package hook

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestConfigStore_LoadAndSave(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "authenticator.yaml")
	initial := "authenticator:\n  admin:\n    method: HS256\n  hooks:\n    hooks_json: \"\"\n"
	require.NoError(t, os.WriteFile(path, []byte(initial), 0o644))

	store := NewConfigStore(path)

	// 空配置
	got, err := store.Load()
	require.NoError(t, err)
	require.Empty(t, got)

	// 保存两条
	in := []HookConfig{
		{Name: "notify-user", Event: EventUserCreated, URL: "https://hooks.example.com/iam", Secret: "s3cret"},
		{Name: "audit-login", Event: EventLoginFailed, URL: "https://hooks.example.com/login", TimeoutMS: 3000},
	}
	require.NoError(t, store.Save(in))

	got, err = store.Load()
	require.NoError(t, err)
	require.Len(t, got, 2)
	require.Equal(t, "notify-user", got[0].Name)
	require.Equal(t, EventUserCreated, got[0].Event)
	require.Equal(t, "s3cret", got[0].Secret)
	require.Equal(t, 3000, got[1].TimeoutMS)

	// 其它配置项仍在
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Contains(t, string(raw), "admin")
	require.Contains(t, string(raw), "HS256")
}

func TestConfigStore_MissingFile(t *testing.T) {
	store := NewConfigStore(filepath.Join(t.TempDir(), "nope.yaml"))

	got, err := store.Load()
	require.NoError(t, err)
	require.Empty(t, got)

	require.NoError(t, store.Save([]HookConfig{{Name: "a", URL: "https://x"}}))
	got, err = store.Load()
	require.NoError(t, err)
	require.Len(t, got, 1)
}

func TestConfigManager_CRUD(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "authenticator.yaml")
	require.NoError(t, os.WriteFile(path, []byte("authenticator:\n  admin:\n    method: HS256\n"), 0o644))

	store := NewConfigStore(path)
	mgr := NewConfigManager(nil, store)

	// Create
	cfg := HookConfig{Name: "notify-user", Event: EventUserCreated, URL: "https://hooks.example.com/iam"}
	require.NoError(t, mgr.Create(cfg))
	require.Len(t, mgr.List(), 1)

	// 重名
	require.Error(t, mgr.Create(cfg))

	// 非法配置
	require.Error(t, mgr.Create(HookConfig{Name: "", URL: "https://x"}))
	require.Error(t, mgr.Create(HookConfig{Name: "x", URL: ""}))
	require.Error(t, mgr.Create(HookConfig{Name: "x", URL: "https://x", Event: "bogus.event"}))

	// Update
	cfg.URL = "https://hooks.example.com/v2"
	cfg.TimeoutMS = 5000
	require.NoError(t, mgr.Update("notify-user", cfg))
	got, ok := mgr.Get("notify-user")
	require.True(t, ok)
	require.Equal(t, "https://hooks.example.com/v2", got.URL)
	require.Equal(t, 5000, got.TimeoutMS)

	// 更新不存在的
	require.Error(t, mgr.Update("missing", cfg))

	// 落盘后可从文件读回
	fromFile, err := store.Load()
	require.NoError(t, err)
	require.Len(t, fromFile, 1)
	require.Equal(t, "https://hooks.example.com/v2", fromFile[0].URL)

	// Delete
	require.NoError(t, mgr.Delete("notify-user"))
	require.Empty(t, mgr.List())
	require.Error(t, mgr.Delete("notify-user"))

	fromFile, err = store.Load()
	require.NoError(t, err)
	require.Empty(t, fromFile)
}

func TestConfigManager_NilStore(t *testing.T) {
	mgr := NewConfigManager([]HookConfig{{Name: "a", URL: "https://x"}}, nil)
	require.Len(t, mgr.List(), 1)
	require.NoError(t, mgr.Create(HookConfig{Name: "b", URL: "https://y"}))
	require.Len(t, mgr.List(), 2)
}
