package networkpolicy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestConfigStore_LoadAndSave(t *testing.T) {
	var nilStore *ConfigStore
	if got := nilStore.Path(); got != "" {
		t.Fatalf("nil store Path = %q, want empty", got)
	}
	if p, err := nilStore.Load(); err != nil || p.Enabled {
		t.Fatalf("nil store Load = (%+v, %v), want zero nil", p, err)
	}
	if err := nilStore.Save(Policy{Enabled: true}); err != nil {
		t.Fatalf("nil store Save error: %v", err)
	}

	// 缺失文件返回零值（全放行）
	dir := t.TempDir()
	path := filepath.Join(dir, "authenticator.yaml")
	store := NewConfigStore(path)
	if store.Path() != path {
		t.Fatalf("Path = %q, want %q", store.Path(), path)
	}
	p, err := store.Load()
	if err != nil || p.Enabled {
		t.Fatalf("missing file Load = (%+v, %v)", p, err)
	}

	// 保存保留注释与其他配置段
	initial := `authenticator:
  # admin comment
  admin:
    method: "HS256"
`
	if err := os.WriteFile(path, []byte(initial), 0o600); err != nil {
		t.Fatal(err)
	}
	want := Policy{
		Enabled:    true,
		AllowCIDRs: []string{"10.0.0.0/8", "192.168.1.0/24"},
		DenyCIDRs:  []string{"10.0.0.5/32"},
	}
	if err := store.Save(want); err != nil {
		t.Fatalf("Save error: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "# admin comment") {
		t.Fatalf("comment lost after Save:\n%s", raw)
	}
	got, err := store.Load()
	if err != nil {
		t.Fatalf("Load after Save error: %v", err)
	}
	if !got.Enabled || len(got.AllowCIDRs) != 2 || len(got.DenyCIDRs) != 1 {
		t.Fatalf("round-trip mismatch: got %+v, want %+v", got, want)
	}

	// 坏 YAML 返回错误，但 Check 应 fail-open
	badPath := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(badPath, []byte(":::[invalid"), 0o600); err != nil {
		t.Fatal(err)
	}
	badStore := NewConfigStore(badPath)
	if _, err := badStore.Load(); err == nil {
		t.Fatal("expected error loading invalid yaml")
	}
	if err := badStore.Check("1.2.3.4"); err != nil {
		t.Fatalf("Check must fail-open on config error, got %v", err)
	}
}

func TestConfigStore_Check(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "authenticator.yaml")
	store := NewConfigStore(path)

	// 禁用时全放行
	if err := store.Save(Policy{Enabled: false, DenyCIDRs: []string{"0.0.0.0/0"}}); err != nil {
		t.Fatal(err)
	}
	if err := store.Check("1.2.3.4"); err != nil {
		t.Fatalf("disabled policy must allow, got %v", err)
	}

	// 启用：deny 优先于 allow，allow 未命中拒绝，空 IP / 非法 IP 放行
	if err := store.Save(Policy{
		Enabled:    true,
		AllowCIDRs: []string{"10.0.0.0/8", "bad-cidr"},
		DenyCIDRs:  []string{"10.0.0.5/32", "also-bad"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.Check(""); err != nil {
		t.Fatalf("empty ip should pass: %v", err)
	}
	if err := store.Check("not-an-ip"); err != nil {
		t.Fatalf("invalid ip should pass: %v", err)
	}
	if err := store.Check("10.0.0.10"); err != nil {
		t.Fatalf("allowed ip rejected: %v", err)
	}
	if err := store.Check("10.0.0.5"); err == nil {
		t.Fatal("denied ip inside allow list must be rejected")
	}
	if err := store.Check("172.16.0.1"); err == nil {
		t.Fatal("ip outside allow list must be rejected")
	}

	// 仅启用且名单均为空 → 全放行
	if err := store.Save(Policy{Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if err := store.Check("172.16.0.1"); err != nil {
		t.Fatalf("empty lists should allow all: %v", err)
	}
}

func TestGlobalStoreHelpers(t *testing.T) {
	t.Cleanup(func() { SetStore(nil) })

	SetStore(nil)
	if got := GetStorePath(); got != "<nil>" {
		t.Fatalf("GetStorePath with nil = %q, want <nil>", got)
	}
	if err := CheckLoginIP("1.2.3.4"); err != nil {
		t.Fatalf("CheckLoginIP with nil store should allow, got %v", err)
	}

	path := filepath.Join(t.TempDir(), "auth.yaml")
	store := NewConfigStore(path)
	if err := store.Save(Policy{Enabled: true, DenyCIDRs: []string{"203.0.113.0/24"}}); err != nil {
		t.Fatal(err)
	}
	SetStore(store)
	if got := GetStorePath(); got != path {
		t.Fatalf("GetStorePath = %q, want %q", got, path)
	}
	if err := CheckLoginIP("203.0.113.42"); err == nil {
		t.Fatal("expected blocked IP from global store")
	}
	if err := CheckLoginIP("198.51.100.1"); err != nil {
		t.Fatalf("unexpected error for allowed IP: %v", err)
	}
}
