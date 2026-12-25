package passwordpolicy

import (
	"crypto/sha1"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateAgainst(t *testing.T) {
	policy := Policy{MinLength: 10, RequireUppercase: true, RequireDigit: true}

	v := validateAgainst(policy, "Xy9abcdEFgh")
	if len(v) != 0 {
		t.Errorf("compliant password flagged: %v", v)
	}
	v = validateAgainst(policy, "abc")
	if len(v) != 3 {
		t.Errorf("weak password violations = %v, want 3 items", v)
	}
	v = validateAgainst(policy, "abcdefghij")
	if len(v) != 2 {
		t.Errorf("missing upper+digit not both flagged: %v", v)
	}
}

func TestNormalizeDefaultFloor(t *testing.T) {
	zero := Policy{MinLength: 0}
	if got := zero.normalize().MinLength; got != 8 {
		t.Errorf("min_length<=0 should floor to 8, got %d", got)
	}
	if got := Default().MinLength; got != 8 {
		t.Errorf("Default() min_length = %d, want 8", got)
	}
}

func TestConfigStoreSavePreservesComments(t *testing.T) {
	sample := `authenticator:
  # admin 段注释
  admin:
    method: "HS256" # 行注释
  # risk 段文档注释
  risk:
    enabled: false
`
	dir := t.TempDir()
	path := filepath.Join(dir, "authenticator.yaml")
	if err := os.WriteFile(path, []byte(sample), 0o600); err != nil {
		t.Fatal(err)
	}

	store := NewConfigStore(path)
	if err := store.Save(Policy{MinLength: 10, RequireDigit: true}); err != nil {
		t.Fatalf("Save: %v", err)
	}

	out, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	for _, want := range []string{"# admin 段注释", "# 行注释", "# risk 段文档注释", `method: "HS256"`} {
		if !strings.Contains(s, want) {
			t.Errorf("comment/value lost after Save: %q missing in\n%s", want, s)
		}
	}
	if !strings.Contains(s, "min_length: 10") {
		t.Errorf("policy not written:\n%s", s)
	}

	// 回读一致
	policy, err := store.Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if policy.MinLength != 10 || !policy.RequireDigit || policy.RequireUppercase {
		t.Errorf("round-trip policy = %+v", policy)
	}
}

func TestConfigStoreLoadMissingFile(t *testing.T) {
	store := NewConfigStore(filepath.Join(t.TempDir(), "absent.yaml"))
	policy, err := store.Load()
	if err != nil {
		t.Fatalf("Load on missing file should not error: %v", err)
	}
	if policy.MinLength != 8 {
		t.Errorf("missing file policy = %+v, want Default", policy)
	}
}

func TestConfigStoreSavePersistsCheckLeaked(t *testing.T) {
	path := filepath.Join(t.TempDir(), "authenticator.yaml")
	store := NewConfigStore(path)
	if err := store.Save(Policy{MinLength: 12, RequireSpecial: true, CheckLeaked: true}); err != nil {
		t.Fatalf("Save: %v", err)
	}
	got, err := store.Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !got.CheckLeaked || got.MinLength != 12 || !got.RequireSpecial {
		t.Fatalf("Save/Load dropped fields: %+v", got)
	}
	if store.Path() != path {
		t.Fatalf("Path = %q, want %q", store.Path(), path)
	}
	var nilStore *ConfigStore
	if nilStore.Path() != "" {
		t.Fatalf("nil store Path = %q", nilStore.Path())
	}
}

func TestPolicyForTenantAndGlobalValidate(t *testing.T) {
	content := `authenticator:
  password_policy:
    min_length: 8
    require_lowercase: true
  tenant_overrides:
    42:
      min_length: 12
      require_uppercase: true
      require_digit: true
      require_special: true
`
	path := filepath.Join(t.TempDir(), "authenticator.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	store := NewConfigStore(path)
	SetStore(store)
	t.Cleanup(func() { SetStore(nil) })

	if v := ValidatePassword("abcdefgh"); len(v) != 0 {
		t.Fatalf("base policy unexpected violations: %v", v)
	}
	if v := ValidatePasswordForTenant(42, "abcdefgh"); len(v) == 0 {
		t.Fatal("tenant 42 override must reject weak password")
	}
	if v := ValidatePasswordForTenant(42, "Abcdefgh12!@"); len(v) != 0 {
		t.Fatalf("tenant 42 strong password rejected: %v", v)
	}
	if v := store.Validate("short"); len(v) == 0 {
		t.Fatal("store.Validate must reject short password")
	}
}

func TestHIBPCheckLeaked(t *testing.T) {
	orig := HIBPAPIBase
	t.Cleanup(func() { HIBPAPIBase = orig })

	pw := "Password123!"
	sum := sha1.Sum([]byte(pw))
	h := strings.ToUpper(hex.EncodeToString(sum[:]))
	prefix, suffix := h[:5], h[5:]

	var status int
	var body string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/"+prefix {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	defer ts.Close()
	HIBPAPIBase = ts.URL + "/"

	// count > 0 → leaked
	status = http.StatusOK
	body = suffix + ":42\n"
	if !hibpCheckLeaked(pw) {
		t.Fatal("expected leaked=true for count > 0")
	}
	if v := validateAgainst(Policy{MinLength: 8, CheckLeaked: true}, pw); len(v) == 0 {
		t.Fatal("validateAgainst must flag leaked password")
	}

	// count == 0 → not leaked
	body = suffix + ":0\n"
	if hibpCheckLeaked(pw) {
		t.Fatal("expected leaked=false for count == 0")
	}

	// non-200 → fail-open
	status = http.StatusTooManyRequests
	body = suffix + ":99\n"
	if hibpCheckLeaked(pw) {
		t.Fatal("expected fail-open (false) on non-200 status")
	}
}
