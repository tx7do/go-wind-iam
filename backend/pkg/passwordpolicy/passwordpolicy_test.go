package passwordpolicy

import (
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
