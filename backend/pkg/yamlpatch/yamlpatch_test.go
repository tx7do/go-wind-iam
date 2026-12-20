package yamlpatch

import (
	"os"
	"path/filepath"
	"testing"
)

const sample = `# 整份配置的头注释
authenticator:
  # admin 段注释
  admin:
    method: "HS256" # 行注释
    key: "some_api_key"
  # risk 段注释（多行文档）
  # 第二行
  risk:
    enabled: false
`

func TestSetSectionReplacesButKeepsComments(t *testing.T) {
	out, err := SetSection([]byte(sample), "risk", map[string]any{
		"enabled":        true,
		"threshold_mfa":  40,
		"threshold_deny": 80,
	})
	if err != nil {
		t.Fatalf("SetSection: %v", err)
	}
	s := string(out)

	for _, want := range []string{
		"# 整份配置的头注释",
		"# admin 段注释",
		"# 行注释",
		"# risk 段注释（多行文档）",
		"# 第二行",
		`method: "HS256"`,
		"enabled: true",
	} {
		if !contains(s, want) {
			t.Errorf("output missing %q;\n---\n%s\n---", want, s)
		}
	}
	if contains(s, "enabled: false") {
		t.Errorf("stale section value not replaced:\n%s", s)
	}
}

func TestSetSectionAppendsWhenMissing(t *testing.T) {
	out, err := SetSection([]byte(sample), "password_policy", map[string]any{
		"min_length": 8,
	})
	if err != nil {
		t.Fatalf("SetSection: %v", err)
	}
	s := string(out)
	if !contains(s, "password_policy:") || !contains(s, "min_length: 8") {
		t.Errorf("section not appended:\n%s", s)
	}
	if !contains(s, "# risk 段注释（多行文档）") {
		t.Errorf("existing comments lost:\n%s", s)
	}
}

func TestSetSectionOnEmptyRaw(t *testing.T) {
	out, err := SetSection(nil, "password_policy", map[string]any{"min_length": 8})
	if err != nil {
		t.Fatalf("SetSection(nil): %v", err)
	}
	if !contains(string(out), "min_length: 8") {
		t.Errorf("empty-file append failed:\n%s", string(out))
	}
}

func TestSetSectionCommentOnlyFile(t *testing.T) {
	out, err := SetSection([]byte("# 只有注释\n"), "password_policy", map[string]any{"min_length": 8})
	if err != nil {
		t.Fatalf("SetSection: %v", err)
	}
	if !contains(string(out), "min_length: 8") {
		t.Errorf("comment-only file append failed:\n%s", string(out))
	}
}

func TestSetSectionRoundTripFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "authenticator.yaml")
	if err := os.WriteFile(path, []byte(sample), 0o600); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	out, err := SetSection(raw, "risk", map[string]any{"enabled": false})
	if err != nil {
		t.Fatal(err)
	}
	// 幂等：同值重写一次，文本应稳定（不再变动段落之外内容）
	out2, err := SetSection(out, "risk", map[string]any{"enabled": false})
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != string(out2) {
		t.Errorf("rewrite not idempotent:\n--- first ---\n%s\n--- second ---\n%s", out, out2)
	}
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (func() bool {
		for i := 0; i+len(sub) <= len(s); i++ {
			if s[i:i+len(sub)] == sub {
				return true
			}
		}
		return false
	})()
}
