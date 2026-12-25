// Package passwordpolicy 密码策略：复杂度规则的管理台可读可改与校验。
//
// 策略落在 configs/authenticator.yaml 的 authenticator.password_policy 段
// （与 risk/hooks/periodic 同一份文件），管理台保存后 core 端每次密码写入
// 现读现校验（密码写入低频，无需缓存），无需重启即生效。
package passwordpolicy

import (
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"gopkg.in/yaml.v3"

	"go-wind-iam/pkg/yamlpatch"
)

// Policy 密码复杂度策略。
type Policy struct {
	// MinLength 最小长度（默认 8；<=0 时按 8 处理）
	MinLength int `json:"minLength" yaml:"min_length"`
	// RequireUppercase 须包含大写字母
	RequireUppercase bool `json:"requireUppercase" yaml:"require_uppercase"`
	// RequireLowercase 须包含小写字母
	RequireLowercase bool `json:"requireLowercase" yaml:"require_lowercase"`
	// RequireDigit 须包含数字
	RequireDigit bool `json:"requireDigit" yaml:"require_digit"`
	// RequireSpecial 须包含特殊字符（非字母数字）
	RequireSpecial bool `json:"requireSpecial" yaml:"require_special"`
	// CheckLeaked 启用 HIBP 泄露库检测（k-anonymity，API Base 可配）
	CheckLeaked bool `json:"checkLeaked" yaml:"check_leaked"`
}

// HIBPAPIBase 泄露库查询基地址（默认官方；可用 IAM_HIBP_API_BASE 覆盖，
// dev 指本地桩验证）。取值形如 https://api.pwnedpasswords.com/range/。
var HIBPAPIBase = func() string {
	if v := strings.TrimSpace(os.Getenv("IAM_HIBP_API_BASE")); v != "" {
		return v
	}
	return "https://api.pwnedpasswords.com/range/"
}()

// Default 返回默认策略（与历史行为一致的宽松基线 + 长度 8）。
func Default() Policy {
	return Policy{MinLength: 8}
}

// normalize 补齐零值（min_length<=0 → 8），其余布尔零值即关闭。
func (p Policy) normalize() Policy {
	if p.MinLength <= 0 {
		p.MinLength = 8
	}
	return p
}

// ConfigStore authenticator.yaml 的 password_policy 段存取器。
// path 为空时退化为内存态（仅 Default 策略，不落盘）。
type ConfigStore struct {
	mu   sync.Mutex
	path string
}

// NewConfigStore 创建密码策略配置存储器。
func NewConfigStore(path string) *ConfigStore {
	return &ConfigStore{path: strings.TrimSpace(path)}
}

// Path 配置文件路径。
func (s *ConfigStore) Path() string {
	if s == nil {
		return ""
	}
	return s.path
}

// Load 从配置文件读取策略。文件不存在 / 无该段返回 Default，不报错。
func (s *ConfigStore) Load() (Policy, error) {
	if s == nil || s.path == "" {
		return Default(), nil
	}

	raw, err := os.ReadFile(s.path)
	if err != nil {
		if os.IsNotExist(err) {
			return Default(), nil
		}
		return Default(), fmt.Errorf("passwordpolicy: read config file failed: %w", err)
	}

	var doc struct {
		Authenticator struct {
			PasswordPolicy  Policy           `yaml:"password_policy"`
			TenantOverrides map[int64]Policy `yaml:"tenant_overrides"`
		} `yaml:"authenticator"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return Default(), fmt.Errorf("passwordpolicy: parse config file failed: %w", err)
	}
	return doc.Authenticator.PasswordPolicy.normalize(), nil
}

// PolicyForTenant 基础策略 + 租户覆盖合并（覆盖字段非零才生效）。
func (s *ConfigStore) PolicyForTenant(tenantID int64) Policy {
	base, err := s.Load()
	if err != nil {
		base = Default()
	}
	if s == nil || s.path == "" {
		return base
	}
	raw, err := os.ReadFile(s.path)
	if err != nil {
		return base
	}
	var doc struct {
		Authenticator struct {
			TenantOverrides map[int64]Policy `yaml:"tenant_overrides"`
		} `yaml:"authenticator"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return base
	}
	if ov, ok := doc.Authenticator.TenantOverrides[tenantID]; ok {
		if ov.MinLength > 0 {
			base.MinLength = ov.MinLength
		}
		if ov.RequireUppercase {
			base.RequireUppercase = true
		}
		if ov.RequireLowercase {
			base.RequireLowercase = true
		}
		if ov.RequireDigit {
			base.RequireDigit = true
		}
		if ov.RequireSpecial {
			base.RequireSpecial = true
		}
		if ov.CheckLeaked {
			base.CheckLeaked = true
		}
	}
	return base.normalize()
}

// Save 把策略写回配置文件（保留其它配置项与注释；只动 authenticator.password_policy 段）。
func (s *ConfigStore) Save(p Policy) error {
	if s == nil || s.path == "" {
		return nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	raw, err := os.ReadFile(s.path)
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("passwordpolicy: read config file failed: %w", err)
	}

	out, err := yamlpatch.SetSection(raw, "password_policy", map[string]any{
		"min_length":        p.MinLength,
		"require_uppercase": p.RequireUppercase,
		"require_lowercase": p.RequireLowercase,
		"require_digit":     p.RequireDigit,
		"require_special":   p.RequireSpecial,
		"check_leaked":      p.CheckLeaked,
	})
	if err != nil {
		return fmt.Errorf("passwordpolicy: %s", err.Error())
	}
	return os.WriteFile(s.path, out, 0o600)
}

// 全局 store：由 core 装配一次性注入（同一份 authenticator.yaml），
// 供数据层咽喉点（prepareCredential）无依赖地校验。
var (
	globalMu    sync.RWMutex
	globalStore *ConfigStore
)

// SetStore 注入全局配置存储器（core 装配时调用一次）。
func SetStore(store *ConfigStore) {
	globalMu.Lock()
	defer globalMu.Unlock()
	globalStore = store
}

// ValidatePassword 用全局 store 校验密码；未注入 store 时按 Default 基线。
func ValidatePassword(password string) []string {
	return ValidatePasswordForTenant(0, password)
}

// ValidatePasswordForTenant 按租户合并策略校验（tenantID<=0 用基础策略）。
func ValidatePasswordForTenant(tenantID int64, password string) []string {
	globalMu.RLock()
	store := globalStore
	globalMu.RUnlock()
	if store == nil {
		return validateAgainst(Default(), password)
	}
	policy := store.PolicyForTenant(tenantID)
	return validateAgainst(policy, password)
}

// Validate 校验密码复杂度，返回违规项描述（空切片 = 通过）。
// 每次现读配置文件（密码写入低频，无缓存必要）——管理台保存后立即生效。
func (s *ConfigStore) Validate(password string) []string {
	policy, err := s.Load()
	if err != nil {
		// 读盘失败按默认策略兜底（fail-closed 到基线，不静默放行）
		policy = Default()
	}
	return validateAgainst(policy, password)
}

func validateAgainst(p Policy, password string) []string {
	p = p.normalize()
	var violations []string
	if len(password) < p.MinLength {
		violations = append(violations,
			fmt.Sprintf("length >= %d (got %d)", p.MinLength, len(password)))
	}
	var hasUpper, hasLower, hasDigit, hasSpecial bool
	for _, r := range password {
		switch {
		case unicode.IsUpper(r):
			hasUpper = true
		case unicode.IsLower(r):
			hasLower = true
		case unicode.IsDigit(r):
			hasDigit = true
		default:
			hasSpecial = true
		}
	}
	if p.RequireUppercase && !hasUpper {
		violations = append(violations, "uppercase letter required")
	}
	if p.RequireLowercase && !hasLower {
		violations = append(violations, "lowercase letter required")
	}
	if p.RequireDigit && !hasDigit {
		violations = append(violations, "digit required")
	}
	if p.RequireSpecial && !hasSpecial {
		violations = append(violations, "special character required")
	}
	if p.CheckLeaked && len(violations) == 0 {
		if leaked := hibpCheckLeaked(password); leaked {
			violations = append(violations, "password appears in known data breaches")
		}
	}
	return violations
}

// hibpCheckLeaked Have I Been Pwned k-anonymity 查询：
// SHA1 全大写前 5 位作前缀，后缀在响应行中计数>0 即泄露。网络错误放行
// （外部依赖不阻断本地注册/改密；管理台可随时关闭开关）。
func hibpCheckLeaked(password string) bool {
	sum := sha1.Sum([]byte(password))
	hex := strings.ToUpper(hex.EncodeToString(sum[:]))
	prefix, suffix := hex[:5], hex[5:]
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get(HIBPAPIBase + prefix)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(body), "\n") {
		if idx := strings.IndexByte(line, ':'); idx > 0 && strings.TrimSpace(line[:idx]) == suffix {
			countStr := strings.TrimSpace(line[idx+1:])
			if n, perr := strconv.Atoi(countStr); perr == nil && n > 0 {
				return true
			}
		}
	}
	return false
}
