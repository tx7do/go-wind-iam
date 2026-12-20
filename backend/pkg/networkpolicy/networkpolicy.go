// Package networkpolicy 登录网络访问策略：IP 白/黑名单（CIDR），
// 落 authenticator.yaml 的 network_policy 段（管理可改，现读现生效）。
//
// 语义：deny 命中即拒；allow 非空且未命中即拒（白名单模式）；两者皆空全放行。
// 配置文件读取失败时放行（fail-open——这是一道增强防线，宁缺勿把所有人锁死；
// 与软删过滤的 fail-closed 不同：那边漏掉的是安全边界，这边挡不住还能靠密码/MFA）。
package networkpolicy

import (
	"fmt"
	"net"
	"os"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"

	"go-wind-iam/pkg/yamlpatch"
)

// Policy 网络访问策略。
type Policy struct {
	// Enabled 总开关（false 全放行）
	Enabled bool `json:"enabled" yaml:"enabled"`
	// AllowCIDRs 白名单（非空时未命中即拒）
	AllowCIDRs []string `json:"allow_cidrs" yaml:"allow_cidrs"`
	// DenyCIDRs 黑名单（命中即拒，优先于白名单）
	DenyCIDRs []string `json:"deny_cidrs" yaml:"deny_cidrs"`
}

// ConfigStore authenticator.yaml 的 network_policy 段存取器。
type ConfigStore struct {
	mu   sync.Mutex
	path string
}

func NewConfigStore(path string) *ConfigStore {
	return &ConfigStore{path: strings.TrimSpace(path)}
}

func (s *ConfigStore) Path() string {
	if s == nil || s.path == "" {
		return ""
	}
	return s.path
}

// Load 读取策略；文件/段缺失返回零值（全放行），不报错。
func (s *ConfigStore) Load() (Policy, error) {
	if s == nil || s.path == "" {
		return Policy{}, nil
	}
	raw, err := os.ReadFile(s.path)
	if err != nil {
		if os.IsNotExist(err) {
			return Policy{}, nil
		}
		return Policy{}, fmt.Errorf("networkpolicy: read config failed: %w", err)
	}
	var doc struct {
		Authenticator struct {
			NetworkPolicy Policy `yaml:"network_policy"`
		} `yaml:"authenticator"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return Policy{}, fmt.Errorf("networkpolicy: parse config failed: %w", err)
	}
	return doc.Authenticator.NetworkPolicy, nil
}

// Save 写回策略（保留其它段与注释——复用 yamlpatch 原位改写）。
func (s *ConfigStore) Save(p Policy) error {
	if s == nil || s.path == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	raw, err := os.ReadFile(s.path)
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("networkpolicy: read config failed: %w", err)
	}
	out, err := yamlpatch.SetSection(raw, "network_policy", map[string]any{
		"enabled":     p.Enabled,
		"allow_cidrs": p.AllowCIDRs,
		"deny_cidrs":  p.DenyCIDRs,
	})
	if err != nil {
		return fmt.Errorf("networkpolicy: %s", err.Error())
	}
	return os.WriteFile(s.path, out, 0o600)
}

// Check 校验 IP 是否放行。返回 error 即拒绝（含原因）。
func (s *ConfigStore) Check(ip string) error {
	policy, err := s.Load()
	if err != nil {
		// fail-open：配置读不到不锁人（见包注释）
		return nil
	}
	if !policy.Enabled || ip == "" {
		return nil
	}
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return nil
	}

	for _, cidr := range policy.DenyCIDRs {
		if _, n, err := net.ParseCIDR(strings.TrimSpace(cidr)); err == nil && n.Contains(parsed) {
			return fmt.Errorf("ip %s is denied by network policy", ip)
		}
	}
	if len(policy.AllowCIDRs) > 0 {
		for _, cidr := range policy.AllowCIDRs {
			if _, n, err := net.ParseCIDR(strings.TrimSpace(cidr)); err == nil && n.Contains(parsed) {
				return nil
			}
		}
		return fmt.Errorf("ip %s is not in the allow list", ip)
	}
	return nil
}

// 全局 store：装配注入（登录入口无依赖校验）。
var (
	globalMu    sync.RWMutex
	globalStore *ConfigStore
)

func SetStore(store *ConfigStore) {
	globalMu.Lock()
	defer globalMu.Unlock()
	globalStore = store
}

// GetStorePath 调试用：当前全局 store 的配置路径。
func GetStorePath() string {
	globalMu.RLock()
	store := globalStore
	globalMu.RUnlock()
	if store == nil {
		return "<nil>"
	}
	return store.Path()
}

// CheckLoginIP 用全局 store 校验登录来源 IP；未注入时全放行。
func CheckLoginIP(ip string) error {
	globalMu.RLock()
	store := globalStore
	globalMu.RUnlock()
	if store == nil {
		return nil
	}
	return store.Check(ip)
}
