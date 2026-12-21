// Package mfaenforcement 强制 MFA 静态策略：authenticator.yaml 的
// mfa_enforcement 段（30s 缓存现读，热改生效）。命中的租户/角色下，用户尚未
// 绑定任何 MFA 因子时登录响应带 mfa_enrollment_required，前端强制引导注册。
//
// 与风控的 threshold_mfa（动态按风险临时强制挑战）互补：本包是管理员声明的
// 静态合规策略（等保/ISO A.9 场景），不依赖风险评分。
package mfaenforcement

import (
	"os"
	"path/filepath"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
)

// Config authenticator.yaml 的 mfa_enforcement 段。
type Config struct {
	// Tenants 强制绑定的租户 ID 列表（命中即策略生效）。
	Tenants []int64 `yaml:"tenants" json:"tenants"`
	// RoleCodes 强制绑定的角色码列表（用户任一角色命中即生效）。
	RoleCodes []string `yaml:"roles" json:"roles"`
}

// Cache 现读缓存（30s TTL）。
type Cache struct {
	path string
	mu   sync.Mutex
	cfg  Config
	at   time.Time
}

// NewCache 以配置文件路径建缓存。
func NewCache(path string) *Cache {
	return &Cache{path: path}
}

// Load 现读配置（30s 缓存窗口）。
func (c *Cache) Load() Config {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.at.After(time.Now()) {
		return c.cfg
	}
	var doc struct {
		Authenticator struct {
			MfaEnforcement Config `yaml:"mfa_enforcement"`
		} `yaml:"authenticator"`
	}
	if raw, err := os.ReadFile(c.path); err == nil {
		_ = yaml.Unmarshal(raw, &doc)
		c.cfg = doc.Authenticator.MfaEnforcement
	}
	c.at = time.Now().Add(30 * time.Second)
	return c.cfg
}

// RequiredFor 判定租户/角色是否命中强制策略。
func (c *Cache) RequiredFor(tenantID int64, roleCodes []string) bool {
	cfg := c.Load()
	if len(cfg.Tenants) == 0 && len(cfg.RoleCodes) == 0 {
		return false
	}
	for _, tid := range cfg.Tenants {
		if tid == tenantID {
			return true
		}
	}
	for _, rc := range roleCodes {
		for _, want := range cfg.RoleCodes {
			if rc == want {
				return true
			}
		}
	}
	return false
}

// DefaultConfigPath 按运行目录定位 core 的 authenticator.yaml。
func DefaultConfigPath() string {
	dir, err := filepath.Abs(".")
	if err != nil {
		return filepath.Join("app", "core", "service", "configs", "authenticator.yaml")
	}
	for i := 0; i < 6; i++ {
		cand := filepath.Join(dir, "app", "core", "service", "configs", "authenticator.yaml")
		if _, serr := os.Stat(cand); serr == nil {
			return cand
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return filepath.Join("app", "core", "service", "configs", "authenticator.yaml")
}
