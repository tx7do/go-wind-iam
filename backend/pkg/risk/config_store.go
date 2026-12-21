package risk

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"

	"go-wind-iam/pkg/yamlpatch"
)

// 风控策略的配置持久化与运行时管理。
//
// 策略原本只能写在 configs/authenticator.yaml 的 risk 段（改一次要重启），
// 这里补上「管理台可读可改 + 热更新」：策略落在同一份 yaml 的
// authenticator.risk 段，保存后立即通过 ReloadScoringPolicy 热替换进程内
// 的评分型评估器（core-service），admin 侧则把改动写回文件供 core 重启后生效。

// ConfigStore 风控策略的配置文件读写（只动 authenticator.risk 段）。
type ConfigStore struct {
	mu   sync.Mutex
	path string // authenticator.yaml 绝对路径
}

// NewConfigStore 创建风控配置存储器。path 为空时退化为内存态（不落盘）。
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

// Load 从配置文件读取风控策略。
// 文件不存在 / 无 risk 段返回零值策略（Enabled=false，等同 AllowAll），不报错。
func (s *ConfigStore) Load() (ScoringPolicy, error) {
	if s == nil || s.path == "" {
		return ScoringPolicy{}, nil
	}

	raw, err := os.ReadFile(s.path)
	if err != nil {
		if os.IsNotExist(err) {
			return ScoringPolicy{}, nil
		}
		return ScoringPolicy{}, fmt.Errorf("risk: read config file failed: %w", err)
	}

	doc, err := parseYAMLMap(raw)
	if err != nil {
		return ScoringPolicy{}, fmt.Errorf("risk: parse config file failed: %w", err)
	}
	return policyFromYAML(doc), nil
}

// Save 把风控策略写回配置文件（保留其它配置项与注释）。
func (s *ConfigStore) Save(p ScoringPolicy) error {
	if s == nil || s.path == "" {
		return nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	raw, err := os.ReadFile(s.path)
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("risk: read config file failed: %w", err)
	}

	overrides := map[string]any{}
	for tid, ov := range p.TenantOverrides {
		entry := map[string]any{}
		if ov.Enabled != nil {
			entry["enabled"] = *ov.Enabled
		}
		if ov.ObserveOnly != nil {
			entry["observe_only"] = *ov.ObserveOnly
		}
		overrides[tid] = entry
	}

	section := map[string]any{
		"enabled":                          p.Enabled,
		"threshold_mfa":                    p.ThresholdMFA,
		"threshold_deny":                   p.ThresholdDeny,
		"fail_weight":                      p.FailWeight,
		"fail_cap":                         p.FailCap,
		"distinct_ip_weight":               p.DistinctIPWeight,
		"new_device_weight":                p.NewDeviceWeight,
		"new_ip_weight":                    p.NewIPWeight,
		"impossible_travel_weight":         p.ImpossibleTravelWeight,
		"impossible_travel_window_minutes": p.ImpossibleTravelWindowMinutes,
		"observe_only":                     p.ObserveOnly,
	}
	if len(overrides) > 0 {
		section["tenant_overrides"] = overrides
	}

	// 保注释写入：只替换 authenticator.risk 段节点，整份文件的文档注释原样保留
	out, err := yamlpatch.SetSection(raw, "risk", section)
	if err != nil {
		return fmt.Errorf("risk: %s", err.Error())
	}

	// 原子写：临时文件 + rename。
	dir := filepath.Dir(s.path)
	tmp, err := os.CreateTemp(dir, ".authenticator-*.yaml")
	if err != nil {
		return fmt.Errorf("risk: create temp config failed: %w", err)
	}
	tmpName := tmp.Name()
	if _, err = tmp.Write(out); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return fmt.Errorf("risk: write temp config failed: %w", err)
	}
	if err = tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("risk: close temp config failed: %w", err)
	}
	if err = os.Rename(tmpName, s.path); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("risk: replace config file failed: %w", err)
	}
	return nil
}

// ConfigManager 运行时风控策略管理器（读 → 校验 → 写回文件 → 热更新）。
type ConfigManager struct {
	mu      sync.RWMutex
	policy  ScoringPolicy
	store   *ConfigStore
	onApply func(ScoringPolicy) // 策略生效回调（装配方注入 ReloadScoringPolicy）
}

// NewConfigManager 创建风控策略管理器。
// onApply 可为 nil（仅落盘不热更新）。
func NewConfigManager(initial ScoringPolicy, store *ConfigStore, onApply func(ScoringPolicy)) *ConfigManager {
	return &ConfigManager{policy: initial, store: store, onApply: onApply}
}

// Get 返回当前策略。
func (m *ConfigManager) Get() ScoringPolicy {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.policy
}

// Update 更新策略：校验 → 落盘 → 热更新。
func (m *ConfigManager) Update(p ScoringPolicy) error {
	if err := ValidatePolicy(p); err != nil {
		return err
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if m.store != nil {
		if err := m.store.Save(p); err != nil {
			return err
		}
	}
	m.policy = p
	if m.onApply != nil {
		m.onApply(p)
	}
	return nil
}

// ValidatePolicy 校验风控策略取值。
func ValidatePolicy(p ScoringPolicy) error {
	if p.ThresholdMFA < 0 || p.ThresholdDeny < 0 {
		return errors.New("risk: threshold must not be negative")
	}
	if p.ThresholdMFA > 0 && p.ThresholdDeny > 0 && p.ThresholdMFA > p.ThresholdDeny {
		return errors.New("risk: threshold_mfa must not exceed threshold_deny")
	}
	if p.FailWeight < 0 || p.DistinctIPWeight < 0 || p.NewDeviceWeight < 0 || p.NewIPWeight < 0 ||
		p.ImpossibleTravelWeight < 0 {
		return errors.New("risk: weight must not be negative")
	}
	if p.ImpossibleTravelWindowMinutes < 0 {
		return errors.New("risk: impossible_travel_window_minutes must not be negative")
	}
	if p.FailCap < 0 {
		return errors.New("risk: fail_cap must not be negative")
	}
	for tid, ov := range p.TenantOverrides {
		if _, err := strconv.ParseInt(tid, 10, 64); err != nil || tid == "" {
			return fmt.Errorf("risk: tenant override key %q must be a tenant id", tid)
		}
		if ov.Enabled == nil && ov.ObserveOnly == nil {
			return fmt.Errorf("risk: tenant override %q has no effect", tid)
		}
	}
	return nil
}

// ── YAML 解析 ──

func parseYAMLMap(raw []byte) (map[string]any, error) {
	var doc map[string]any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	if doc == nil {
		doc = map[string]any{}
	}
	return doc, nil
}

func policyFromYAML(doc map[string]any) ScoringPolicy {
	root, ok := doc["authenticator"].(map[string]any)
	if !ok {
		return ScoringPolicy{}
	}
	r, ok := root["risk"].(map[string]any)
	if !ok {
		return ScoringPolicy{}
	}
	policy := ScoringPolicy{
		Enabled:                       boolOf(r["enabled"]),
		ThresholdMFA:                  intOf(r["threshold_mfa"]),
		ThresholdDeny:                 intOf(r["threshold_deny"]),
		FailWeight:                    intOf(r["fail_weight"]),
		FailCap:                       intOf(r["fail_cap"]),
		DistinctIPWeight:              intOf(r["distinct_ip_weight"]),
		NewDeviceWeight:               intOf(r["new_device_weight"]),
		NewIPWeight:                   intOf(r["new_ip_weight"]),
		ImpossibleTravelWeight:        intOf(r["impossible_travel_weight"]),
		ImpossibleTravelWindowMinutes: intOf(r["impossible_travel_window_minutes"]),
		ObserveOnly:                   boolOf(r["observe_only"]),
	}
	if rawOv, ok := r["tenant_overrides"].(map[string]any); ok {
		ov := map[string]TenantRiskOverride{}
		for tid, v := range rawOv {
			m, ok := v.(map[string]any)
			if !ok {
				continue
			}
			entry := TenantRiskOverride{}
			if enabled, ok := m["enabled"].(bool); ok {
				entry.Enabled = &enabled
			}
			if observe, ok := m["observe_only"].(bool); ok {
				entry.ObserveOnly = &observe
			}
			ov[tid] = entry
		}
		if len(ov) > 0 {
			policy.TenantOverrides = ov
		}
	}
	return policy
}

func boolOf(v any) bool {
	b, _ := v.(bool)
	return b
}

func intOf(v any) int {
	switch n := v.(type) {
	case int:
		return n
	case int64:
		return int(n)
	case float64:
		return int(n)
	case uint64:
		return int(n)
	default:
		return 0
	}
}
