package hook

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// ConfigStore 管理钩子配置的持久化（写回 configs/authenticator.yaml 的 hooks 段）。
//
// 为什么需要它：钩子配置过去只能通过环境变量 IAM_HOOKS 注入，改一次要重启，
// 管理台也看不到；现在配置以 hooks_json 落在 authenticator.yaml 里，
// 管理面增删改时写回文件，重启后仍然生效。
//
// 写回方式：把整个 authenticator.yaml 按 YAML 解析成通用 map，替换
// authenticator.hooks.hooks_json 一个键，再序列化写回。只动这一个键，
// 其它配置原样保留（注释会丢，可接受）。
type ConfigStore struct {
	mu   sync.Mutex
	path string // authenticator.yaml 的绝对路径
}

// NewConfigStore 创建配置存储器。path 为空时退化为内存态（不落盘）。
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

// Load 从配置文件读取钩子配置。
// 文件不存在 / 无 hooks 段返回空列表（不报错）。
func (s *ConfigStore) Load() ([]HookConfig, error) {
	configs, _, err := s.LoadWithEnabled()
	return configs, err
}

// LoadWithEnabled 读取钩子配置与全局开关（缺省 enabled=true）。
func (s *ConfigStore) LoadWithEnabled() ([]HookConfig, bool, error) {
	if s == nil || s.path == "" {
		return nil, true, nil
	}

	raw, err := os.ReadFile(s.path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, true, nil
		}
		return nil, true, fmt.Errorf("hook: read config file failed: %w", err)
	}

	doc, err := parseYAMLMap(raw)
	if err != nil {
		return nil, true, fmt.Errorf("hook: parse config file failed: %w", err)
	}

	root, ok := doc["authenticator"].(map[string]any)
	if !ok {
		return nil, true, nil
	}
	hooks, ok := root["hooks"].(map[string]any)
	if !ok {
		return nil, true, nil
	}
	text, _ := hooks["hooks_json"].(string)
	enabled := true
	if v, ok := hooks["enabled"].(bool); ok {
		enabled = v
	}
	configs, err := LoadConfigs(text)
	return configs, enabled, err
}

// Save 把钩子配置写回配置文件（保留其它配置项）。
func (s *ConfigStore) Save(configs []HookConfig) error {
	return s.SaveWithEnabled(configs, true)
}

// SaveWithEnabled 把钩子配置与全局开关一起写回配置文件。
func (s *ConfigStore) SaveWithEnabled(configs []HookConfig, enabled bool) error {
	if s == nil || s.path == "" {
		return nil
	}

	text, err := EncodeConfigs(configs)
	if err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	raw, err := os.ReadFile(s.path)
	if err != nil {
		if !os.IsNotExist(err) {
			return fmt.Errorf("hook: read config file failed: %w", err)
		}
		raw = nil
	}

	doc := map[string]any{}
	if len(raw) > 0 {
		doc, err = parseYAMLMap(raw)
		if err != nil {
			return fmt.Errorf("hook: parse config file failed: %w", err)
		}
	}

	root, ok := doc["authenticator"].(map[string]any)
	if !ok {
		root = map[string]any{}
		doc["authenticator"] = root
	}
	hooks, ok := root["hooks"].(map[string]any)
	if !ok {
		hooks = map[string]any{}
		root["hooks"] = hooks
	}
	hooks["hooks_json"] = text
	hooks["enabled"] = enabled

	out, err := marshalYAMLMap(doc)
	if err != nil {
		return fmt.Errorf("hook: marshal config file failed: %w", err)
	}

	// 原子写：先写临时文件再重命名，避免写一半损坏配置。
	dir := filepath.Dir(s.path)
	tmp, err := os.CreateTemp(dir, ".authenticator-*.yaml")
	if err != nil {
		return fmt.Errorf("hook: create temp config failed: %w", err)
	}
	tmpName := tmp.Name()
	if _, err = tmp.Write(out); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return fmt.Errorf("hook: write temp config failed: %w", err)
	}
	if err = tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("hook: close temp config failed: %w", err)
	}
	if err = os.Rename(tmpName, s.path); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("hook: replace config file failed: %w", err)
	}
	return nil
}

// ConfigManager 运行时钩子配置管理器：内存注册表 + 可选落盘。
//
// 管理面（admin BFF）用它做 CRUD：读列表 → 改 → 写回文件；
// core-service 侧装配时从同一份 yaml 读，重启后生效。
type ConfigManager struct {
	mu      sync.RWMutex
	configs []HookConfig
	store   *ConfigStore
	enabled bool
}

// NewConfigManager 创建配置管理器。store 可为 nil（纯内存）。
func NewConfigManager(initial []HookConfig, store *ConfigStore) *ConfigManager {
	return NewConfigManagerWithEnabled(initial, store, true)
}

// NewConfigManagerWithEnabled 创建配置管理器（带全局开关初值）。
func NewConfigManagerWithEnabled(initial []HookConfig, store *ConfigStore, enabled bool) *ConfigManager {
	return &ConfigManager{
		configs: append([]HookConfig(nil), initial...),
		store:   store,
		enabled: enabled,
	}
}

// List 返回当前配置列表副本。
func (m *ConfigManager) List() []HookConfig {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return append([]HookConfig(nil), m.configs...)
}

// Get 按动作名取一条配置。
func (m *ConfigManager) Get(name string) (HookConfig, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, c := range m.configs {
		if c.Name == name {
			return c, true
		}
	}
	return HookConfig{}, false
}

// Create 新增一条配置（重名报错），并落盘。
func (m *ConfigManager) Create(cfg HookConfig) error {
	if err := validateConfig(cfg, 0); err != nil {
		return err
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	for _, c := range m.configs {
		if c.Name == cfg.Name {
			return fmt.Errorf("hook: config already exists: %s", cfg.Name)
		}
	}
	m.configs = append(m.configs, cfg)
	return m.persistLocked()
}

// Update 按动作名更新一条配置（动作名不可改），并落盘。
func (m *ConfigManager) Update(name string, cfg HookConfig) error {
	cfg.Name = name
	if err := validateConfig(cfg, 0); err != nil {
		return err
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	for i := range m.configs {
		if m.configs[i].Name == name {
			m.configs[i] = cfg
			return m.persistLocked()
		}
	}
	return fmt.Errorf("hook: config not found: %s", name)
}

// Delete 按动作名删除一条配置，并落盘。
func (m *ConfigManager) Delete(name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	out := m.configs[:0]
	found := false
	for _, c := range m.configs {
		if c.Name == name {
			found = true
			continue
		}
		out = append(out, c)
	}
	if !found {
		return fmt.Errorf("hook: config not found: %s", name)
	}
	m.configs = out
	return m.persistLocked()
}

// persistLocked 把当前配置写回文件（调用方需持有写锁）。
func (m *ConfigManager) persistLocked() error {
	if m.store == nil {
		return nil
	}
	return m.store.SaveWithEnabled(m.configs, m.enabled)
}

// validateConfig 校验一条钩子配置。
func validateConfig(cfg HookConfig, index int) error {
	if strings.TrimSpace(cfg.Name) == "" {
		return errors.New("hook: config name is empty")
	}
	if strings.TrimSpace(cfg.URL) == "" {
		return errors.New("hook: config url is empty")
	}
	if cfg.Event != "" && !IsValidEventType(cfg.Event) {
		return fmt.Errorf("hook: config[%d] unknown event type: %s", index, cfg.Event)
	}
	if cfg.TimeoutMS < 0 {
		return fmt.Errorf("hook: config[%d] timeout_ms must not be negative", index)
	}
	return nil
}

// LastModified 配置文件最近修改时间（文件不存在返回零值）。
func (s *ConfigStore) LastModified() time.Time {
	if s == nil || s.path == "" {
		return time.Time{}
	}
	if fi, err := os.Stat(s.path); err == nil {
		return fi.ModTime()
	}
	return time.Time{}
}

// Enabled 全局开关是否打开（默认 true）。
func (m *ConfigManager) Enabled() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.enabled
}

// UpdateEnabled 设置全局开关并落盘。
func (m *ConfigManager) UpdateEnabled(enabled bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.enabled = enabled
	return m.persistLocked()
}
