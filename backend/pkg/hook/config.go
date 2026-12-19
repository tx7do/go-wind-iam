package hook

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"
)

// EnvHooksConfig 事件钩子配置的环境变量名。
//
// 值为 JSON 数组，每项是一条钩子（事件类型 → HTTP 端点）：
//
//	[
//	  {"name":"notify-user","event":"user.created","url":"https://hooks.example.com/iam","secret":"s3cret"},
//	  {"name":"audit-login","event":"login.failed","url":"https://hooks.example.com/login","timeout_ms":3000}
//	]
//
// 未设置或解析失败时返回空配置（不注册任何钩子，服务照常启动）。
const EnvHooksConfig = "IAM_HOOKS"

// newTimeoutClient 构造带超时的 http.Client。
func newTimeoutClient(timeoutMS int) *http.Client {
	return &http.Client{Timeout: time.Duration(timeoutMS) * time.Millisecond}
}

// HookConfig 单条钩子配置。
type HookConfig struct {
	// Name 动作名（注册表内唯一）。
	Name string `json:"name"`
	// Event 关心的事件类型；为空表示关心全部事件。
	Event EventType `json:"event"`
	// URL 回调地址。
	URL string `json:"url"`
	// Secret HMAC-SHA256 签名密钥（为空则不签名）。
	Secret string `json:"secret"`
	// Headers 附加静态请求头（如鉴权 token）。
	Headers map[string]string `json:"headers"`
	// TimeoutMS 单次回调超时（毫秒，缺省 10000）。
	TimeoutMS int `json:"timeout_ms"`
}

// LoadConfigs 从 JSON 文本解析钩子配置列表。
func LoadConfigs(raw string) ([]HookConfig, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}

	var configs []HookConfig
	if err := json.Unmarshal([]byte(raw), &configs); err != nil {
		return nil, fmt.Errorf("hook: parse config failed: %w", err)
	}
	for i := range configs {
		if strings.TrimSpace(configs[i].Name) == "" {
			return nil, fmt.Errorf("hook: config[%d] name is empty", i)
		}
		if strings.TrimSpace(configs[i].URL) == "" {
			return nil, fmt.Errorf("hook: config[%d] url is empty", i)
		}
		if configs[i].Event != "" && !IsValidEventType(configs[i].Event) {
			return nil, fmt.Errorf("hook: config[%d] unknown event type: %s", i, configs[i].Event)
		}
	}
	return configs, nil
}

// LoadConfigsFromEnv 从 IAM_HOOKS 环境变量解析钩子配置。
func LoadConfigsFromEnv() ([]HookConfig, error) {
	return LoadConfigs(os.Getenv(EnvHooksConfig))
}

// newHTTPActionFromConfig 按单条配置构造 HTTP 动作。
func newHTTPActionFromConfig(cfg HookConfig) (*HTTPAction, error) {
	action, err := NewHTTPAction(cfg.Name, cfg.URL, cfg.Secret)
	if err != nil {
		return nil, err
	}
	if len(cfg.Headers) > 0 {
		WithHTTPHeaders(cfg.Headers)(action)
	}
	if cfg.TimeoutMS > 0 {
		WithHTTPClient(newTimeoutClient(cfg.TimeoutMS))(action)
	}
	return action, nil
}

// BuildRegistry 按配置列表构造注册表（每条配置注册一个 HTTP 动作）。
//
// 单条配置非法时返回错误；调用方可按 fail-open 语义忽略并继续启动。
func BuildRegistry(configs []HookConfig) (*Registry, error) {
	registry := NewRegistry()

	for _, cfg := range configs {
		action, err := newHTTPActionFromConfig(cfg)
		if err != nil {
			return nil, err
		}

		if cfg.Event == "" {
			if err = registry.Register(action, nil); err != nil {
				return nil, err
			}
		} else {
			if err = registry.RegisterFor([]EventType{cfg.Event}, action); err != nil {
				return nil, err
			}
		}
	}

	return registry, nil
}

// EncodeConfigs 把钩子配置序列化为 JSON 文本（写回配置文件用）。
func EncodeConfigs(configs []HookConfig) (string, error) {
	if len(configs) == 0 {
		return "[]", nil
	}
	b, err := json.MarshalIndent(configs, "", "  ")
	if err != nil {
		return "", fmt.Errorf("hook: encode config failed: %w", err)
	}
	return string(b), nil
}
