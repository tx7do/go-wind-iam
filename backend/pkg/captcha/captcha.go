// Package captcha 登录人机校验挂点：Cloudflare Turnstile / hCaptcha 的
// siteverify 协议对接。落 authenticator.yaml 的 captcha 段（enabled=false
// 或无段=关闭，登录链零开销）。
//
// 语义：
//   - enabled=true 时密码登录强制校验 captcha_token（空 token 直接拒）。
//   - siteverify 网络错误 fail-open（放行+告警）——这是防滥用增强而非安全
//     边界：拒了会锁死全部登录（与 HIBP/网络策略同款可用性优先取舍），
//     暴力面由登录限流/锁定兜底。
//   - site_verify_url 可覆盖默认官方端点（本地桩验证/E2E 用）。
package captcha

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/go-kratos/kratos/v2/log"
	"gopkg.in/yaml.v3"
)

// Config authenticator.yaml 的 captcha 段。
type Config struct {
	// Enabled 总开关（false=关闭，登录链零开销）。
	Enabled bool `yaml:"enabled" json:"enabled"`
	// Provider 校验服务提供方：turnstile / hcaptcha。
	Provider string `yaml:"provider" json:"provider"`
	// SiteKey 前端渲染 widget 的公开站点键（branding 响应下发；不敏感）。
	SiteKey string `yaml:"site_key" json:"siteKey"`
	// Secret 服务端 siteverify 密钥（绝不外发）。
	Secret string `yaml:"secret" json:"-"`
	// SiteVerifyURL 覆盖默认官方校验端点（本地桩/E2E 用；空=按 provider 默认）。
	SiteVerifyURL string `yaml:"site_verify_url" json:"-"`
	// Timeout siteverify 超时（默认 5s）。
	Timeout time.Duration `yaml:"timeout" json:"-"`
}

// 默认官方 siteverify 端点（两者同为 form + JSON success 应答）。
const (
	turnstileVerifyURL = "https://challenges.cloudflare.com/turnstile/v0/siteverify"
	hcaptchaVerifyURL  = "https://api.hcaptcha.com/siteverify"
)

// ConfigStore authenticator.yaml 的 captcha 段存取器。
type ConfigStore struct {
	path string
	mu   sync.Mutex
}

// NewConfigStore 以配置文件路径建存取器。
func NewConfigStore(path string) *ConfigStore {
	return &ConfigStore{path: path}
}

// Load 现读 captcha 段（无段/读失败返回零值=关闭）。
func (s *ConfigStore) Load() Config {
	s.mu.Lock()
	defer s.mu.Unlock()
	raw, err := os.ReadFile(s.path)
	if err != nil {
		return Config{}
	}
	var doc struct {
		Authenticator struct {
			Captcha Config `yaml:"captcha"`
		} `yaml:"authenticator"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return Config{}
	}
	cfg := doc.Authenticator.Captcha
	cfg.Provider = strings.ToLower(strings.TrimSpace(cfg.Provider))
	if cfg.Timeout <= 0 {
		cfg.Timeout = 5 * time.Second
	}
	return cfg
}

// SiteVerifyURLOf 返回本次校验应使用的 siteverify 端点（配置覆盖优先）。
func (c Config) SiteVerifyURLOf() string {
	if c.SiteVerifyURL != "" {
		return c.SiteVerifyURL
	}
	if c.Provider == "hcaptcha" {
		return hcaptchaVerifyURL
	}
	return turnstileVerifyURL
}

// Verifier siteverify 校验器。
type Verifier struct {
	cfgFn  func() Config
	client *http.Client
	log    *log.Helper
}

// NewVerifier 以配置加载函数建校验器（每次校验现读配置，改配置即生效）。
func NewVerifier(cfgFn func() Config, logger log.Logger) *Verifier {
	return &Verifier{
		cfgFn:  cfgFn,
		client: &http.Client{Timeout: 5 * time.Second},
		log:    log.NewHelper(log.With(logger, "module", "captcha/verifier")),
	}
}

// Verify 校验人机校验令牌。cfg 未启用时恒通过（登录链零开销）；
// token 为空即拒；siteverify 网络错误 fail-open（告警，可用性优先）。
// Enabled 全局开关现读（nil 接收器安全；认证流编排按租户收敛时用）。
func (v *Verifier) Enabled() bool {
	if v == nil {
		return false
	}
	if v.cfgFn == nil {
		return false
	}
	return v.cfgFn().Enabled
}

func (v *Verifier) Verify(remoteIP, token string) error {
	if v == nil {
		return nil
	}
	cfg := v.cfgFn()
	if !cfg.Enabled || cfg.Secret == "" {
		return nil
	}
	if strings.TrimSpace(token) == "" {
		return fmt.Errorf("captcha token is required")
	}

	form := url.Values{
		"secret":   {cfg.Secret},
		"response": {token},
	}
	if remoteIP != "" {
		form.Set("remoteip", remoteIP)
	}
	req, rerr := http.NewRequest(http.MethodPost, cfg.SiteVerifyURLOf(),
		strings.NewReader(form.Encode()))
	if rerr != nil {
		return v.failOpen(remoteIP, "build siteverify request: %s", rerr.Error())
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	cfgTimeout := cfg.Timeout
	if cfgTimeout <= 0 {
		cfgTimeout = 5 * time.Second
	}
	client := &http.Client{Timeout: cfgTimeout}
	resp, err := client.Do(req)
	if err != nil {
		return v.failOpen(remoteIP, "siteverify call failed: %s", err.Error())
	}
	defer func() { _ = resp.Body.Close() }()

	var out struct {
		Success    bool     `json:"success"`
		ErrorCodes []string `json:"error-codes"`
	}
	if derr := json.NewDecoder(resp.Body).Decode(&out); derr != nil {
		return v.failOpen(remoteIP, "siteverify decode failed: %s", derr.Error())
	}
	if !out.Success {
		return fmt.Errorf("captcha verification failed: %v", out.ErrorCodes)
	}
	return nil
}

// failOpen 网络类失败放行（告警日志）——防滥用增强，不锁死登录主链路。
func (v *Verifier) failOpen(remoteIP, format string, args ...any) error {
	v.log.Warnf("captcha fail-open (ip=%s): %s", remoteIP, fmt.Sprintf(format, args...))
	return nil
}

// locateRepoFile 沿工作目录向上找仓库内文件。
func locateRepoFile(rel string) string {
	dir, err := filepath.Abs(".")
	if err != nil {
		return rel
	}
	for i := 0; i < 6; i++ {
		cand := filepath.Join(dir, rel)
		if _, err := os.Stat(cand); err == nil {
			return cand
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return rel
}

// DefaultConfigPath 按运行目录定位 core 的 authenticator.yaml。
func DefaultConfigPath() string {
	return locateRepoFile(filepath.Join("app", "core", "service", "configs", "authenticator.yaml"))
}
