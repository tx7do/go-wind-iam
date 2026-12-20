// Package siemforwarder 审计日志流式外发：把登录审计/API 审计事件异步推送
// 到 SIEM webhook（Splunk/Elastic/自有流式管道的通用 HTTP 接收端）。
//
// 落 authenticator.yaml 的 siem 段（endpoint 空=关闭）。设计要点：
//   - 异步：审计写入钩子只做 Enqueue（带缓冲队列），推送失败不阻断登录/请求
//     （fail-open——审计外发是旁路增强，主链路的库内审计不受影响）。
//   - 丢弃优先：队列满直接丢弃并计数（SIEM 侧自会看到断流告警），绝不反压业务。
//   - 可选 HMAC 签名：secret 非空时带 X-GoWind-Signature: sha256=<hex>，接收端
//     校验防伪造。
package siemforwarder

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-kratos/kratos/v2/log"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"gopkg.in/yaml.v3"

	"go-wind-iam/pkg/yamlpatch"
)

// Config siem 段配置。
type Config struct {
	// Endpoint webhook 接收端 URL（空=关闭外发）。
	Endpoint string `yaml:"endpoint"`
	// Secret HMAC-SHA256 签名密钥（空=不签名）。
	Secret string `yaml:"secret"`
	// Timeout 单次推送超时（默认 5s）。
	Timeout time.Duration `yaml:"-"`
	// TimeoutRaw yaml 原始形态（"5s"）；yaml.v3 不能直接解进 time.Duration。
	TimeoutRaw string `yaml:"timeout"`
	// QueueSize 缓冲队列容量（默认 1024，满则丢弃）。
	QueueSize int `yaml:"queue_size"`
	// Workers 推送 worker 数（默认 2）。
	Workers int `yaml:"workers"`
}

// normalize 补默认值并解析超时（Load 后调用）。
func (c *Config) normalize() {
	if d, err := time.ParseDuration(c.TimeoutRaw); err == nil {
		c.Timeout = d
	}
	if c.Timeout <= 0 {
		c.Timeout = 5 * time.Second
	}
	if c.QueueSize <= 0 {
		c.QueueSize = 1024
	}
	if c.Workers <= 0 {
		c.Workers = 2
	}
}

// ConfigStore authenticator.yaml 的 siem 段存取器。
type ConfigStore struct {
	path string
	mu   sync.Mutex
}

// NewConfigStore 以配置文件路径建存取器。
func NewConfigStore(path string) *ConfigStore {
	return &ConfigStore{path: path}
}

// Load 现读 siem 段（无段/读失败返回零值，调用方以 endpoint 判开关）。
func (s *ConfigStore) Load() Config {
	s.mu.Lock()
	defer s.mu.Unlock()
	raw, err := os.ReadFile(s.path)
	if err != nil {
		return Config{}
	}
	var doc struct {
		Authenticator struct {
			Siem Config `yaml:"siem"`
		} `yaml:"authenticator"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return Config{}
	}
	cfg := doc.Authenticator.Siem
	cfg.normalize()
	return cfg
}

// SaveWithEnabled 写 siem 段（保注释；管理页/配置脚本用）。
func (s *ConfigStore) SaveWithEnabled(cfg Config) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	raw, err := os.ReadFile(s.path)
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("siemforwarder: read config failed: %w", err)
	}
	out, err := yamlpatch.SetSection(raw, "siem", map[string]any{
		"endpoint":   cfg.Endpoint,
		"secret":     cfg.Secret,
		"timeout":    cfg.Timeout.String(),
		"queue_size": cfg.QueueSize,
		"workers":    cfg.Workers,
	})
	if err != nil {
		return fmt.Errorf("siemforwarder: %s", err.Error())
	}
	return os.WriteFile(s.path, out, 0o600)
}

// locateRepoFile 沿工作目录向上找仓库内文件（与 hook.ConfigStore 同款）。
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

// Event 外发事件信封：kind 区分来源（login/api），data 为 proto JSON。
type Event struct {
	Kind      string          `json:"kind"`
	Timestamp string          `json:"timestamp"`
	Data      json.RawMessage `json:"data"`
}

// Forwarder SIEM webhook 异步推送器（nil = 未启用，全部方法 nil-safe）。
type Forwarder struct {
	cfg     Config
	client  *http.Client
	queue   chan Event
	log     *log.Helper
	stop    chan struct{}
	wg      sync.WaitGroup
	dropped atomic.Int64
	sent    atomic.Int64
	failed  atomic.Int64
}

// New 建 Forwarder；endpoint 为空返回 nil（未启用）。
func New(cfg Config, logger log.Logger) *Forwarder {
	if cfg.Endpoint == "" {
		return nil
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 5 * time.Second
	}
	if cfg.QueueSize <= 0 {
		cfg.QueueSize = 1024
	}
	if cfg.Workers <= 0 {
		cfg.Workers = 2
	}
	return &Forwarder{
		cfg:    cfg,
		client: &http.Client{Timeout: cfg.Timeout},
		queue:  make(chan Event, cfg.QueueSize),
		log:    log.NewHelper(log.With(logger, "module", "siem/forwarder")),
		stop:   make(chan struct{}),
	}
}

// Enqueue 入队（nil-safe）。proto 消息立即 marshal（钩子上下文里的对象
// 可能被复用）；队列满丢弃并计数——绝不反压审计主链路。
func (f *Forwarder) Enqueue(kind string, msg proto.Message) {
	if f == nil || msg == nil {
		return
	}
	raw, err := protojson.Marshal(msg)
	if err != nil {
		f.failed.Add(1)
		return
	}
	f.enqueueEvent(Event{Kind: kind, Timestamp: time.Now().UTC().Format(time.RFC3339Nano), Data: raw})
}

// enqueueEvent Event 入队（队列满丢弃并计数）。
func (f *Forwarder) enqueueEvent(ev Event) {
	select {
	case f.queue <- ev:
	default:
		f.dropped.Add(1)
	}
}

// Start 启动 worker goroutines（幂等）。
func (f *Forwarder) Start() {
	if f == nil {
		return
	}
	for i := 0; i < f.cfg.Workers; i++ {
		f.wg.Add(1)
		go f.worker()
	}
}

// Stop 停止并等待在途推送（幂等）。
func (f *Forwarder) Stop() {
	if f == nil {
		return
	}
	select {
	case <-f.stop:
		return
	default:
		close(f.stop)
	}
	f.wg.Wait()
}

// Metrics 运行指标（观测快照用）。
func (f *Forwarder) Metrics() (sent, failed, dropped int64) {
	if f == nil {
		return 0, 0, 0
	}
	return f.sent.Load(), f.failed.Load(), f.dropped.Load()
}

func (f *Forwarder) worker() {
	defer f.wg.Done()
	for {
		select {
		case <-f.stop:
			// 收尾：尽力排空队列
			for {
				select {
				case ev := <-f.queue:
					f.post(ev)
				default:
					return
				}
			}
		case ev := <-f.queue:
			f.post(ev)
		}
	}
}

// post 单次推送：失败不重试（丢包语义已在注释声明），仅计数。
func (f *Forwarder) post(ev Event) {
	body, err := json.Marshal(ev)
	if err != nil {
		f.failed.Add(1)
		return
	}
	req, rerr := http.NewRequest(http.MethodPost, f.cfg.Endpoint, bytes.NewReader(body))
	if rerr != nil {
		f.failed.Add(1)
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-GoWind-Event-Type", ev.Kind)
	if f.cfg.Secret != "" {
		mac := hmac.New(sha256.New, []byte(f.cfg.Secret))
		_, _ = mac.Write(body)
		req.Header.Set("X-GoWind-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	}
	resp, err := f.client.Do(req)
	if err != nil {
		f.failed.Add(1)
		f.log.Warnf("siem forward [%s] failed: %s", ev.Kind, err.Error())
		return
	}
	_ = resp.Body.Close()
	if resp.StatusCode >= http.StatusBadRequest {
		f.failed.Add(1)
		f.log.Warnf("siem forward [%s] got status %d", ev.Kind, resp.StatusCode)
		return
	}
	f.sent.Add(1)
}
