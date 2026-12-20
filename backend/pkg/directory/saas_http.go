package directory

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// ═══════════════ SaaS 目录连接器共享 HTTP 帮助（飞书 / 钉钉 / 企业微信） ═══════════════

// saasHTTPConfig SaaS 连接器公共配置。
type saasHTTPConfig struct {
	BaseURL        string `json:"base_url"`         // API 基址（缺省各官方域名；私有化部署可指内网网关）
	AppID          string `json:"app_id"`           // 飞书 app_id / 钉钉 appkey / 企微 corpid
	AppSecret      string `json:"app_secret"`       // 对应 secret
	TimeoutSeconds int    `json:"timeout_seconds"`  // 缺省 10
}

func (c *saasHTTPConfig) timeout() time.Duration {
	if c.TimeoutSeconds <= 0 {
		return 10 * time.Second
	}
	return time.Duration(c.TimeoutSeconds) * time.Second
}

func (c *saasHTTPConfig) httpClient() *http.Client { return &http.Client{Timeout: c.timeout()} }

// saasGetJSON GET JSON 端点（query 已拼在 rawQuery 里）。
func saasGetJSON(ctx context.Context, hc *http.Client, fullURL string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fullURL, nil)
	if err != nil {
		return err
	}
	return saasDo(hc, req, out)
}

// saasPostJSON POST JSON 体。
func saasPostJSON(ctx context.Context, hc *http.Client, fullURL string, body any, out any) error {
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, fullURL, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	return saasDo(hc, req, out)
}

func saasDo(hc *http.Client, req *http.Request, out any) error {
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 400 {
		return fmt.Errorf("%s %s: status %d: %s", req.Method, req.URL.Path, resp.StatusCode, truncateForLog(string(raw)))
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("%s %s: decode: %w (%s)", req.Method, req.URL.Path, err, truncateForLog(string(raw)))
	}
	return nil
}

// saasQuery 拼 query（值自动转义）。
func saasQuery(kv ...string) string {
	q := url.Values{}
	for i := 0; i+1 < len(kv); i += 2 {
		if kv[i+1] != "" {
			q.Set(kv[i], kv[i+1])
		}
	}
	return q.Encode()
}

func truncateForLog(s string) string {
	if len(s) <= 200 {
		return s
	}
	return s[:200] + "..."
}

// trimBaseURL 去尾斜杠。
func trimBaseURL(s string) string {
	return strings.TrimRight(strings.TrimSpace(s), "/")
}
// saasTokenCache 简单的内存 token 缓存（连接器无状态实例每次 Pull 复用，
// 一次全量同步内只取一次 token）。
type saasTokenCache struct {
	token     string
	expiresAt time.Time
}

func (t *saasTokenCache) get() (string, bool) {
	if t == nil || t.token == "" || time.Now().After(t.expiresAt.Add(-time.Minute)) {
		return "", false
	}
	return t.token, true
}

func (t *saasTokenCache) set(token string, ttl time.Duration) {
	t.token = token
	t.expiresAt = time.Now().Add(ttl)
}

// strPtrOf JSON 里可省略的字符串字段安全解引用。
func strPtrOf(s *string) string {
	if s == nil {
		return ""
	}
	return strings.TrimSpace(*s)
}

// boolOf JSON 里可省略的 bool 字段安全解引用。
func boolOf(b *bool) bool {
	return b != nil && *b
}
