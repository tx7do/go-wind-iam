package hook

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// HTTPSignatureHeader 出站请求的签名头（HMAC-SHA256 over body）。
const HTTPSignatureHeader = "X-Iam-Signature"

// HTTPSignatureTimestampHeader 签名时间戳头（防重放）。
const HTTPSignatureTimestampHeader = "X-Iam-Timestamp"

// HTTPAction 把一个事件 POST 到外部 HTTP 端点（Webhook 式）。
//
// 出站体：事件 JSON（Event），头部带事件类型与（可选）HMAC 签名。
// 语义：2xx 视为成功，其余状态码返回 error（仅记录日志，不影响主流程）。
type HTTPAction struct {
	name     string
	endpoint string
	secret   string
	client   *http.Client
	// headers 附加静态请求头（如鉴权 token）。
	headers map[string]string
}

// HTTPActionOption HTTPAction 的可选配置。
type HTTPActionOption func(*HTTPAction)

// WithHTTPClient 注入自定义 http.Client（测试或自定义传输层）。
func WithHTTPClient(c *http.Client) HTTPActionOption {
	return func(a *HTTPAction) {
		if c != nil {
			a.client = c
		}
	}
}

// WithHTTPHeaders 注入静态请求头。
func WithHTTPHeaders(headers map[string]string) HTTPActionOption {
	return func(a *HTTPAction) {
		if a.headers == nil {
			a.headers = make(map[string]string, len(headers))
		}
		for k, v := range headers {
			a.headers[k] = v
		}
	}
}

// NewHTTPAction 创建 HTTP 动作。
//
// name 为动作名（注册表内唯一）；endpoint 为回调 URL；
// secret 非空时对请求体做 HMAC-SHA256 签名写入 X-Iam-Signature 头。
func NewHTTPAction(name, endpoint, secret string, opts ...HTTPActionOption) (*HTTPAction, error) {
	if strings.TrimSpace(name) == "" {
		return nil, errors.New("hook: http action name is empty")
	}
	if strings.TrimSpace(endpoint) == "" {
		return nil, errors.New("hook: http action endpoint is empty")
	}

	a := &HTTPAction{
		name:     name,
		endpoint: endpoint,
		secret:   secret,
		client:   &http.Client{Timeout: 10 * time.Second},
	}
	for _, opt := range opts {
		if opt != nil {
			opt(a)
		}
	}
	return a, nil
}

func (a *HTTPAction) Name() string { return a.name }

// Endpoint 回调地址。
func (a *HTTPAction) Endpoint() string { return a.endpoint }

// Execute 把事件 JSON POST 到 endpoint。
func (a *HTTPAction) Execute(ctx context.Context, event Event) error {
	body, err := json.Marshal(event)
	if err != nil {
		return fmt.Errorf("hook: marshal event failed: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.endpoint, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("hook: build request failed: %w", err)
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Iam-Event", string(event.Type))

	for k, v := range a.headers {
		req.Header.Set(k, v)
	}

	if a.secret != "" {
		ts := time.Now().Unix()
		req.Header.Set(HTTPSignatureTimestampHeader, fmt.Sprintf("%d", ts))
		req.Header.Set(HTTPSignatureHeader, signBody(a.secret, ts, body))
	}

	resp, err := a.client.Do(req)
	if err != nil {
		return fmt.Errorf("hook: request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	// 丢弃响应体但保留一小段用于错误信息。
	preview, _ := io.ReadAll(io.LimitReader(resp.Body, 512))

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("hook: endpoint returned %d: %s", resp.StatusCode, strings.TrimSpace(string(preview)))
	}
	return nil
}

// signBody 计算 HMAC-SHA256 签名：hex(hmac(secret, timestamp + "." + body))。
func signBody(secret string, ts int64, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(fmt.Sprintf("%d.", ts)))
	mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}

// VerifySignature 校验签名（供外部端点验证出站回调）。
func VerifySignature(secret string, ts int64, body []byte, signature string) bool {
	want := signBody(secret, ts, body)
	return hmac.Equal([]byte(want), []byte(signature))
}
