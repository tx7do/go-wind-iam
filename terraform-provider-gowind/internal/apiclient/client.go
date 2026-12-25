// Package apiclient GoWind IAM admin REST 客户端：登录换 JWT + 应用 CRUD。
package apiclient

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Config 客户端配置。
type Config struct {
	Endpoint   string // admin 基址，如 http://localhost:5600
	Username   string
	Password   string
	AESKey     string // 16 字节；密码加密传输用
	EncryptPwd bool
}

// Client admin REST 客户端（JWT 惰性获取 + 401 自动重登）。
type Client struct {
	cfg        Config
	http       *http.Client
	mu         sync.Mutex
	token      string
	knownSeats sync.Map // provider 侧记录：已确认存在的应用 id（供导入与复用）
}

// New 构造客户端并立即验证登录可用。
func New(cfg Config) (*Client, error) {
	if len(cfg.AESKey) != 16 {
		return nil, fmt.Errorf("aes_key must be 16 bytes (got %d)", len(cfg.AESKey))
	}
	c := &Client{
		cfg:  cfg,
		http: &http.Client{Timeout: 30 * time.Second},
	}
	if _, err := c.login(); err != nil {
		return nil, fmt.Errorf("login failed: %w", err)
	}
	return c, nil
}

// encryptPassword 与前端 encryptPassword 同参数：AES-128-CBC，key=iv=aesKey。
func encryptPassword(plain, key string) (string, error) {
	block, err := aes.NewCipher([]byte(key))
	if err != nil {
		return "", err
	}
	data := []byte(plain)
	pad := block.BlockSize() - len(data)%block.BlockSize()
	data = append(data, bytes.Repeat([]byte{byte(pad)}, pad)...)
	enc := cipher.NewCBCEncrypter(block, []byte(key))
	out := make([]byte, len(data))
	enc.CryptBlocks(out, data)
	return base64.StdEncoding.EncodeToString(out), nil
}

// login POST /admin/v1/login → accessToken。
func (c *Client) login() (string, error) {
	pwd := c.cfg.Password
	if c.cfg.EncryptPwd {
		enc, err := encryptPassword(pwd, c.cfg.AESKey)
		if err != nil {
			return "", err
		}
		pwd = enc
	}
	body, _ := json.Marshal(map[string]any{
		"username":  c.cfg.Username,
		"password":  pwd,
		"grantType": "password",
	})
	req, err := http.NewRequest(http.MethodPost, strings.TrimRight(c.cfg.Endpoint, "/")+"/admin/v1/login", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("status %d: %s", resp.StatusCode, truncate(string(raw), 200))
	}
	var out struct {
		AccessToken string `json:"accessToken"`
		Extra       map[string]any `json:"-"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || out.AccessToken == "" {
		// 兼容 snake_case / tokens 包装
		var alt map[string]any
		_ = json.Unmarshal(raw, &alt)
		if t := findToken(alt); t != "" {
			out.AccessToken = t
		} else if err != nil {
			return "", err
		}
	}
	if out.AccessToken == "" {
		return "", fmt.Errorf("no accessToken in login response: %s", truncate(string(raw), 200))
	}
	c.mu.Lock()
	c.token = out.AccessToken
	c.mu.Unlock()
	return out.AccessToken, nil
}

func findToken(m map[string]any) string {
	if m == nil {
		return ""
	}
	for _, k := range []string{"access_token", "accessToken"} {
		if v, ok := m[k].(string); ok && v != "" {
			return v
		}
	}
	if tokens, ok := m["tokens"].(map[string]any); ok {
		return findToken(tokens)
	}
	return ""
}

// do 带 JWT 的请求；401 时重登一次重试。
func (c *Client) do(method, path string, body any, out any) error {
	return c.doAttempt(method, path, body, out, true)
}

func (c *Client) doAttempt(method, path string, body any, out any, canRetry bool) error {
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, strings.TrimRight(c.cfg.Endpoint, "/")+path, reader)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	c.mu.Lock()
	req.Header.Set("Authorization", "Bearer "+c.token)
	c.mu.Unlock()

	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)

	if resp.StatusCode == http.StatusUnauthorized && canRetry {
		if _, lerr := c.login(); lerr == nil {
			return c.doAttempt(method, path, body, out, false)
		}
	}
	if resp.StatusCode >= 400 {
		return &APIError{Status: resp.StatusCode, Body: truncate(string(raw), 400)}
	}
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return fmt.Errorf("decode %s %s: %w", method, path, err)
		}
	}
	return nil
}

// APIError 非 2xx 响应。
type APIError struct {
	Status int
	Body   string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("api %d: %s", e.Status, e.Body)
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

// ═══════════════ 应用资源 ═══════════════

// Application admin REST 的应用 DTO（关心字段子集）。
type Application struct {
	ID              string   `json:"id"`
	Name            string   `json:"name"`
	Description     string   `json:"description"`
	ClientID        string   `json:"clientId"`
	RedirectUris    []string `json:"redirectUris"`
	GrantTypes      []string `json:"grantTypes"`
	Scopes          []string `json:"scopes"`
	Status          string   `json:"status"`
	Remark          string   `json:"remark"`
	SamlConfigJson  string   `json:"samlConfigJson,omitempty"`
	CustomClaimsJson string  `json:"customClaimsJson,omitempty"`
}

// CreateApplication POST /admin/v1/applications。响应是 CreateApplicationResponse
// 包装（{data:{...}, clientSecret}）——解包 data 并把 clientSecret 摊平到顶层，
// 供资源层统一按应用对象处理。
func (c *Client) CreateApplication(app map[string]any) (map[string]any, error) {
	var out struct {
		Data         map[string]any `json:"data"`
		ClientSecret string         `json:"clientSecret"`
	}
	if err := c.do(http.MethodPost, "/admin/v1/applications", map[string]any{"data": app}, &out); err != nil {
		return nil, err
	}
	if out.Data == nil {
		return nil, ErrNotFound
	}
	out.Data["clientSecret"] = out.ClientSecret
	return out.Data, nil
}

// ListApplications GET /admin/v1/applications（按 clientId 定位）。
func (c *Client) FindApplicationByClientID(clientID string) (map[string]any, error) {
	var out struct {
		Items []map[string]any `json:"items"`
		Total int64            `json:"total"`
	}
	if err := c.do(http.MethodGet, "/admin/v1/applications?pageSize=100&page=1", nil, &out); err != nil {
		return nil, err
	}
	for _, it := range out.Items {
		if id, _ := it["clientId"].(string); id == clientID {
			return it, nil
		}
	}
	return nil, ErrNotFound
}

// ErrNotFound 资源不存在。
var ErrNotFound = fmt.Errorf("not found")

// GetApplication GET /admin/v1/applications/{id}。
func (c *Client) GetApplication(id string) (map[string]any, error) {
	var out map[string]any
	if err := c.do(http.MethodGet, "/admin/v1/applications/"+id, nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// UpdateApplication PUT /admin/v1/applications/{id}。
func (c *Client) UpdateApplication(id string, app map[string]any, updateMask []string) error {
	payload := map[string]any{"data": app, "updateMask": strings.Join(updateMask, ",")}
	return c.do(http.MethodPut, "/admin/v1/applications/"+id, payload, nil)
}

// DeleteApplication DELETE /admin/v1/applications/{id}（软删）。
func (c *Client) DeleteApplication(id string) error {
	return c.do(http.MethodDelete, "/admin/v1/applications/"+id, nil, nil)
}
