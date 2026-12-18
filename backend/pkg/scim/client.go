package scim

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// Client SCIM 2.0 客户端（出向推送：把平台用户/组推到下游 SCIM 服务端）。
//
// 只覆盖出向 provision 需要的子集：按 externalId/userName 查用户（对账）、
// 创建/更新/删除用户与组。下游服务端需支持 RFC 7644 的 /Users /Groups。
type Client struct {
	baseURL string
	token   string
	http    *http.Client
}

// NewClient 构造 SCIM 客户端。
//
//	baseURL 下游 SCIM 根地址，如 https://crm.example.com/scim/v2
//	token   下游签发的 SCIM Bearer Token（空则不带 Authorization）
func NewClient(baseURL, token string, timeout time.Duration) *Client {
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	return &Client{
		baseURL: strings.TrimSuffix(baseURL, "/"),
		token:   token,
		http:    &http.Client{Timeout: timeout},
	}
}

// FindUserByUserName 按 userName 查下游用户；不存在返回 (nil, nil)。
func (c *Client) FindUserByUserName(ctx context.Context, userName string) (*User, error) {
	filter := fmt.Sprintf(`userName eq "%s"`, escapeFilterValue(userName))
	var resp ListResponse[User]
	status, err := c.do(ctx, http.MethodGet, "/Users?filter="+queryEscape(filter), nil, &resp)
	if err != nil {
		return nil, err
	}
	if status == http.StatusNotFound {
		return nil, nil
	}
	if len(resp.Resources) == 0 {
		return nil, nil
	}
	return &resp.Resources[0], nil
}

// CreateUser 在下游创建用户。
func (c *Client) CreateUser(ctx context.Context, u *User) (*User, error) {
	u.Schemas = []string{SchemaUser}
	var out User
	_, err := c.do(ctx, http.MethodPost, "/Users", u, &out)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// UpdateUser 全量替换下游用户（PUT）。
func (c *Client) UpdateUser(ctx context.Context, id string, u *User) (*User, error) {
	u.Schemas = []string{SchemaUser}
	var out User
	_, err := c.do(ctx, http.MethodPut, "/Users/"+id, u, &out)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// DeleteUser 删除下游用户。
func (c *Client) DeleteUser(ctx context.Context, id string) error {
	_, err := c.do(ctx, http.MethodDelete, "/Users/"+id, nil, nil)
	return err
}

// FindGroupByDisplayName 按 displayName 查下游组；不存在返回 (nil, nil)。
func (c *Client) FindGroupByDisplayName(ctx context.Context, displayName string) (*Group, error) {
	filter := fmt.Sprintf(`displayName eq "%s"`, escapeFilterValue(displayName))
	var resp ListResponse[Group]
	status, err := c.do(ctx, http.MethodGet, "/Groups?filter="+queryEscape(filter), nil, &resp)
	if err != nil {
		return nil, err
	}
	if status == http.StatusNotFound {
		return nil, nil
	}
	if len(resp.Resources) == 0 {
		return nil, nil
	}
	return &resp.Resources[0], nil
}

// CreateGroup 在下游创建组。
func (c *Client) CreateGroup(ctx context.Context, g *Group) (*Group, error) {
	g.Schemas = []string{SchemaGroup}
	var out Group
	_, err := c.do(ctx, http.MethodPost, "/Groups", g, &out)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// UpdateGroup 全量替换下游组（PUT）。
func (c *Client) UpdateGroup(ctx context.Context, id string, g *Group) (*Group, error) {
	g.Schemas = []string{SchemaGroup}
	var out Group
	_, err := c.do(ctx, http.MethodPut, "/Groups/"+id, g, &out)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// DeleteGroup 删除下游组。
func (c *Client) DeleteGroup(ctx context.Context, id string) error {
	_, err := c.do(ctx, http.MethodDelete, "/Groups/"+id, nil, nil)
	return err
}

// do 发请求并解析 JSON 响应。
func (c *Client) do(ctx context.Context, method, path string, body interface{}, out interface{}) (int, error) {
	var reader io.Reader
	if body != nil {
		payload, err := json.Marshal(body)
		if err != nil {
			return 0, err
		}
		reader = bytes.NewReader(payload)
	}

	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, reader)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Accept", ContentType)
	if body != nil {
		req.Header.Set("Content-Type", ContentType)
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return 0, fmt.Errorf("scim request %s %s: %w", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()

	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return resp.StatusCode, err
	}

	// 2xx 且期望解析
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		if out != nil && len(raw) > 0 {
			if jerr := json.Unmarshal(raw, out); jerr != nil {
				return resp.StatusCode, fmt.Errorf("decode scim response: %w", jerr)
			}
		}
		return resp.StatusCode, nil
	}

	// 404 由调用方按语义处理（Find 时表示不存在）
	if resp.StatusCode == http.StatusNotFound {
		return resp.StatusCode, nil
	}

	// 其他错误：尽量从 SCIM Error 里取 detail
	var scimErr Error
	detail := strings.TrimSpace(string(raw))
	if json.Unmarshal(raw, &scimErr) == nil && scimErr.Detail != "" {
		detail = scimErr.Detail
	}
	return resp.StatusCode, fmt.Errorf("scim %s %s: status %d: %s", method, path, resp.StatusCode, detail)
}

func escapeFilterValue(v string) string {
	return strings.ReplaceAll(v, `"`, `\"`)
}

func queryEscape(s string) string {
	// 与 url.QueryEscape 等价，避免额外 import
	const hex = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') ||
			ch == '-' || ch == '_' || ch == '.' || ch == '~' {
			b.WriteByte(ch)
		} else {
			b.WriteByte('%')
			b.WriteByte(hex[ch>>4])
			b.WriteByte(hex[ch&0xF])
		}
	}
	return b.String()
}
