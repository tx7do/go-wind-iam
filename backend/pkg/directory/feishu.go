package directory

import (
	"context"
	"fmt"
	"net/http"
	"time"
)

// ═══════════════ 飞书（Feishu / Lark）目录连接器 ═══════════════
//
// 走开放平台 v3 通讯录 API：
//   - tenant_access_token（app_id + app_secret）
//   - 部门：/contact/v3/departments/{id}/children 从根递归（open_department_id）
//   - 用户：/contact/v3/users/find_by_department 按部门拉取
//
// 私有化部署把 base_url 指到内网网关即可（默认 https://open.feishu.cn）。

// FeishuConfig 飞书连接器配置（身份源 provider.config JSON）。
type FeishuConfig struct {
	saasHTTPConfig
	// DepartmentIDType 部门 ID 形态（open_department_id 缺省）。
	DepartmentIDType string `json:"department_id_type"`
	// UserIDType 用户 ID 形态（open_id 缺省）。
	UserIDType string `json:"user_id_type"`
}

// FeishuConnector 飞书目录连接器（pkg/directory.Connector）。
type FeishuConnector struct {
	cfg   FeishuConfig
	token saasTokenCache
}

// NewFeishuConnector 构造（补默认值）。
func NewFeishuConnector(cfg FeishuConfig) *FeishuConnector {
	if cfg.BaseURL == "" {
		cfg.BaseURL = "https://open.feishu.cn"
	}
	cfg.BaseURL = trimBaseURL(cfg.BaseURL)
	if cfg.DepartmentIDType == "" {
		cfg.DepartmentIDType = "open_department_id"
	}
	if cfg.UserIDType == "" {
		cfg.UserIDType = "open_id"
	}
	return &FeishuConnector{cfg: cfg}
}

func (c *FeishuConnector) Name() string { return "feishu" }

// Pull 拉取飞书通讯录全量快照（忽略 since——通讯录无可靠增量游标，全量对账）。
func (c *FeishuConnector) Pull(ctx context.Context, _ time.Time) (Snapshot, error) {
	token, err := c.tenantToken(ctx)
	if err != nil {
		return Snapshot{}, fmt.Errorf("feishu token: %w", err)
	}

	// ── 部门递归（根 0）──
	orgUnits, err := c.walkDepartments(ctx, token, "0")
	if err != nil {
		return Snapshot{}, err
	}

	// ── 用户（逐部门拉取 + 按 open_id 去重）──
	deptIDs := make([]string, 0, len(orgUnits)+1)
	deptIDs = append(deptIDs, "0")
	for _, o := range orgUnits {
		deptIDs = append(deptIDs, o.ExternalID)
	}
	seen := map[string]bool{}
	var users []RemoteUser
	for _, deptID := range deptIDs {
		page, err := c.usersOfDepartment(ctx, token, deptID, seen)
		if err != nil {
			return Snapshot{}, err
		}
		users = append(users, page...)
	}
	return Snapshot{Users: users, OrgUnits: orgUnits}, nil
}

// tenantToken 取租户令牌（缓存到到期前 1 分钟）。
func (c *FeishuConnector) tenantToken(ctx context.Context) (string, error) {
	if t, ok := c.token.get(); ok {
		return t, nil
	}
	var out struct {
		Code              int    `json:"code"`
		Msg               string `json:"msg"`
		TenantAccessToken string `json:"tenant_access_token"`
		Expire            int    `json:"expire"`
	}
	err := saasPostJSON(ctx, c.cfg.httpClient(),
		c.cfg.BaseURL+"/open-apis/auth/v3/tenant_access_token/internal",
		map[string]string{"app_id": c.cfg.AppID, "app_secret": c.cfg.AppSecret}, &out)
	if err != nil {
		return "", err
	}
	if out.Code != 0 || out.TenantAccessToken == "" {
		return "", fmt.Errorf("code=%d msg=%s", out.Code, out.Msg)
	}
	ttl := time.Duration(out.Expire) * time.Second
	if ttl <= 0 {
		ttl = time.Hour
	}
	c.token.set(out.TenantAccessToken, ttl)
	return out.TenantAccessToken, nil
}

type feishuDeptList struct {
	Code int `json:"code"`
	Data struct {
		HasMore  bool   `json:"has_more"`
		PageToken string `json:"page_token"`
		Items    []struct {
			OpenDepartmentID string  `json:"open_department_id"`
			ParentID         string  `json:"parent_department_id"`
			Name             string  `json:"name"`
			Code             *string `json:"code"`
		} `json:"items"`
	} `json:"data"`
}

// walkDepartments 从根递归展开部门树（含分页）。
func (c *FeishuConnector) walkDepartments(ctx context.Context, token, rootID string) ([]RemoteOrgUnit, error) {
	var out []RemoteOrgUnit
	queue := []string{rootID}
	for len(queue) > 0 {
		parent := queue[0]
		queue = queue[1:]

		pageToken := ""
		for {
			u := c.cfg.BaseURL + "/open-apis/contact/v3/departments/" + parent + "/children?" +
				saasQuery("department_id_type", c.cfg.DepartmentIDType,
					"user_id_type", c.cfg.UserIDType,
					"page_size", "50", "page_token", pageToken)
			var resp feishuDeptList
			if err := saasGetJSONAuth(ctx, c.cfg.httpClient(), u, token, &resp); err != nil {
				return nil, fmt.Errorf("feishu departments(%s): %w", parent, err)
			}
			if resp.Code != 0 {
				return nil, fmt.Errorf("feishu departments(%s): code=%d", parent, resp.Code)
			}
			for _, it := range resp.Data.Items {
				out = append(out, RemoteOrgUnit{
					ExternalID:       it.OpenDepartmentID,
					ParentExternalID: parentOf(parent, it.ParentID),
					Name:             it.Name,
					Code:             strPtrOf(it.Code),
				})
				queue = append(queue, it.OpenDepartmentID)
			}
			if !resp.Data.HasMore || resp.Data.PageToken == "" {
				break
			}
			pageToken = resp.Data.PageToken
		}
	}
	if len(out) == 0 {
		return out, nil
	}
	// 根的直接子节点 parent 记为空串（快照树根约定）
	for i := range out {
		if out[i].ParentExternalID == rootID {
			out[i].ParentExternalID = ""
		}
	}
	return out, nil
}

// parentOf 根节点的 parent_department_id 与传入 id 相同（飞书对 0 的子返回 0），树根归空。
func parentOf(parent, apiParent string) string {
	if apiParent == parent {
		return ""
	}
	return apiParent
}

type feishuUserList struct {
	Code int `json:"code"`
	Data struct {
		HasMore   bool `json:"has_more"`
		PageToken string `json:"page_token"`
		Items     []struct {
			OpenID         string   `json:"open_id"`
			Name           string   `json:"name"`
			Email          *string  `json:"email"`
			Mobile         *string  `json:"mobile"`
			DepartmentIDs  []string `json:"department_ids"`
			Status         *struct {
				IsFrozen   *bool `json:"is_frozen"`
				IsResigned *bool `json:"is_resigned"`
			} `json:"status"`
		} `json:"items"`
	} `json:"data"`
}

// usersOfDepartment 拉取单个部门的用户（含分页；seen 去重多部门归属）。
func (c *FeishuConnector) usersOfDepartment(ctx context.Context, token, deptID string, seen map[string]bool) ([]RemoteUser, error) {
	var out []RemoteUser
	pageToken := ""
	for {
		u := c.cfg.BaseURL + "/open-apis/contact/v3/users/find_by_department?" +
			saasQuery("department_id", deptID,
				"department_id_type", c.cfg.DepartmentIDType,
				"user_id_type", c.cfg.UserIDType,
				"page_size", "50", "page_token", pageToken)
		var resp feishuUserList
		if err := saasGetJSONAuth(ctx, c.cfg.httpClient(), u, token, &resp); err != nil {
			return nil, fmt.Errorf("feishu users(%s): %w", deptID, err)
		}
		if resp.Code != 0 {
			return nil, fmt.Errorf("feishu users(%s): code=%d", deptID, resp.Code)
		}
		for _, it := range resp.Data.Items {
			if it.OpenID == "" || seen[it.OpenID] {
				continue
			}
			seen[it.OpenID] = true
			disabled := boolOf(it.Status.IsFrozen) || boolOf(it.Status.IsResigned)
			out = append(out, RemoteUser{
				ExternalID:         it.OpenID,
				Username:           it.OpenID,
				DisplayName:        it.Name,
				Email:              strPtrOf(it.Email),
				Mobile:             strPtrOf(it.Mobile),
				Disabled:           disabled,
				OrgUnitExternalIDs: it.DepartmentIDs,
			})
		}
		if !resp.Data.HasMore || resp.Data.PageToken == "" {
			break
		}
		pageToken = resp.Data.PageToken
	}
	return out, nil
}

// saasGetJSONAuth GET + Authorization: Bearer <token>。
func saasGetJSONAuth(ctx context.Context, hc *http.Client, fullURL, token string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fullURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	return saasDo(hc, req, out)
}
