package directory

import (
	"context"
	"fmt"
	"time"
)

// ═══════════════ 企业微信（WeCom / 企业微信通讯录）目录连接器 ═══════════════
//
// 走企业微信 API：
//   - gettoken（corpid + corpsecret）
//   - 部门：/cgi-bin/department/list（全量平铺，含 parentid）
//   - 用户：/cgi-bin/user/list?department_id=&fetch_child=1（status 过滤离职）
//
// 私有化部署把 base_url 指到内网网关即可（默认 https://qyapi.weixin.qq.com）。

// WeComConfig 企业微信连接器配置。
type WeComConfig struct {
	saasHTTPConfig
	// AgentID 应用 agentid（通讯录读取需对应应用可见范围；token 校验用非必填）。
	AgentID int64 `json:"agent_id"`
	// RootDeptID 根部门 ID（企微固定为 1）。
	RootDeptID int64 `json:"root_dept_id"`
}

// WeComConnector 企业微信目录连接器（pkg/directory.Connector）。
type WeComConnector struct {
	cfg   WeComConfig
	token saasTokenCache
}

// NewWeComConnector 构造（补默认值）。
func NewWeComConnector(cfg WeComConfig) *WeComConnector {
	if cfg.BaseURL == "" {
		cfg.BaseURL = "https://qyapi.weixin.qq.com"
	}
	cfg.BaseURL = trimBaseURL(cfg.BaseURL)
	if cfg.RootDeptID <= 0 {
		cfg.RootDeptID = 1
	}
	return &WeComConnector{cfg: cfg}
}

func (c *WeComConnector) Name() string { return "wecom" }

// Pull 拉取企微通讯录全量快照（忽略 since，全量对账）。
func (c *WeComConnector) Pull(ctx context.Context, _ time.Time) (Snapshot, error) {
	token, err := c.accessToken(ctx)
	if err != nil {
		return Snapshot{}, fmt.Errorf("wecom token: %w", err)
	}

	orgUnits, err := c.listDepartments(ctx, token)
	if err != nil {
		return Snapshot{}, err
	}

	// 用户按部门拉取（多部门归属去重）
	deptIDs := make([]string, 0, len(orgUnits)+1)
	deptIDs = append(deptIDs, fmt.Sprintf("%d", c.cfg.RootDeptID))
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

// accessToken 取 access_token（企微 errcode==0 才算成功）。
func (c *WeComConnector) accessToken(ctx context.Context) (string, error) {
	if t, ok := c.token.get(); ok {
		return t, nil
	}
	u := c.cfg.BaseURL + "/cgi-bin/gettoken?" + saasQuery("corpid", c.cfg.AppID, "corpsecret", c.cfg.AppSecret)
	var out struct {
		Errcode     int    `json:"errcode"`
		Errmsg      string `json:"errmsg"`
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := saasGetJSON(ctx, c.cfg.httpClient(), u, &out); err != nil {
		return "", err
	}
	if out.Errcode != 0 || out.AccessToken == "" {
		return "", fmt.Errorf("errcode=%d msg=%s", out.Errcode, out.Errmsg)
	}
	ttl := time.Duration(out.ExpiresIn) * time.Second
	if ttl <= 0 {
		ttl = time.Hour
	}
	c.token.set(out.AccessToken, ttl)
	return out.AccessToken, nil
}

type wecomDeptList struct {
	Errcode    int `json:"errcode"`
	Errmsg     string `json:"errmsg"`
	Department []struct {
		ID       int64  `json:"id"`
		ParentID int64  `json:"parentid"`
		Name     string `json:"name"`
		Order    int64  `json:"order"`
	} `json:"department"`
}

// listDepartments 全量平铺部门 → 树形快照（parent 空串为树根约定）。
func (c *WeComConnector) listDepartments(ctx context.Context, token string) ([]RemoteOrgUnit, error) {
	u := c.cfg.BaseURL + "/cgi-bin/department/list?access_token=" + token
	var resp wecomDeptList
	if err := saasGetJSON(ctx, c.cfg.httpClient(), u, &resp); err != nil {
		return nil, fmt.Errorf("wecom departments: %w", err)
	}
	if resp.Errcode != 0 {
		return nil, fmt.Errorf("wecom departments: errcode=%d msg=%s", resp.Errcode, resp.Errmsg)
	}
	out := make([]RemoteOrgUnit, 0, len(resp.Department))
	for _, d := range resp.Department {
		parent := ""
		if d.ParentID != 0 && d.ID != c.cfg.RootDeptID {
			parent = fmt.Sprintf("%d", d.ParentID)
		}
		out = append(out, RemoteOrgUnit{
			ExternalID:       fmt.Sprintf("%d", d.ID),
			ParentExternalID: parent,
			Name:             d.Name,
		})
	}
	return out, nil
}

type wecomUserList struct {
	Errcode int `json:"errcode"`
	Errmsg  string `json:"errmsg"`
	UserList []struct {
		UserID     string   `json:"userid"`
		Name       string   `json:"name"`
		Email      *string  `json:"email"`
		Mobile     *string  `json:"mobile"`
		Department []int64  `json:"department"`
		Status     int      `json:"status"` // 1=已激活 2=禁用 4=未激活 5=离职
	} `json:"userlist"`
}

// usersOfDepartment 按部门拉取用户（fetch_child=1 会带子孙部门成员，seen 去重）。
func (c *WeComConnector) usersOfDepartment(ctx context.Context, token, deptID string, seen map[string]bool) ([]RemoteUser, error) {
	u := c.cfg.BaseURL + "/cgi-bin/user/list?access_token=" + token + "&" +
		saasQuery("department_id", deptID, "fetch_child", "1", "get_child_user", "1")
	var resp wecomUserList
	if err := saasGetJSON(ctx, c.cfg.httpClient(), u, &resp); err != nil {
		return nil, fmt.Errorf("wecom users(%s): %w", deptID, err)
	}
	if resp.Errcode != 0 {
		// 60111/60020 等部门不可见错误不致命——跳过该部门
		return nil, fmt.Errorf("wecom users(%s): errcode=%d msg=%s", deptID, resp.Errcode, resp.Errmsg)
	}
	var out []RemoteUser
	for _, it := range resp.UserList {
		if it.UserID == "" || seen[it.UserID] {
			continue
		}
		seen[it.UserID] = true
		deptStrs := make([]string, 0, len(it.Department))
		for _, d := range it.Department {
			deptStrs = append(deptStrs, fmt.Sprintf("%d", d))
		}
		disabled := it.Status == 2 || it.Status == 5 // 禁用 / 离职
		out = append(out, RemoteUser{
			ExternalID:         it.UserID,
			Username:           it.UserID,
			DisplayName:        it.Name,
			Email:              strPtrOf(it.Email),
			Mobile:             strPtrOf(it.Mobile),
			Disabled:           disabled,
			OrgUnitExternalIDs: deptStrs,
		})
	}
	return out, nil
}
