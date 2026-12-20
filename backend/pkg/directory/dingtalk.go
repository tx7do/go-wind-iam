package directory

import (
	"context"
	"fmt"
	"time"
)

// ═══════════════ 钉钉（DingTalk）目录连接器 ═══════════════
//
// 走旧版企业内部应用 API（oapi，稳定且无需 accessKey 身份体系）：
//   - gettoken（appkey + appsecret）
//   - 部门：/topapi/v2/department/listsub 从根（dept_id=1）递归
//   - 用户：/topapi/v2/user/list 按部门分页（cursor）
//
// 私有化部署把 base_url 指到内网网关即可（默认 https://oapi.dingtalk.com）。

// DingtalkConfig 钉钉连接器配置。
type DingtalkConfig struct {
	saasHTTPConfig
	// RootDeptID 根部门 ID（钉钉固定为 1）。
	RootDeptID int64 `json:"root_dept_id"`
}

// DingtalkConnector 钉钉目录连接器（pkg/directory.Connector）。
type DingtalkConnector struct {
	cfg   DingtalkConfig
	token saasTokenCache
}

// NewDingtalkConnector 构造（补默认值）。
func NewDingtalkConnector(cfg DingtalkConfig) *DingtalkConnector {
	if cfg.BaseURL == "" {
		cfg.BaseURL = "https://oapi.dingtalk.com"
	}
	cfg.BaseURL = trimBaseURL(cfg.BaseURL)
	if cfg.RootDeptID <= 0 {
		cfg.RootDeptID = 1
	}
	return &DingtalkConnector{cfg: cfg}
}

func (c *DingtalkConnector) Name() string { return "dingtalk" }

// Pull 拉取钉钉通讯录全量快照（忽略 since，全量对账）。
func (c *DingtalkConnector) Pull(ctx context.Context, _ time.Time) (Snapshot, error) {
	token, err := c.accessToken(ctx)
	if err != nil {
		return Snapshot{}, fmt.Errorf("dingtalk token: %w", err)
	}

	orgUnits, err := c.walkDepartments(ctx, token, c.cfg.RootDeptID)
	if err != nil {
		return Snapshot{}, err
	}

	deptIDs := make([]int64, 0, len(orgUnits)+1)
	deptIDs = append(deptIDs, c.cfg.RootDeptID)
	for _, o := range orgUnits {
		deptIDs = append(deptIDs, parseI64(o.ExternalID))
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

// accessToken 取 access_token（errcode==0 才算成功）。
func (c *DingtalkConnector) accessToken(ctx context.Context) (string, error) {
	if t, ok := c.token.get(); ok {
		return t, nil
	}
	u := c.cfg.BaseURL + "/gettoken?" + saasQuery("appkey", c.cfg.AppID, "appsecret", c.cfg.AppSecret)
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

type dingtalkDeptList struct {
	Errcode int `json:"errcode"`
	Errmsg  string `json:"errmsg"`
	Result  []struct {
		DeptID   int64  `json:"dept_id"`
		ParentID int64  `json:"parent_id"`
		Name     string `json:"name"`
		SourceIdentifier string `json:"source_identifier"`
	} `json:"result"`
}

// walkDepartments 从根递归展开部门（listsub 只返回直接子级）。
func (c *DingtalkConnector) walkDepartments(ctx context.Context, token string, rootID int64) ([]RemoteOrgUnit, error) {
	var out []RemoteOrgUnit
	type item struct {
		id, parent int64
		name, code string
	}
	queue := []item{{id: rootID}}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]

		u := c.cfg.BaseURL + "/topapi/v2/department/listsub?access_token=" + token
		var resp dingtalkDeptList
		if err := saasPostJSON(ctx, c.cfg.httpClient(), u, map[string]any{"dept_id": cur.id}, &resp); err != nil {
			return nil, fmt.Errorf("dingtalk departments(%d): %w", cur.id, err)
		}
		if resp.Errcode != 0 {
			return nil, fmt.Errorf("dingtalk departments(%d): errcode=%d msg=%s", cur.id, resp.Errcode, resp.Errmsg)
		}
		for _, d := range resp.Result {
			out = append(out, RemoteOrgUnit{
				ExternalID:       fmt.Sprintf("%d", d.DeptID),
				ParentExternalID: parentI64(cur.id, d.ParentID, rootID),
				Name:             d.Name,
				Code:             d.SourceIdentifier,
			})
			queue = append(queue, item{id: d.DeptID, parent: cur.id, name: d.Name, code: d.SourceIdentifier})
		}
	}
	// 根的直接子节点 parent 归空（树根约定）
	for i := range out {
		if out[i].ParentExternalID == fmt.Sprintf("%d", rootID) {
			out[i].ParentExternalID = ""
		}
	}
	return out, nil
}

type dingtalkUserList struct {
	Errcode int `json:"errcode"`
	Errmsg  string `json:"errmsg"`
	Result  struct {
		HasMore    bool `json:"has_more"`
		NextCursor int64 `json:"next_cursor"`
		List       []struct {
			UserID     string   `json:"userid"`
			Name       string   `json:"name"`
			Email      *string  `json:"email"`
			Mobile     *string  `json:"mobile"`
			DeptIDList []int64  `json:"dept_id_list"`
		} `json:"list"`
	} `json:"result"`
}

// usersOfDepartment 按部门分页拉取用户（cursor）。
func (c *DingtalkConnector) usersOfDepartment(ctx context.Context, token string, deptID int64, seen map[string]bool) ([]RemoteUser, error) {
	var out []RemoteUser
	cursor := int64(0)
	for {
		u := c.cfg.BaseURL + "/topapi/v2/user/list?access_token=" + token
		var resp dingtalkUserList
		if err := saasPostJSON(ctx, c.cfg.httpClient(), u, map[string]any{
			"dept_id": deptID, "cursor": cursor, "size": 100,
		}, &resp); err != nil {
			return nil, fmt.Errorf("dingtalk users(%d): %w", deptID, err)
		}
		if resp.Errcode != 0 {
			return nil, fmt.Errorf("dingtalk users(%d): errcode=%d msg=%s", deptID, resp.Errcode, resp.Errmsg)
		}
		for _, it := range resp.Result.List {
			if it.UserID == "" || seen[it.UserID] {
				continue
			}
			seen[it.UserID] = true
			deptStrs := make([]string, 0, len(it.DeptIDList))
			for _, d := range it.DeptIDList {
				deptStrs = append(deptStrs, fmt.Sprintf("%d", d))
			}
			out = append(out, RemoteUser{
				ExternalID:         it.UserID,
				Username:           it.UserID,
				DisplayName:        it.Name,
				Email:              strPtrOf(it.Email),
				Mobile:             strPtrOf(it.Mobile),
				OrgUnitExternalIDs: deptStrs,
			})
		}
		if !resp.Result.HasMore {
			break
		}
		cursor = resp.Result.NextCursor
	}
	return out, nil
}

// parseI64 字符串转 int64（容错）。
func parseI64(s string) int64 {
	var v int64
	_, _ = fmt.Sscanf(s, "%d", &v)
	return v
}

// parentI64 根的子节点 parent 归空判断。
func parentI64(self, apiParent, root int64) string {
	if apiParent == self {
		return "" // 钉钉根的直接子级 parent_id 与请求 dept_id 同值
	}
	if apiParent == root {
		return ""
	}
	return fmt.Sprintf("%d", apiParent)
}

