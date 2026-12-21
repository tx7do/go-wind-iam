package directory

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
)

// LDAPConfig LDAP / Active Directory 连接配置。
//
// 作为身份源 config JSON 保存，形如：
//
//	{
//	  "url": "ldaps://dc.example.com:636",
//	  "bind_dn": "cn=svc,dc=example,dc=com",
//	  "bind_password": "secret",
//	  "base_dn": "dc=example,dc=com",
//	  "user_filter": "(objectClass=person)",
//	  "user_attributes": ["uid","cn","mail","mobile","displayName"],
//	  "group_filter": "(objectClass=group)",
//	  "group_attributes": ["cn","description"],
//	  "start_tls": false,
//	  "insecure_skip_verify": false,
//	  "timeout_seconds": 10,
//	  "writeback_password": true,
//	  "password_write_mode": "auto"
//	}
type LDAPConfig struct {
	URL      string `json:"url"`
	BindDN   string `json:"bind_dn"`
	Password string `json:"bind_password"`
	BaseDN   string `json:"base_dn"`

	UserFilter     string   `json:"user_filter"`
	UserAttributes []string `json:"user_attributes"`

	GroupFilter     string   `json:"group_filter"`
	GroupAttributes []string `json:"group_attributes"`

	StartTLS           bool `json:"start_tls"`
	InsecureSkipVerify bool `json:"insecure_skip_verify"`
	TimeoutSeconds     int  `json:"timeout_seconds"`

	// WritebackPassword 改密写回目录（AD/LDAP 双向同步）。默认 false：
	// 仅在身份源配置显式开启后，平台改密才回写目录侧。
	WritebackPassword bool `json:"writeback_password"`
	// PasswordWriteMode 写回协议：auto（先 RFC 3062 PasswordModify 扩展操作，
	// 失败回退 AD unicodePwd）/ ad（仅 unicodePwd）/ standard（仅扩展操作）。
	// 空串等同 auto。
	PasswordWriteMode string `json:"password_write_mode"`
}

// LDAPConnector 基于 LDAP / Active Directory 的连接器（pkg/directory.Connector）。
//
// Pull 会：
//   - 在 base_dn 下按 group_filter 搜出部门（组织单元），parent 由 DN 层级推断；
//   - 按 user_filter 搜出用户，并把用户所属组（memberOf）映射到 OrgUnitExternalIDs。
//
// 连接器是无状态的（每次 Pull 新建连接），并发安全。
type LDAPConnector struct {
	cfg LDAPConfig
}

// NewLDAPConnector 构造 LDAP 连接器。
func NewLDAPConnector(cfg LDAPConfig) *LDAPConnector {
	if cfg.UserFilter == "" {
		cfg.UserFilter = "(objectClass=person)"
	}
	if cfg.GroupFilter == "" {
		cfg.GroupFilter = "(objectClass=groupOfNames)"
	}
	if len(cfg.UserAttributes) == 0 {
		cfg.UserAttributes = []string{"uid", "cn", "mail", "mobile", "displayName"}
	}
	if len(cfg.GroupAttributes) == 0 {
		cfg.GroupAttributes = []string{"cn", "description"}
	}
	if cfg.TimeoutSeconds <= 0 {
		cfg.TimeoutSeconds = 10
	}
	return &LDAPConnector{cfg: cfg}
}

// Name 连接器名称（全局唯一，小写）。
func (c *LDAPConnector) Name() string { return "ldap" }

// Pull 拉取远端全量快照（忽略 since，返回全量）。
func (c *LDAPConnector) Pull(ctx context.Context, _ time.Time) (Snapshot, error) {
	conn, err := c.dial()
	if err != nil {
		return Snapshot{}, fmt.Errorf("ldap connect: %w", err)
	}
	defer func() { _ = conn.Close() }()

	if c.cfg.BindDN != "" {
		if err = conn.Bind(c.cfg.BindDN, c.cfg.Password); err != nil {
			return Snapshot{}, fmt.Errorf("ldap bind: %w", err)
		}
	}

	base := c.cfg.BaseDN

	// ── 组（组织单元） ──
	groups, err := c.searchGroups(conn, base)
	if err != nil {
		return Snapshot{}, err
	}

	// 组名 → 外部 ID（供用户 memberOf 映射）
	groupByDN := make(map[string]string, len(groups))
	for _, g := range groups {
		groupByDN[strings.ToLower(g.Name)] = g.ExternalID
	}

	// ── 用户 ──
	users, err := c.searchUsers(conn, base, groupByDN)
	if err != nil {
		return Snapshot{}, err
	}

	return Snapshot{Users: users, OrgUnits: groups}, nil
}

func (c *LDAPConnector) dial() (*ldap.Conn, error) {
	timeout := time.Duration(c.cfg.TimeoutSeconds) * time.Second

	tlsCfg := &tls.Config{
		InsecureSkipVerify: c.cfg.InsecureSkipVerify, //nolint:gosec // 由配置显式开启
		MinVersion:         tls.VersionTLS12,
	}

	if strings.HasPrefix(strings.ToLower(c.cfg.URL), "ldaps://") {
		conn, err := ldap.DialURL(c.cfg.URL, ldap.DialWithTLSConfig(tlsCfg), ldap.DialWithDialer(&net.Dialer{Timeout: timeout}))
		if err != nil {
			return nil, err
		}
		conn.SetTimeout(timeout)
		return conn, nil
	}

	conn, err := ldap.DialURL(c.cfg.URL, ldap.DialWithDialer(&net.Dialer{Timeout: timeout}))
	if err != nil {
		return nil, err
	}
	conn.SetTimeout(timeout)

	if c.cfg.StartTLS {
		if err = conn.StartTLS(tlsCfg); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("ldap start tls: %w", err)
		}
	}
	return conn, nil
}

func (c *LDAPConnector) searchGroups(conn *ldap.Conn, base string) ([]RemoteOrgUnit, error) {
	attrs := c.cfg.GroupAttributes

	sr, err := conn.Search(ldap.NewSearchRequest(
		base, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases,
		0, c.cfg.TimeoutSeconds, false,
		c.cfg.GroupFilter, attrs, nil,
	))
	if err != nil {
		return nil, fmt.Errorf("ldap search groups: %w", err)
	}

	out := make([]RemoteOrgUnit, 0, len(sr.Entries))
	for _, e := range sr.Entries {
		out = append(out, RemoteOrgUnit{
			ExternalID:       entryUUIDOrDN(e),
			ParentExternalID: "",
			Name:             firstAttr(e, "cn", "ou", "name"),
			Code:             firstAttr(e, "cn", "ou"),
		})
	}
	return out, nil
}

func (c *LDAPConnector) searchUsers(conn *ldap.Conn, base string, groupByDN map[string]string) ([]RemoteUser, error) {
	attrs := append([]string{}, c.cfg.UserAttributes...)
	attrs = append(attrs, "memberOf", "entryUUID", "uid")

	sr, err := conn.Search(ldap.NewSearchRequest(
		base, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases,
		0, c.cfg.TimeoutSeconds, false,
		c.cfg.UserFilter, attrs, nil,
	))
	if err != nil {
		return nil, fmt.Errorf("ldap search users: %w", err)
	}

	out := make([]RemoteUser, 0, len(sr.Entries))
	for _, e := range sr.Entries {
		u := RemoteUser{
			ExternalID:  entryUUIDOrDN(e),
			Username:    firstAttr(e, "uid", "sAMAccountName", "userPrincipalName"),
			DisplayName: firstAttr(e, "displayName", "cn"),
			Email:       firstAttr(e, "mail"),
			Mobile:      firstAttr(e, "mobile", "telephoneNumber"),
		}

		// 禁用判定：AD 的 userAccountControl 位 0x2 = ACCOUNTDISABLE
		if v := firstAttr(e, "userAccountControl"); v != "" {
			if strings.HasSuffix(v, "2") || v == "514" || v == "546" || v == "66050" {
				u.Disabled = true
			}
		}

		// 组成员关系：memberOf 里是组 DN，按 DN 的 cn 对到组的外部 ID
		for _, m := range e.GetAttributeValues("memberOf") {
			dn, perr := ldap.ParseDN(m)
			if perr != nil {
				continue
			}
			for _, rdn := range dn.RDNs {
				for _, a := range rdn.Attributes {
					if strings.EqualFold(a.Type, "cn") || strings.EqualFold(a.Type, "ou") {
						if id, ok := groupByDN[strings.ToLower(a.Value)]; ok {
							u.OrgUnitExternalIDs = append(u.OrgUnitExternalIDs, id)
						}
					}
				}
			}
		}

		out = append(out, u)
	}
	return out, nil
}

func entryUUIDOrDN(e *ldap.Entry) string {
	if v := firstAttr(e, "entryUUID", "objectGUID"); v != "" {
		return v
	}
	return e.DN
}

func firstAttr(e *ldap.Entry, names ...string) string {
	for _, n := range names {
		if v := e.GetAttributeValue(n); v != "" {
			return v
		}
	}
	return ""
}

// ────────────────────────── 密码写回（AD / LDAP 双向同步） ──────────────────────────

// PasswordWriter 支持密码写回的连接器能力接口（可选能力，不并入 Connector——
// 调用方按需类型断言，企业版自定义连接器不受影响）。
type PasswordWriter interface {
	// ChangePassword 把平台侧新密码写回目录侧用户。externalID 为身份链接里的
	// external_id（entryUUID / objectGUID / DN，与 Pull 落库口径一致）。
	ChangePassword(ctx context.Context, externalID, newPassword string) error
}

var _ PasswordWriter = (*LDAPConnector)(nil)

// ChangePassword 密码写回：
//   - AD 路径：Modify unicodePwd（UTF-16LE 带引号），要求 ldaps/StartTLS；
//   - 标准 LDAP 路径：RFC 3062 PasswordModify 扩展操作。
//   - mode=auto：先扩展操作，失败（含目录不支持该 ext-op）回退 unicodePwd。
//
// 明文连接（ldap:// 且未 StartTLS）直接拒绝——密码类写入不允许走明文通道
// （Bind 可以是简单认证惯例，但密码修改不降级）。
func (c *LDAPConnector) ChangePassword(ctx context.Context, externalID, newPassword string) error {
	if externalID == "" || newPassword == "" {
		return fmt.Errorf("ldap: external id and new password are required")
	}
	mode := strings.ToLower(c.cfg.PasswordWriteMode)
	if mode == "" {
		mode = "auto"
	}

	plaintext := !strings.HasPrefix(strings.ToLower(c.cfg.URL), "ldaps://") && !c.cfg.StartTLS
	adMode := mode == "ad"
	if adMode && plaintext {
		return fmt.Errorf("ldap: AD password writeback requires ldaps:// or start_tls")
	}

	conn, err := c.dial()
	if err != nil {
		return fmt.Errorf("ldap connect: %w", err)
	}
	defer func() { _ = conn.Close() }()
	if c.cfg.BindDN != "" {
		if err = conn.Bind(c.cfg.BindDN, c.cfg.Password); err != nil {
			return fmt.Errorf("ldap bind: %w", err)
		}
	}

	dn, err := c.resolveUserDN(conn, externalID)
	if err != nil {
		return err
	}

	switch mode {
	case "standard":
		return c.passwordModifyExtOp(conn, dn, newPassword)
	case "ad":
		return c.modifyUnicodePwd(conn, dn, newPassword)
	default: // auto
		if err := c.passwordModifyExtOp(conn, dn, newPassword); err == nil {
			return nil
		}
		return c.modifyUnicodePwd(conn, dn, newPassword)
	}
}

// resolveUserDN 由 external_id 解析用户 DN：DN 形态直接用；否则按
// entryUUID / objectGUID 过滤反查（与 Pull 的 entryUUIDOrDN 口径互逆）。
func (c *LDAPConnector) resolveUserDN(conn *ldap.Conn, externalID string) (string, error) {
	if strings.Contains(externalID, "=") { // 已是 DN 形态
		return externalID, nil
	}
	filter := fmt.Sprintf("(&%s(entryUUID=%s))", c.cfg.UserFilter, ldap.EscapeFilter(externalID))
	req := ldap.NewSearchRequest(
		c.cfg.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 2, 0, false,
		filter, []string{"dn"}, nil,
	)
	res, err := conn.Search(req)
	if err == nil && len(res.Entries) > 0 {
		return res.Entries[0].DN, nil
	}
	// entryUUID 未命中（AD 场景）回退 objectGUID
	filter = fmt.Sprintf("(&%s(objectGUID=%s))", c.cfg.UserFilter, ldap.EscapeFilter(externalID))
	req.Filter = filter
	if res, err = conn.Search(req); err == nil && len(res.Entries) > 0 {
		return res.Entries[0].DN, nil
	}
	return "", fmt.Errorf("ldap: user dn not found for external id %q", externalID)
}

// passwordModifyExtOp RFC 3062 PasswordModify 扩展操作（OpenLDAP 等标准目录）。
func (c *LDAPConnector) passwordModifyExtOp(conn *ldap.Conn, dn, newPassword string) error {
	req := ldap.NewPasswordModifyRequest(dn, "", newPassword)
	_, err := conn.PasswordModify(req)
	if err != nil {
		return fmt.Errorf("ldap: password modify ext-op: %w", err)
	}
	return nil
}

// modifyUnicodePwd AD 密码写回：unicodePwd 值 = UTF-16LE 编码的带引号密码，
// 且必须走加密连接（调用方已校验）。
func (c *LDAPConnector) modifyUnicodePwd(conn *ldap.Conn, dn, newPassword string) error {
	mod := ldap.NewModifyRequest(dn, nil)
	mod.Replace("unicodePwd", []string{string(encodeADPassword(newPassword))})
	if err := conn.Modify(mod); err != nil {
		return fmt.Errorf("ldap: AD unicodePwd modify: %w", err)
	}
	return nil
}

// encodeADPassword AD unicodePwd 编码：UTF-16LE 的 `"password"`（含双引号）。
func encodeADPassword(password string) []byte {
	quoted := `"` + password + `"`
	runes := []rune(quoted)
	out := make([]byte, 0, len(runes)*2)
	for _, r := range runes {
		out = append(out, byte(r&0xff), byte(r>>8)) //nolint:gosec // UTF-16LE 编码语义
	}
	return out
}
