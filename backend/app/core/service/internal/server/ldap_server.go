package server

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/go-kratos/kratos/v2/log"
	nldap "github.com/nmcclain/ldap"

	"go-wind-iam/pkg/metrics"
)

// ═══════════════════════ LDAP 服务端（存量系统目录接入） ═══════════════════════
//
// 只做只读目录面（glauth 同款 nmcclain/ldap 服务端库）：
//   - Bind：Simple 认证——DN 支持 uid=<username>,ou=users,<base_dn> 形态或裸
//     用户名；密码走本地用户凭据校验（与 RADIUS 同一 verifier 接缝）；
//     匿名 bind（空 DN + 空密码）放行（供目录浏览，仅返回公开属性）。
//   - Search：返回用户条目（uid/cn/mail/objectClass），按 filter 的等值
//     uid/mail/cn 匹配；base_dn 不在配置根下即拒绝（NoSuchObject）。
//
// 老设备/老应用只会 LDAP bind 的存量系统由此接入（对位 authentik 的
// LDAP outpost）。写操作（Add/Modify/Delete）一律拒绝——目录事实源仍在
// AD / 本平台，不开放反写（写回走改密 writeback_password 专项）。
// 指标：metrics.LoginAttempts{method="ldap", result=accept|reject}。

// LdapUser 目录条目数据源（wiring 注入：平台用户清单的 LDAP 视图）。
type LdapUser struct {
	Username    string
	DisplayName string
	Email       string
}

// LdapVerifier 凭据校验接缝（同 RadiusVerifier 形状；单测可换桩）。
type LdapVerifier func(ctx context.Context, username, password string) error

// LdapServer 轻量 LDAP 监听器。
type LdapServer struct {
	log    *log.Helper
	listen string
	baseDN string
	// bound 标识已通过认证的 DN（Search 权限面 MVP 不区分匿名/已绑定的敏感属性，
	// 均只返回公开属性；字段保留给企业版扩展）。
	verifier LdapVerifier
	users    func() []LdapUser
}

func NewLdapServer(log *log.Helper, listen, baseDN string, verifier LdapVerifier, users func() []LdapUser) *LdapServer {
	return &LdapServer{log: log, listen: listen, baseDN: baseDN, verifier: verifier, users: users}
}

// Start 阻塞监听（wiring goroutine 拉起；ctx 取消时关闭退出）。
func (s *LdapServer) Start(ctx context.Context) error {
	if s == nil || s.listen == "" || s.baseDN == "" || s.verifier == nil || s.users == nil {
		return nil
	}
	srv := nldap.NewServer()
	srv.BindFunc(s.baseDN, s)
	srv.SearchFunc(s.baseDN, s)
	srv.CloseFunc(s.baseDN, s)

	ln, err := net.Listen("tcp", s.listen)
	if err != nil {
		return err
	}
	if s.log != nil {
		s.log.Infof("ldap server listening on %s (tcp), base_dn=%s", s.listen, s.baseDN)
	}
	errCh := make(chan error, 1)
	go func() { errCh <- srv.Serve(ln) }()
	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		// 关闭 listener：Accept 退出（库无 graceful shutdown，连接级随进程终止）
		return ln.Close()
	}
}

// ldapUserName 从 bind DN 提取用户名：uid=<name>,... 形态取 RDN；裸用户名直用。
func ldapUserName(bindDN, baseDN string) string {
	dn := strings.TrimSpace(bindDN)
	if dn == "" {
		return ""
	}
	lower := strings.ToLower(dn)
	if strings.HasPrefix(lower, "uid=") {
		if idx := strings.Index(dn, ","); idx > 0 {
			dn = dn[:idx]
		}
		return strings.TrimSpace(dn[4:])
	}
	// 裸用户名（不含 = 且不是本服务 base_dn 形态）直用
	if !strings.Contains(dn, "=") {
		return dn
	}
	_ = baseDN
	return ""
}

// Bind 实现 nldap.Binder。
func (s *LdapServer) Bind(bindDN, bindSimplePw string, _ net.Conn) (nldap.LDAPResultCode, error) {
	username := sanitizeRadiusUser(ldapUserName(bindDN, s.baseDN))
	if username == "" && bindSimplePw == "" {
		return nldap.LDAPResultSuccess, nil // 匿名 bind 放行
	}
	if username == "" || bindSimplePw == "" {
		metrics.LoginAttempts.Inc("ldap", "reject")
		return nldap.LDAPResultInvalidCredentials, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := s.verifier(ctx, username, bindSimplePw); err != nil {
		if s.log != nil {
			s.log.Warnf("ldap bind reject: user=%s err=%v", username, err)
		}
		metrics.LoginAttempts.Inc("ldap", "reject")
		return nldap.LDAPResultInvalidCredentials, nil
	}
	metrics.LoginAttempts.Inc("ldap", "accept")
	return nldap.LDAPResultSuccess, nil
}

// ldapUserDN 用户条目 DN。
func (s *LdapServer) ldapUserDN(username string) string {
	return fmt.Sprintf("uid=%s,ou=users,%s", username, s.baseDN)
}

// ldapFilterMatches 简易等值过滤：filter 只解析 (attr=value) 单条件与
// &(..)(..) 顶层与——MVP 目录浏览足够；复杂 filter 一律放行（fail-open，
// 访问面仅公开属性）。
func ldapFilterMatches(filter string, username, displayName, email string) bool {
	f := strings.TrimSpace(filter)
	if f == "" || f == "(objectClass=*)" {
		return true
	}
	or := strings.HasPrefix(f, "(|")
	conds := splitTopLevelConds(f)
	matched := make([]bool, 0, len(conds))
	for _, c := range conds {
		cc := strings.TrimSpace(c)
		cc = strings.TrimPrefix(cc, "(")
		cc = strings.TrimSuffix(cc, ")")
		eq := strings.Index(cc, "=")
		if eq <= 0 {
			continue
		}
		attr := strings.ToLower(strings.TrimSpace(cc[:eq]))
		val := strings.TrimSpace(cc[eq+1:])
		switch attr {
		case "uid", "cn", "mail":
			cur := map[string]string{"uid": username, "cn": displayName, "mail": email}[attr]
			matched = append(matched, strings.EqualFold(cur, val))
		case "objectclass":
			matched = append(matched, val == "*" || strings.EqualFold(val, "person") || strings.EqualFold(val, "inetorgperson"))
		default:
			matched = append(matched, true) // 未知属性不卡（访问面仅公开属性）
		}
	}
	if len(matched) == 0 {
		return true
	}
	if or {
		for _, m := range matched {
			if m {
				return true
			}
		}
		return false
	}
	for _, m := range matched {
		if !m {
			return false
		}
	}
	return true
}

// splitTopLevelConds 拆 (a=x)(b=y) → ["(a=x)","(b=y)"]；&( … ) 包裹时剥壳。
func splitTopLevelConds(filter string) []string {
	f := strings.TrimSpace(filter)
	// 剥最外层包裹括号（深度在末尾才归零才视为包裹）
	if strings.HasPrefix(f, "(") && strings.HasSuffix(f, ")") {
		depth := 0
		enclosed := true
		for i, ch := range f {
			if ch == '(' {
				depth++
			} else if ch == ')' {
				depth--
				if depth == 0 && i != len(f)-1 {
					enclosed = false
					break
				}
			}
		}
		if enclosed && depth == 0 {
			f = f[1 : len(f)-1]
		}
	}
	if strings.HasPrefix(f, "&(") || strings.HasPrefix(f, "|(") {
		f = strings.TrimPrefix(strings.TrimPrefix(f, "&"), "|")
	}
	var out []string
	depth := 0
	start := -1
	for i, ch := range f {
		switch ch {
		case '(':
			if depth == 0 {
				start = i
			}
			depth++
		case ')':
			depth--
			if depth == 0 && start >= 0 {
				out = append(out, f[start:i+1])
				start = -1
			}
		}
	}
	if len(out) == 0 && f != "" {
		out = append(out, f)
	}
	return out
}

// Search 实现 nldap.Searcher。
func (s *LdapServer) Search(boundDN string, req nldap.SearchRequest, _ net.Conn) (nldap.ServerSearchResult, error) {
	base := strings.ToLower(strings.TrimSpace(req.BaseDN))
	root := strings.ToLower(strings.TrimSpace(s.baseDN))
	if base != "" && base != root && !strings.HasSuffix(base, ","+root) {
		return nldap.ServerSearchResult{Entries: []*nldap.Entry{}, Referrals: []string{}, Controls: []nldap.Control{}, ResultCode: nldap.LDAPResultNoSuchObject}, nil
	}

	entries := make([]*nldap.Entry, 0)
	for _, u := range s.users() {
		if u.Username == "" {
			continue
		}
		if !ldapFilterMatches(req.Filter, u.Username, u.DisplayName, u.Email) {
			continue
		}
		attrs := []*nldap.EntryAttribute{
			{Name: "uid", Values: []string{u.Username}},
			{Name: "cn", Values: []string{u.DisplayName}},
			{Name: "objectClass", Values: []string{"person", "inetOrgPerson"}},
		}
		if u.Email != "" {
			attrs = append(attrs, &nldap.EntryAttribute{Name: "mail", Values: []string{u.Email}})
		}
		entries = append(entries, &nldap.Entry{DN: s.ldapUserDN(u.Username), Attributes: attrs})
	}
	return nldap.ServerSearchResult{Entries: entries, Referrals: []string{}, Controls: []nldap.Control{}, ResultCode: nldap.LDAPResultSuccess}, nil
}

// Close 实现 nldap.Closer（连接级钩子，无操作）。
func (s *LdapServer) Close(_ string, _ net.Conn) error { return nil }
