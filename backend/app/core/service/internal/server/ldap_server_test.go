package server

import (
	"context"
	"errors"
	"testing"

	nldap "github.com/nmcclain/ldap"
	"github.com/stretchr/testify/require"

	"go-wind-iam/pkg/metrics"
)

func testLdapServer(verifier LdapVerifier, users []LdapUser) *LdapServer {
	return NewLdapServer(nil, ":0", "dc=example,dc=com", verifier, func() []LdapUser { return users })
}

// TestLdapUserName DN 解析：uid= 形态取 RDN；裸用户名直用；DN 形态非 uid 返回空。
func TestLdapUserName(t *testing.T) {
	require.Equal(t, "alice", ldapUserName("uid=alice,ou=users,dc=example,dc=com", "dc=example,dc=com"))
	require.Equal(t, "alice", ldapUserName("uid=  alice,ou=users,dc=example,dc=com", "dc=example,dc=com"))
	require.Equal(t, "alice", ldapUserName("alice", "dc=example,dc=com"))
	require.Equal(t, "", ldapUserName("cn=alice,dc=example,dc=com", "dc=example,dc=com"), "非 uid DN 不取名")
	require.Equal(t, "", ldapUserName("", "dc=example,dc=com"))
}

// TestLdapServer_Bind 匿名放行 / 凭据校验 / 拒绝。
func TestLdapServer_Bind(t *testing.T) {
	verifier := func(_ context.Context, u, p string) error {
		if u == "alice" && p == "good" {
			return nil
		}
		return errors.New("bad credential")
	}
	s := testLdapServer(verifier, nil)

	code, err := s.Bind("", "", nil)
	require.NoError(t, err)
	require.EqualValues(t, nldap.LDAPResultSuccess, code, "匿名 bind 放行")

	code, err = s.Bind("uid=alice,ou=users,dc=example,dc=com", "good", nil)
	require.NoError(t, err)
	require.EqualValues(t, nldap.LDAPResultSuccess, code)

	code, _ = s.Bind("alice", "wrong", nil)
	require.EqualValues(t, nldap.LDAPResultInvalidCredentials, code)

	code, _ = s.Bind("uid=ghost,ou=users,dc=example,dc=com", "x", nil)
	require.EqualValues(t, nldap.LDAPResultInvalidCredentials, code)

	// 指标埋点回归：Bind accept/reject 须记入 metrics.LoginAttempts
	rendered := metrics.RenderText()
	require.Contains(t, rendered, `method="ldap",result="accept"`)
	require.Contains(t, rendered, `method="ldap",result="reject"`)
}

// TestLdapServer_Search 条目返回、filter 等值匹配、越权 base_dn 拒绝。
func TestLdapServer_Search(t *testing.T) {
	users := []LdapUser{
		{Username: "alice", DisplayName: "Alice", Email: "alice@example.com"},
		{Username: "bob", DisplayName: "Bob"},
	}
	s := testLdapServer(func(_ context.Context, _, _ string) error { return nil }, users)

	// 全量
	res, err := s.Search("", nldap.SearchRequest{BaseDN: "dc=example,dc=com"}, nil)
	require.NoError(t, err)
	require.EqualValues(t, nldap.LDAPResultSuccess, res.ResultCode)
	require.Len(t, res.Entries, 2)

	// uid 等值过滤
	res, _ = s.Search("", nldap.SearchRequest{BaseDN: "dc=example,dc=com", Filter: "(uid=alice)"}, nil)
	require.Len(t, res.Entries, 1)
	require.Equal(t, "uid=alice,ou=users,dc=example,dc=com", res.Entries[0].DN)
	require.Equal(t, []string{"alice@example.com"}, res.Entries[0].GetAttributeValues("mail"))

	// mail 等值
	res, _ = s.Search("", nldap.SearchRequest{BaseDN: "dc=example,dc=com", Filter: "(mail=ALICE@example.com)"}, nil)
	require.Len(t, res.Entries, 1, "mail 等值不区分大小写")

	// 非 & 顶层与的复杂 filter：fail-open 全量
	res, _ = s.Search("", nldap.SearchRequest{BaseDN: "dc=example,dc=com", Filter: "(|(uid=alice)(uid=bob))"}, nil)
	require.Len(t, res.Entries, 2)

	// 复合过滤含 (objectClass=*) 通配：不得把 alice 过滤掉
	res, _ = s.Search("", nldap.SearchRequest{BaseDN: "dc=example,dc=com", Filter: "(&(objectClass=*)(uid=alice))"}, nil)
	require.Len(t, res.Entries, 1)
	require.Equal(t, "uid=alice,ou=users,dc=example,dc=com", res.Entries[0].DN)

	// 子树 base_dn 允许
	res, _ = s.Search("", nldap.SearchRequest{BaseDN: "ou=users,dc=example,dc=com"}, nil)
	require.EqualValues(t, nldap.LDAPResultSuccess, res.ResultCode)
	require.Len(t, res.Entries, 2)

	// base_dn 边界越权：无逗号分隔的伪后缀必须拒绝
	res, _ = s.Search("", nldap.SearchRequest{BaseDN: "xdc=example,dc=com"}, nil)
	require.EqualValues(t, nldap.LDAPResultNoSuchObject, res.ResultCode)

	// base_dn 越权
	res, _ = s.Search("", nldap.SearchRequest{BaseDN: "dc=other,dc=com"}, nil)
	require.EqualValues(t, nldap.LDAPResultNoSuchObject, res.ResultCode)
}

// TestSplitTopLevelConds 顶层条件拆分。
func TestSplitTopLevelConds(t *testing.T) {
	require.Equal(t, []string{"uid=a"}, splitTopLevelConds("(uid=a)"), "外层括号被剥离（ldapFilterMatches 自行 trim）")
	got := splitTopLevelConds("(&(uid=a)(mail=b))")
	require.Len(t, got, 2)
	require.Equal(t, "(uid=a)", got[0])
	require.Equal(t, "(mail=b)", got[1])
	require.Empty(t, splitTopLevelConds(""))
}

// TestLdapServer_BootGuards 未配置不启动、ctx 取消即关 listener。
func TestLdapServer_BootGuards(t *testing.T) {
	var nilSrv *LdapServer
	require.NoError(t, nilSrv.Start(t.Context()))
	require.NoError(t, NewLdapServer(nil, "", "", nil, nil).Start(t.Context()))

	s := testLdapServer(func(_ context.Context, _, _ string) error { return nil },
		[]LdapUser{{Username: "x"}})
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	require.NotPanics(t, func() { _ = s.Start(ctx) })
}
