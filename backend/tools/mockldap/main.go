// Command mockldap 是给 LDAP 目录同步 E2E 用的最小 LDAP 服务端。
//
// 监听 :1389，bind 一律成功（不校验密码），search 返回固定的组与用户。
package main

import (
	"log"
	"strings"

	ldap "github.com/vjeantet/ldapserver"
	msg "github.com/vjeantet/goldap/message"
)

func main() {
	ldap.Logger = log.New(log.Writer(), "[mockldap] ", log.LstdFlags)

	server := ldap.NewServer()
	routes := ldap.NewRouteMux()

	routes.Bind(func(w ldap.ResponseWriter, m *ldap.Message) {
		w.Write(ldap.NewBindResponse(ldap.LDAPResultSuccess))
	})

	routes.Search(func(w ldap.ResponseWriter, m *ldap.Message) {
		r := m.GetSearchRequest()
		base := strings.ToLower(string(r.BaseObject()))

		// 从 filter 的等值匹配断言值判断搜的是组还是人
		// （mock 的 filter 都是 (objectClass=xxx) 形态）
		assertion := ""
		if eq, ok := r.Filter().(msg.FilterEqualityMatch); ok {
			assertion = strings.ToLower(string(eq.AssertionValue()))
		}
		log.Printf("search base=%s assertion=%s", base, assertion)

		isGroup := strings.Contains(assertion, "group")
		isUser := strings.Contains(assertion, "person")

		if isGroup {
			groups := [][2]string{
				{"cn=Engineering,ou=groups,dc=example,dc=com", "Engineering"},
				{"cn=Sales,ou=groups,dc=example,dc=com", "Sales"},
			}
			for _, g := range groups {
				e := ldap.NewSearchResultEntry(g[0])
				e.AddAttribute("objectClass", "groupOfNames", "top")
				e.AddAttribute("cn", msg.AttributeValue(g[1]))
				w.Write(e)
			}
		}

		if isUser {
			users := []struct {
				dn, uid, cn, mail, mobile, memberOf string
			}{
				{"uid=ldapalice,ou=people,dc=example,dc=com", "ldapalice", "Alice LDAP", "ldapalice@example.com", "13800000001", "cn=Engineering,ou=groups,dc=example,dc=com"},
				{"uid=ldapbob,ou=people,dc=example,dc=com", "ldapbob", "Bob LDAP", "ldapbob@example.com", "13800000002", "cn=Sales,ou=groups,dc=example,dc=com"},
			}
			for _, u := range users {
				e := ldap.NewSearchResultEntry(u.dn)
				e.AddAttribute("objectClass", "person", "inetOrgPerson", "top")
				e.AddAttribute("uid", msg.AttributeValue(u.uid))
				e.AddAttribute("cn", msg.AttributeValue(u.cn))
				e.AddAttribute("mail", msg.AttributeValue(u.mail))
				e.AddAttribute("mobile", msg.AttributeValue(u.mobile))
				e.AddAttribute("displayName", msg.AttributeValue(u.cn))
				e.AddAttribute("memberOf", msg.AttributeValue(u.memberOf))
				e.AddAttribute("entryUUID", msg.AttributeValue("uuid-"+u.uid))
				w.Write(e)
			}
		}

		w.Write(ldap.NewSearchResultDoneResponse(ldap.LDAPResultSuccess))
	})

	server.Handle(routes)

	go func() {
		log.Println("listening on 127.0.0.1:1389")
		log.Fatal(server.ListenAndServe("127.0.0.1:1389"))
	}()

	select {}
}
