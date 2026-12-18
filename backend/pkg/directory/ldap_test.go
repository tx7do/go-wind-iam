package directory

import "testing"

func TestLDAPConnector_Name(t *testing.T) {
	c := NewLDAPConnector(LDAPConfig{URL: "ldap://127.0.0.1:389"})
	if c.Name() != "ldap" {
		t.Errorf("Name() = %q, want ldap", c.Name())
	}
}

func TestLDAPConnector_Defaults(t *testing.T) {
	c := NewLDAPConnector(LDAPConfig{URL: "ldap://127.0.0.1:389"})

	if c.cfg.UserFilter != "(objectClass=person)" {
		t.Errorf("UserFilter = %q", c.cfg.UserFilter)
	}
	if c.cfg.GroupFilter != "(objectClass=groupOfNames)" {
		t.Errorf("GroupFilter = %q", c.cfg.GroupFilter)
	}
	if len(c.cfg.UserAttributes) == 0 {
		t.Error("UserAttributes should have defaults")
	}
	if len(c.cfg.GroupAttributes) == 0 {
		t.Error("GroupAttributes should have defaults")
	}
	if c.cfg.TimeoutSeconds != 10 {
		t.Errorf("TimeoutSeconds = %d, want 10", c.cfg.TimeoutSeconds)
	}
}

func TestRegistry(t *testing.T) {
	// 注册表是全局单例：用唯一名字避免互相干扰
	c := NewLDAPConnector(LDAPConfig{URL: "ldap://127.0.0.1:389"})
	SetConnector(c)
	defer SetConnector(nil)

	if got := GetConnector("ldap"); got == nil {
		t.Fatal("GetConnector(ldap) = nil")
	}

	names := Names()
	found := false
	for _, n := range names {
		if n == "ldap" {
			found = true
		}
	}
	if !found {
		t.Errorf("Names() = %v, want to contain ldap", names)
	}

	if got := GetConnector("no-such-connector"); got != nil {
		t.Errorf("GetConnector(no-such) = %v, want nil", got)
	}
}
