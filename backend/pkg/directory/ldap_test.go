package directory

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/require"
)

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

// stubConnector 测试用连接器（可注入 Pull 行为）。
type stubConnector struct {
	name string
	err  error
}

func (c *stubConnector) Name() string { return c.name }
func (c *stubConnector) Pull(context.Context, time.Time) (Snapshot, error) {
	if c.err != nil {
		return Snapshot{}, c.err
	}
	return Snapshot{Users: []RemoteUser{{Username: "u1"}}, OrgUnits: []RemoteOrgUnit{{Name: "ou1"}}}, nil
}

// TestConnectorRegistry 注册/替换/注销与清单排序（0% 缺口补齐）。
func TestConnectorRegistry(t *testing.T) {
	SetConnector(&stubConnector{name: "ldap"})
	SetConnector(&stubConnector{name: "ad"})
	require.True(t, Registered("ldap"))
	require.True(t, Registered("ad"))
	require.Equal(t, []string{"ad", "ldap"}, Names())

	// 覆盖注册
	SetConnector(&stubConnector{name: "ldap", err: errors.New("down")})
	conn := GetConnector("ldap")
	require.NotNil(t, conn)
	_, err := conn.Pull(context.Background(), time.Time{})
	require.Error(t, err, "替换后的实例生效")

	// nil / 空名不注册
	SetConnector(nil)
	SetConnector(&stubConnector{name: ""})
	require.True(t, Registered("ldap"))

	// 未知名称
	require.False(t, Registered("feishu"))
	require.Nil(t, GetConnector("feishu"))
}

// TestEntryUUIDOrDN 外部 ID 提取：entryUUID 优先 → objectGUID 兜底 → DN 兜底。
func TestEntryUUIDOrDN(t *testing.T) {
	withUUID := ldap.NewEntry("dn-1", map[string][]string{"entryUUID": {"uuid-9"}})
	require.Equal(t, "uuid-9", entryUUIDOrDN(withUUID))

	withGUID := ldap.NewEntry("dn-2", map[string][]string{"objectGUID": {"guid-7"}})
	require.Equal(t, "guid-7", entryUUIDOrDN(withGUID))

	onlyDN := ldap.NewEntry("dn-3", nil)
	require.Equal(t, "dn-3", entryUUIDOrDN(onlyDN), "无属性时回退 DN")
}

// TestLDAPConnector_DialFail 连不上 LDAP 时 Pull 报错且错误带上下文。
func TestLDAPConnector_DialFail(t *testing.T) {
	conn := NewLDAPConnector(LDAPConfig{
		URL: "ldap://127.0.0.1:1", // 不可达端口
		BaseDN: "dc=x", TimeoutSeconds: 1,
	})
	_, err := conn.Pull(context.Background(), time.Time{})
	require.Error(t, err)
	require.Contains(t, err.Error(), "ldap connect")
}

// TestEncodeADPassword AD unicodePwd 编码：UTF-16LE 的带引号密码。
func TestEncodeADPassword(t *testing.T) {
	got := encodeADPassword("Abc")
	// "Abc" = 0x22 'A' 'b' 'c' 0x22 → UTF-16LE 字节序列
	want := []byte{0x22, 0x00, 'A', 0x00, 'b', 0x00, 'c', 0x00, 0x22, 0x00}
	require.Equal(t, want, got)
}

// TestLDAPConfig_WritebackFields 写回配置解析：默认关、显式开 + 模式缺省 auto。
func TestLDAPConfig_WritebackFields(t *testing.T) {
	var off LDAPConfig
	require.NoError(t, json.Unmarshal([]byte(`{"url":"ldaps://dc:636"}`), &off))
	require.False(t, off.WritebackPassword)

	var on LDAPConfig
	require.NoError(t, json.Unmarshal([]byte(
		`{"url":"ldaps://dc:636","writeback_password":true,"password_write_mode":"ad"}`), &on))
	require.True(t, on.WritebackPassword)
	require.Equal(t, "ad", on.PasswordWriteMode)
}

// TestChangePassword_Guards 明文通道 AD 模式拒绝 / 缺参拒绝（不发起网络连接）。
func TestChangePassword_Guards(t *testing.T) {
	c := NewLDAPConnector(LDAPConfig{
		URL: "ldap://dc.example.com", WritebackPassword: true, PasswordWriteMode: "ad",
	})
	require.Error(t, c.ChangePassword(t.Context(), "cn=x,dc=example,dc=com", "NewPwd"), "明文通道 + AD 模式必须拒绝")
	require.Error(t, c.ChangePassword(t.Context(), "", "NewPwd"), "缺 externalID 拒绝")
	require.Error(t, c.ChangePassword(t.Context(), "cn=x", ""), "缺新密码拒绝")
}
