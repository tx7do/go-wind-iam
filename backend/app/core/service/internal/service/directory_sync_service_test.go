package service

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	identityV1 "go-wind-iam/api/gen/go/identity/service/v1"
	"go-wind-iam/pkg/directory"
)

// TestResolveDirectoryConnector_LDAP 未指定 connector 名时按 LDAP 配置构造内置连接器。
func TestResolveDirectoryConnector_LDAP(t *testing.T) {
	conn, err := resolveDirectoryConnector(`{"url":"ldap://127.0.0.1:1389","bind_dn":"cn=svc,dc=example,dc=com","base_dn":"dc=example,dc=com"}`)
	require.NoError(t, err)
	require.NotNil(t, conn)
	require.Equal(t, "ldap", conn.Name())
}

// TestResolveDirectoryConnector_ByName 指定 connector 名且已注册时用注册实例。
func TestResolveDirectoryConnector_ByName(t *testing.T) {
	directory.Register(&fakeConnector{name: "fake-dir"})
	defer directory.SetConnector(nil)

	conn, err := resolveDirectoryConnector(`{"connector":"fake-dir","url":"ldap://x"}`)
	require.NoError(t, err)
	require.Equal(t, "fake-dir", conn.Name())
}

// TestResolveDirectoryConnector_BaseDNDerived 缺省 base_dn 时从 URL 主机名派生。
func TestResolveDirectoryConnector_BaseDNDerived(t *testing.T) {
	require.Equal(t, "dc=dc,dc=example,dc=com", deriveBaseDNFromURL("ldap://dc.example.com:389"))
	require.Equal(t, "dc=example,dc=org", deriveBaseDNFromURL("ldaps://example.org"))
	require.Equal(t, "", deriveBaseDNFromURL("ldap://localhost"))
}

// TestResolveDirectoryConnector_Invalid 非法 JSON 或缺少 url 报 400。
func TestResolveDirectoryConnector_Invalid(t *testing.T) {
	_, err := resolveDirectoryConnector(`not-json`)
	require.True(t, identityV1.IsBadRequest(err))

	_, err = resolveDirectoryConnector(`{"bind_dn":"cn=svc"}`)
	require.True(t, identityV1.IsBadRequest(err))
}

type fakeConnector struct{ name string }

func (f *fakeConnector) Name() string { return f.name }

func (f *fakeConnector) Pull(_ context.Context, _ time.Time) (directory.Snapshot, error) {
	return directory.Snapshot{}, nil
}
