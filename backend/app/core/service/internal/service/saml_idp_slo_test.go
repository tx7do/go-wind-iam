package service

import (
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/tx7do/kratos-bootstrap/bootstrap"

	oidcLib "go-wind-iam/pkg/oidc"
)

// TestSamlIdpService_SloUrl SLO 端点声明：URL 与 newIdP 的 LogoutURL 一致。
func TestSamlIdpService_SloUrl(t *testing.T) {
	bctx := bootstrap.NewContextWithParam(t.Context(), nil, nil, nil)
	svc, err := NewSamlIdpService(bctx.NewLoggerHelper("test"), &OidcService{}, nil, "https://auth.example.com", []byte(oidcLib.DevSigningKeyPEM), nil)
	require.NoError(t, err)
	require.Equal(t, "https://auth.example.com/saml/v2/slo", svc.SLOURL())

	idp := svc.NewIdPHandler()
	require.Equal(t, "https://auth.example.com/saml/v2/slo", idp.LogoutURL.String())
}

// TestSamlIdpService_IdpInitiatedGuard 未带 RelayState 的 unsolicited 请求 400。
func TestSamlIdpService_IdpInitiatedGuard(t *testing.T) {
	bctx := bootstrap.NewContextWithParam(t.Context(), nil, nil, nil)
	svc, err := NewSamlIdpService(bctx.NewLoggerHelper("test"), &OidcService{}, nil, "https://auth.example.com", []byte(oidcLib.DevSigningKeyPEM), nil)
	require.NoError(t, err)

	req := httptest.NewRequest("GET", "/saml/v2/sso", nil)
	rec := httptest.NewRecorder()
	svc.ServeSsoOrIdpInitiated(rec, req)
	require.Equal(t, 400, rec.Code, "无 SAMLRequest 无 RelayState 必须拒绝")
}

// TestSamlParticipantsKey 参与方 key 形状稳定。
func TestSamlParticipantsKey(t *testing.T) {
	require.Equal(t, "gw:iam:saml:participants:sess-1", samlParticipantsKey("sess-1"))
}
