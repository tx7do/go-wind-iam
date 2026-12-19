package oidc

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// testCertPEM 生成一张自签测试证书，返回 DER 与 PEM。
func testCertPEM(t *testing.T) (der []byte, pemStr string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "client.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err = x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	require.NoError(t, err)
	pemStr = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	return der, pemStr
}

func TestCertThumbprint(t *testing.T) {
	der, pemStr := testCertPEM(t)
	tp := CertThumbprint(der)
	require.Len(t, tp, 43)
	require.Equal(t, tp, thumbprintFromPEMOrDER(pemStr))
	require.True(t, isBase64URLSHA256(tp))
}

func TestClientCertThumbprintFromHeaders_XFCC(t *testing.T) {
	der, pemStr := testCertPEM(t)
	want := CertThumbprint(der)

	// XFCC 含 Cert（引号内转义换行）
	xfcc := `By=spiffe://example.com/ns/default/sa/proxy;Hash=abc;Subject="CN=client";Cert="` +
		escapePEM(pemStr) + `"`
	headers := map[string]string{HeaderForwardedClientCert: xfcc}
	got, err := ClientCertThumbprintFromHeaders(func(k string) string { return headers[k] })
	require.NoError(t, err)
	require.Equal(t, want, got)
}

func TestClientCertThumbprintFromHeaders_Plain(t *testing.T) {
	der, pemStr := testCertPEM(t)
	want := CertThumbprint(der)

	for name, headers := range map[string]map[string]string{
		"pem":     {HeaderClientCert: pemStr},
		"b64der":  {HeaderClientCertDer: base64.StdEncoding.EncodeToString(der)},
		"ssl-tab": {HeaderSSLClientCert: "\t" + pemStr},
	} {
		got, err := ClientCertThumbprintFromHeaders(func(k string) string { return headers[k] })
		require.NoError(t, err, name)
		require.Equal(t, want, got, name)
	}
}

func TestClientCertThumbprintFromHeaders_NoCert(t *testing.T) {
	_, err := ClientCertThumbprintFromHeaders(func(string) string { return "" })
	require.ErrorIs(t, err, ErrNoClientCert)

	_, err = ClientCertThumbprintFromHeaders(func(string) string { return "not-a-cert" })
	require.ErrorIs(t, err, ErrNoClientCert)
}

func TestVerifyCertThumbprint(t *testing.T) {
	require.True(t, VerifyCertThumbprint("a", "a"))
	require.False(t, VerifyCertThumbprint("a", "b"))
	require.False(t, VerifyCertThumbprint("", "a"))
	require.False(t, VerifyCertThumbprint("a", ""))
}

func escapePEM(s string) string {
	out := ""
	for _, r := range s {
		if r == '\n' {
			out += `\n`
		} else {
			out += string(r)
		}
	}
	return out
}
