package oidc

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"time"
)

// BuildSelfSignedCertPEM 由 RSA 私钥派生自签名 X.509 证书(SAML IdP 签名用)。
//
// 证书是公开物件(元数据里原样分发),从既有的 OIDC JWT 签名密钥确定性派生即可,
// 不需要单独的存储;生产可用 saml_signing_cert/key_file 指向正规证书覆盖。
func BuildSelfSignedCertPEM(key *rsa.PrivateKey, commonName string, validity time.Duration) (certPEM []byte, cert *x509.Certificate, err error) {
	if key == nil {
		return nil, nil, errors.New("oidc: nil private key")
	}
	if commonName == "" {
		commonName = "go-wind-iam-saml-idp"
	}
	if validity <= 0 {
		validity = 10 * 365 * 24 * time.Hour
	}

	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, nil, fmt.Errorf("oidc: serial: %w", err)
	}

	tpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: commonName, Organization: []string{"GoWind IAM"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(validity),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, fmt.Errorf("oidc: create certificate: %w", err)
	}
	cert, err = x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, fmt.Errorf("oidc: parse certificate: %w", err)
	}

	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return certPEM, cert, nil
}
