// Command mocksamlidp 本地测试用 SAML 2.0 IdP。
//
// 启动后在 http://localhost:18112/metadata 提供 IdP metadata，
// /sso 接受 AuthnRequest 并回跳带签名断言的 SAMLResponse 表单。
// 仅用于 E2E 验证联邦登录，不用于生产。
package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/xml"
	"fmt"
	"log"
	"math/big"
	"net/http"
	"net/url"
	"time"

	"github.com/crewjam/saml"
)

type staticSP struct{}

func (staticSP) GetServiceProvider(_ *http.Request, _ string) (*saml.EntityDescriptor, error) {
	return &saml.EntityDescriptor{
		EntityID: "http://localhost:5600/admin/v1/federation/callback/saml",
		SPSSODescriptors: []saml.SPSSODescriptor{{
			SSODescriptor: saml.SSODescriptor{
				RoleDescriptor: saml.RoleDescriptor{
					ProtocolSupportEnumeration: "urn:oasis:names:tc:SAML:2.0:protocol",
				},
			},
			AssertionConsumerServices: []saml.IndexedEndpoint{{
				Binding:  "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST",
				Location: "http://localhost:5600/admin/v1/federation/callback/mock-saml",
				Index:    1,
			}},
		}},
	}, nil
}

type staticSession struct{}

func (staticSession) GetSession(_ http.ResponseWriter, _ *http.Request, _ *saml.IdpAuthnRequest) *saml.Session {
	now := time.Now()
	return &saml.Session{
		ID:           fmt.Sprintf("_session%d", now.UnixNano()),
		CreateTime:   now,
		ExpireTime:   now.Add(time.Hour),
		Index:        fmt.Sprintf("_index%d", now.UnixNano()),
		NameID:       "samluser@example.com",
		NameIDFormat: "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
		UserName:     "samluser",
		UserEmail:    "samluser@example.com",
		Groups:       []string{"users"},
	}
}

type attrMaker struct{}

func (attrMaker) MakeAssertion(req *saml.IdpAuthnRequest, session *saml.Session) error {
	now := time.Now()
	assertion := &saml.Assertion{
		ID:           fmt.Sprintf("_assert%d", now.UnixNano()),
		IssueInstant: now,
		Version:      "2.0",
		Issuer:       saml.Issuer{Format: "urn:oasis:names:tc:SAML:2.0:nameid-format:entity", Value: req.IDP.MetadataURL.String()},
		Subject: &saml.Subject{
			NameID: &saml.NameID{Format: session.NameIDFormat, Value: session.NameID},
		},
		Conditions: &saml.Conditions{
			NotBefore:    now.Add(-5 * time.Minute),
			NotOnOrAfter: now.Add(5 * time.Minute),
			AudienceRestrictions: []saml.AudienceRestriction{{
				Audience: saml.Audience{Value: "http://localhost:18112/metadata"},
			}},
		},
		AuthnStatements: []saml.AuthnStatement{{
			AuthnInstant: now,
			SessionIndex: session.Index,
			AuthnContext: saml.AuthnContext{
				AuthnContextClassRef: &saml.AuthnContextClassRef{Value: "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"},
			},
		}},
		AttributeStatements: []saml.AttributeStatement{{
			Attributes: []saml.Attribute{
				{Name: "email", Values: []saml.AttributeValue{{Type: "xs:string", Value: session.UserEmail}}},
				{Name: "displayName", Values: []saml.AttributeValue{{Type: "xs:string", Value: "SAML User"}}},
				{Name: "username", Values: []saml.AttributeValue{{Type: "xs:string", Value: session.UserName}}},
			},
		}},
	}
	if req.Request.ID != "" {
		assertion.Subject.SubjectConfirmations = []saml.SubjectConfirmation{{
			Method: "urn:oasis:names:tc:SAML:2.0:cm:bearer",
			SubjectConfirmationData: &saml.SubjectConfirmationData{
				InResponseTo: req.Request.ID,
				NotOnOrAfter: now.Add(5 * time.Minute),
				Recipient:    req.ACSEndpoint.Location,
			},
		}}
	}
	req.Assertion = assertion
	return nil
}

func main() {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "mock-saml-idp"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
	}
	certDER, _ := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	cert, _ := x509.ParseCertificate(certDER)

	mdURL, _ := url.Parse("http://localhost:18112/metadata")
	ssoURL, _ := url.Parse("http://localhost:18112/sso")

	idp := &saml.IdentityProvider{
		Key:                     key,
		Certificate:             cert,
		MetadataURL:             *mdURL,
		SSOURL:                  *ssoURL,
		ServiceProviderProvider: staticSP{},
		SessionProvider:         staticSession{},
		AssertionMaker:          attrMaker{},
		Logger:                  log.Default(),
	}
	idp.OnError = func(w http.ResponseWriter, _ *http.Request, status int, err error) {
		log.Printf("saml idp error (%d): %v", status, err)
		http.Error(w, err.Error(), status)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/metadata", func(w http.ResponseWriter, r *http.Request) {
		md := idp.Metadata()
		b, _ := xml.MarshalIndent(md, "", "  ")
		w.Header().Set("Content-Type", "application/samlmetadata+xml")
		_, _ = w.Write(b)
	})
	mux.HandleFunc("/sso", idp.ServeSSO)
	fmt.Println("mock saml idp on :18112")
	_ = http.ListenAndServe(":18112", mux)
}
