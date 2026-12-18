package federation

import (
	"encoding/json"
	"strings"
	"testing"
)

const testIDPMetadata = `<?xml version="1.0" encoding="UTF-8"?>
<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="http://idp.example.com/metadata">
  <IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <KeyDescriptor use="signing"><KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#"><X509Data><X509Certificate>MIIB</X509Certificate></X509Data></KeyInfo></KeyDescriptor>
    <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="http://idp.example.com/sso"/>
    <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="http://idp.example.com/sso"/>
  </IDPSSODescriptor>
</EntityDescriptor>`

// TestSAMLProviderAuthorizeURL SAML: 用内联 metadata 构造 AuthnRequest 跳转地址。
func TestSAMLProviderAuthorizeURL(t *testing.T) {
	raw := `{"metadataXml":` + quoteJSON(testIDPMetadata) + `,"entityId":"http://sp.example.com/metadata","acsUrl":"http://sp.example.com/acs","nameIdFormat":"urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"}`
	p, err := New(Config{Type: TypeSAML, Name: "idp", RawConfig: raw})
	if err != nil {
		t.Fatalf("new saml provider: %v", err)
	}
	if p.Type() != TypeSAML {
		t.Fatalf("type = %s", p.Type())
	}
	u, err := p.AuthorizeURL("relay-1")
	if err != nil {
		t.Fatalf("authorize url: %v", err)
	}
	if !strings.Contains(u, "SAMLRequest=") {
		t.Errorf("expected SAMLRequest in url: %s", u)
	}
	if !strings.Contains(u, "RelayState=relay-1") {
		t.Errorf("expected RelayState in url: %s", u)
	}
}

// TestSAMLProviderRequiresACSURL 缺 acsUrl 时报错。
func TestSAMLProviderRequiresACSURL(t *testing.T) {
	if _, err := New(Config{Type: TypeSAML, Name: "x", RawConfig: `{"metadataXml":"<x/>"}`}); err == nil {
		t.Fatal("expected error when acsUrl missing")
	}
}

// TestSAMLProviderEntityIDDerived 未配 entityId 时由 ACS 派生。
func TestSAMLProviderEntityIDDerived(t *testing.T) {
	sp, err := newSAMLProvider(Config{
		Type:      TypeSAML,
		Name:      "x",
		RawConfig: `{"metadataXml":` + quoteJSON(testIDPMetadata) + `,"acsUrl":"http://sp.example.com/acs/"}`,
	})
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	if sp.SPEntityID() != "http://sp.example.com/acs/metadata" {
		t.Errorf("entity = %q", sp.SPEntityID())
	}
}

func quoteJSON(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}
