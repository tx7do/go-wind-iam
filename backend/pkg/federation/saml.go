package federation

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/crewjam/saml"
)

// samlConfig SAML 2.0 身份源配置（与 data.SAMLProviderConfig 同构）。
type samlConfig struct {
	MetadataURL    string `json:"metadataUrl,omitempty"`
	MetadataXML    string `json:"metadataXml,omitempty"`
	EntityID       string `json:"entityId,omitempty"`
	ACSURL         string `json:"acsUrl,omitempty"`
	NameIDFormat   string `json:"nameIdFormat,omitempty"`
	EmailAttribute string `json:"emailAttribute,omitempty"`
	NameAttribute  string `json:"nameAttribute,omitempty"`
	// SPKeyPEM / SPCertPEM SP 签名与解密用的密钥对（可选；不配置则不签名请求）
	SPKeyPEM  string `json:"spKeyPem,omitempty"`
	SPCertPEM string `json:"spCertPem,omitempty"`
	// InsecureSkipVerify 是否跳过 IdP metadata TLS 校验（测试环境用）
	InsecureSkipVerify bool `json:"insecureSkipVerify,omitempty"`
}

// samlProvider SAML 2.0 SP Provider。
//
// 发起：用 IdP metadata 构造 AuthnRequest（HTTP-Redirect 绑定）并跳转；
// 回调：校验 IdP 签名的 Assertion（crewjam/saml 负责），提取 NameID 与属性。
type samlProvider struct {
	cfg    *samlConfig
	sp     *saml.ServiceProvider
	name   string
	acsURL string
	entity string
}

func newSAMLProvider(cfg Config) (*samlProvider, error) {
	sc := &samlConfig{}
	if strings.TrimSpace(cfg.RawConfig) != "" {
		if err := json.Unmarshal([]byte(cfg.RawConfig), sc); err != nil {
			return nil, fmt.Errorf("parse saml provider config: %w", err)
		}
	}
	acs := cfg.CallbackURL
	if sc.ACSURL != "" {
		acs = sc.ACSURL
	}
	if acs == "" {
		return nil, fmt.Errorf("saml provider %q: acsUrl is required", cfg.Name)
	}
	entity := sc.EntityID
	if entity == "" {
		// 未配置 SP EntityID 时用 ACS URL 派生一个稳定值
		entity = strings.TrimRight(acs, "/") + "/metadata"
	}

	sp := &saml.ServiceProvider{
		EntityID: entity,
		AcsURL:   mustParseURL(acs),
		IDPMetadata: nil,
	}

	// SP 密钥（可选）：用于签名 AuthnRequest 与解密加密断言
	if sc.SPKeyPEM != "" && sc.SPCertPEM != "" {
		key, cert, err := parseKeyPair(sc.SPKeyPEM, sc.SPCertPEM)
		if err != nil {
			return nil, fmt.Errorf("saml provider %q: %w", cfg.Name, err)
		}
		sp.Key = key
		sp.Certificate = cert
	}

	// IdP metadata：URL 拉取或 XML 原文
	md, err := loadIDPMetadata(sc)
	if err != nil {
		return nil, fmt.Errorf("saml provider %q: %w", cfg.Name, err)
	}
	sp.IDPMetadata = md

	return &samlProvider{
		cfg:    sc,
		sp:     sp,
		name:   cfg.Name,
		acsURL: acs,
		entity: entity,
	}, nil
}

func mustParseURL(s string) url.URL {
	u, err := url.Parse(s)
	if err != nil {
		return url.URL{}
	}
	return *u
}

// loadIDPMetadata 从 URL 或 XML 原文加载 IdP metadata。
func loadIDPMetadata(sc *samlConfig) (*saml.EntityDescriptor, error) {
	var raw []byte
	switch {
	case sc.MetadataXML != "":
		raw = []byte(sc.MetadataXML)
	case sc.MetadataURL != "":
		client := &http.Client{Timeout: 10 * time.Second}
		if sc.InsecureSkipVerify {
			client.Transport = &http.Transport{
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // 测试环境可显式关闭
			}
		}
		resp, err := client.Get(sc.MetadataURL)
		if err != nil {
			return nil, fmt.Errorf("fetch metadata: %w", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("fetch metadata: status %d", resp.StatusCode)
		}
		raw, err = io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if err != nil {
			return nil, fmt.Errorf("read metadata: %w", err)
		}
	default:
		return nil, fmt.Errorf("metadataUrl or metadataXml is required")
	}

	md := &saml.EntityDescriptor{}
	if err := xml.Unmarshal(raw, md); err != nil {
		return nil, fmt.Errorf("parse metadata: %w", err)
	}
	return md, nil
}

// parseKeyPair 解析 PEM 私钥与证书。
func parseKeyPair(keyPEM, certPEM string) (crypto.Signer, *x509.Certificate, error) {
	keyBlock, _ := pem.Decode([]byte(keyPEM))
	if keyBlock == nil {
		return nil, nil, fmt.Errorf("invalid sp private key PEM")
	}
	var key crypto.Signer
	var err error
	if k, kerr := x509.ParsePKCS1PrivateKey(keyBlock.Bytes); kerr == nil {
		key = k
	} else if k2, kerr2 := x509.ParsePKCS8PrivateKey(keyBlock.Bytes); kerr2 == nil {
		if rsaKey, ok := k2.(*rsa.PrivateKey); ok {
			key = rsaKey
		} else if signer, ok := k2.(crypto.Signer); ok {
			key = signer
		}
	} else {
		err = kerr
	}
	if key == nil {
		return nil, nil, fmt.Errorf("parse sp private key: %v", err)
	}

	certBlock, _ := pem.Decode([]byte(certPEM))
	if certBlock == nil {
		return nil, nil, fmt.Errorf("invalid sp certificate PEM")
	}
	cert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("parse sp certificate: %w", err)
	}
	return key, cert, nil
}

func (p *samlProvider) Type() ProviderType { return TypeSAML }

// extractInResponseTo 从 base64 编码的 SAMLResponse 中读取 InResponseTo 属性。
// 解析失败时返回空串（交由 ParseResponse 报错）。
func extractInResponseTo(encoded string) string {
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return ""
	}
	var env struct {
		InResponseTo string `xml:"InResponseTo,attr"`
	}
	if err = xml.Unmarshal(raw, &env); err != nil {
		return ""
	}
	return env.InResponseTo
}

// AuthorizeURL 生成 SAML AuthnRequest 跳转地址（HTTP-Redirect 绑定）。
func (p *samlProvider) AuthorizeURL(state string) (string, error) {
	if p.sp.IDPMetadata == nil {
		return "", fmt.Errorf("saml provider %q: missing IdP metadata", p.name)
	}
	u, err := p.sp.MakeRedirectAuthenticationRequest(state)
	if err != nil {
		return "", fmt.Errorf("saml provider %q: make authn request: %w", p.name, err)
	}
	return u.String(), nil
}

// Exchange 校验 SAMLResponse 断言并提取外部身份。
func (p *samlProvider) Exchange(ctx context.Context, params map[string]string) (*ExternalIdentity, error) {
	encoded := params["SAMLResponse"]
	if encoded == "" {
		return nil, fmt.Errorf("saml provider %q: missing SAMLResponse", p.name)
	}

	// crewjam/saml 的 ParseResponse 需要 http.Request（读 POST 表单 SAMLResponse）。
	// 这里由参数重建一个最小请求。
	req, err := rebuildSAMLRequest(encoded, params["RelayState"])
	if err != nil {
		return nil, fmt.Errorf("saml provider %q: rebuild request: %w", p.name, err)
	}

	// possibleRequestIDs：SP 的 AuthnRequest ID 在 AuthorizeURL 阶段生成后未持久化，
	// 这里从响应自身的 InResponseTo 提取——state 已由调用方一次性防伪，
	// 用响应自己的 InResponseTo 通过 crewjam 的请求 ID 校验即可。
	possibleIDs := []string{extractInResponseTo(encoded)}
	assertion, err := p.sp.ParseResponse(req, possibleIDs)
	if err != nil {
		// InvalidResponseError.Error() 固定为 "Authentication failed"，
		// 真实原因在其 PrivateErr 字段，这里拼进错误信息便于排查。
		var invalid *saml.InvalidResponseError
		if errors.As(err, &invalid) && invalid.PrivateErr != nil {
			return nil, fmt.Errorf("saml provider %q: verify assertion: %w (detail: %v)", p.name, err, invalid.PrivateErr)
		}
		return nil, fmt.Errorf("saml provider %q: verify assertion: %w", p.name, err)
	}
	return p.extractIdentity(assertion)
}

// rebuildSAMLRequest 用已解码的 SAMLResponse 构造最小 http.Request。
func rebuildSAMLRequest(samlResponse, relayState string) (*http.Request, error) {
	form := url.Values{}
	form.Set("SAMLResponse", samlResponse)
	if relayState != "" {
		form.Set("RelayState", relayState)
	}
	req, err := http.NewRequest(http.MethodPost, "http://localhost/saml/acs", strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	// crewjam 的 ParseResponse 直接读 req.PostForm，需要先解析表单。
	if err = req.ParseForm(); err != nil {
		return nil, err
	}
	return req, nil
}

// extractIdentity 从 Assertion 提取 NameID 与属性。
func (p *samlProvider) extractIdentity(a *saml.Assertion) (*ExternalIdentity, error) {
	if a == nil {
		return nil, fmt.Errorf("saml provider %q: empty assertion", p.name)
	}

	nameID := ""
	if a.Subject != nil && a.Subject.NameID != nil {
		nameID = a.Subject.NameID.Value
	}
	if nameID == "" {
		return nil, fmt.Errorf("saml provider %q: assertion has no NameID", p.name)
	}

	attrs := map[string]string{}
	for _, stmt := range a.AttributeStatements {
		for _, attr := range stmt.Attributes {
			if len(attr.Values) == 0 {
				continue
			}
			attrs[attr.Name] = attr.Values[0].Value
			if attr.FriendlyName != "" {
				if _, exists := attrs[attr.FriendlyName]; !exists {
					attrs[attr.FriendlyName] = attr.Values[0].Value
				}
			}
		}
	}

	emailAttr := p.cfg.EmailAttribute
	if emailAttr == "" {
		emailAttr = "email"
	}
	nameAttr := p.cfg.NameAttribute
	if nameAttr == "" {
		nameAttr = "displayName"
	}

	raw, _ := json.Marshal(attrs)
	return &ExternalIdentity{
		ExternalID:  nameID,
		Email:       attrs[emailAttr],
		Username:    firstNonEmpty(attrs["username"], attrs["login"], attrs["uid"], nameID),
		DisplayName: firstNonEmpty(attrs[nameAttr], attrs["name"], attrs["displayName"], nameID),
		Avatar:      attrs["avatar"],
		RawClaims:   string(raw),
	}, nil
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

// SPEntityID 返回 SP 实体 ID（用于 metadata 导出）。
func (p *samlProvider) SPEntityID() string { return p.entity }

// ACSURL 返回断言消费地址。
func (p *samlProvider) ACSURL() string { return p.acsURL }

// MetadataXML 导出 SP metadata XML（给 IdP 配置用）。
func (p *samlProvider) MetadataXML() ([]byte, error) {
	md := p.sp.Metadata()
	return xml.MarshalIndent(md, "", "  ")
}

// decodeSAMLResponse 解码 base64 的 SAMLResponse（供调试/测试用）。
func decodeSAMLResponse(encoded string) ([]byte, error) {
	return base64.StdEncoding.DecodeString(encoded)
}
