package service

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"encoding/xml"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/crewjam/saml"
	"github.com/go-kratos/kratos/v2/log"
	paginationV1 "github.com/tx7do/go-crud/api/gen/go/pagination/v1"
	"github.com/tx7do/go-utils/trans"

	"go-wind-iam/app/core/service/internal/data"
	oidcLib "go-wind-iam/pkg/oidc"
)

// SamlIdpService 对外 SAML IdP（crewjam/saml IdentityProvider 底座）。
//
// 应用行携带 saml_config_json{spEntityId,acsUrl,nameIdFormat} 即注册为一个 SP；
// /saml/v2/metadata 暴露 IdP 元数据（签名证书），/saml/v2/sso 处理 AuthnRequest
// 并对已登录 OIDC 会话签发断言（默认 POST binding 自动表单回 SP 的 ACS）。
// 无会话 302 到内置登录页（查询串原样接力，登录后由 handleLogin 的 saml_sso
// 分支送回本端点），与 Device Flow 批准链同一回环形态。
type SamlIdpService struct {
	log             *log.Helper
	oidc            *OidcService
	applicationRepo *data.ApplicationRepo

	issuer      string // IdP EntityID 基址（与 OIDC issuer 同源，如 http://localhost:7790）
	signer      crypto.Signer
	certificate *x509.Certificate
}

// NewSamlIdpService 构造：签名私钥复用 OIDC JWT 签名密钥（rsa）；
// certPEM 为空时从私钥派生自签名证书（生产可用正式证书覆盖）。
func NewSamlIdpService(
	ctx *log.Helper,
	oidc *OidcService,
	applicationRepo *data.ApplicationRepo,
	issuer string,
	signingKeyPEM []byte,
	certPEM []byte,
) (*SamlIdpService, error) {
	key, err := oidcLib.ParsePrivateKeyPEM(signingKeyPEM)
	if err != nil {
		return nil, err
	}
	var certificate *x509.Certificate
	if len(certPEM) > 0 {
		block, _ := pem.Decode(certPEM)
		if block == nil {
			return nil, fmt.Errorf("saml idp: cert pem decode failed")
		}
		certificate, err = x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("saml idp: parse certificate: %w", err)
		}
	} else {
		_, certificate, err = oidcLib.BuildSelfSignedCertPEM(key, "go-wind-iam-saml-idp", 0)
		if err != nil {
			return nil, err
		}
	}
	return &SamlIdpService{
		log:             ctx,
		oidc:            oidc,
		applicationRepo: applicationRepo,
		issuer:          strings.TrimRight(issuer, "/"),
		signer:          key,
		certificate:     certificate,
	}, nil
}

// ═══════════════ 对外 API ═══════════════

// MetadataXML IdP 元数据 XML（/saml/v2/metadata；cert 公开可缓存）。
func (s *SamlIdpService) MetadataXML() ([]byte, error) {
	raw, err := xml.MarshalIndent(s.newIdP().Metadata(), "", "  ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

// MetadataURL IdP 元数据地址。
func (s *SamlIdpService) MetadataURL() string { return s.issuer + "/saml/v2/metadata" }

// SSOURL IdP SSO 端点。
func (s *SamlIdpService) SSOURL() string { return s.issuer + "/saml/v2/sso" }

// NewIdPHandler 返回 crewjam IdentityProvider（ServeSSO 直挂路由）。
func (s *SamlIdpService) NewIdPHandler() *saml.IdentityProvider { return s.newIdP() }

// newIdP 构造 crewjam IdentityProvider（轻量结构体，按请求构造无成本）。
func (s *SamlIdpService) newIdP() *saml.IdentityProvider {
	metadataURL, _ := url.Parse(s.MetadataURL())
	ssoURL, _ := url.Parse(s.SSOURL())
	return &saml.IdentityProvider{
		Key:         s.signer,
		Signer:      s.signer.(*rsa.PrivateKey),
		Certificate: s.certificate,
		MetadataURL: *metadataURL,
		SSOURL:      *ssoURL,

		SignatureMethod:         "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
		ServiceProviderProvider: &samlSpLookup{svc: s},
		SessionProvider:         &samlSessionBridge{svc: s},
	}
}

// ═══════════════ SP 查找（应用行 saml_config_json） ═══════════════

type samlSpConfig struct {
	SpEntityId   string `json:"spEntityId"`
	AcsUrl       string `json:"acsUrl"`
	NameIdFormat string `json:"nameIdFormat,omitempty"`
}

// lookupSAMLConfig 按 SP entityID 反查应用（应用量级小，内存匹配足够；
// 软删行被拦截器过滤，OFF 状态应用不签发）。
func (s *SamlIdpService) lookupSAMLConfig(ctx context.Context, spEntityID string) (*samlSpConfig, error) {
	resp, err := s.applicationRepo.List(ctx, &paginationV1.PagingRequest{
		NoPaging: trans.Ptr(true),
		FilteringType: &paginationV1.PagingRequest_Query{
			Query: `{"status": "ON"}`,
		},
	})
	if err != nil {
		return nil, err
	}
	for _, app := range resp.GetItems() {
		raw := app.GetSamlConfigJson()
		if raw == "" {
			continue
		}
		var cfg samlSpConfig
		if jerr := json.Unmarshal([]byte(raw), &cfg); jerr != nil {
			continue
		}
		if cfg.SpEntityId == spEntityID && cfg.AcsUrl != "" {
			return &cfg, nil
		}
	}
	return nil, os.ErrNotExist
}

// samlSpLookup crewjam ServiceProviderProvider：AuthnRequest 的 Issuer → SP 元数据。
type samlSpLookup struct {
	svc *SamlIdpService
}

func (p *samlSpLookup) GetServiceProvider(r *http.Request, serviceProviderID string) (*saml.EntityDescriptor, error) {
	cfg, err := p.svc.lookupSAMLConfig(r.Context(), serviceProviderID)
	if err != nil {
		return nil, os.ErrNotExist
	}
	return spDescriptorOf(cfg), nil
}

// spDescriptorOf SP 配置 → 最小 EntityDescriptor（ACS 单条 indexed，
// crewjam checkSendableACS 按它校验请求里的 ACS 是否在册——防 ACS 混淆）。
func spDescriptorOf(cfg *samlSpConfig) *saml.EntityDescriptor {
	isDefault := true
	return &saml.EntityDescriptor{
		EntityID: cfg.SpEntityId,
		SPSSODescriptors: []saml.SPSSODescriptor{
			{
				SSODescriptor: saml.SSODescriptor{
					RoleDescriptor: saml.RoleDescriptor{
						ProtocolSupportEnumeration: "urn:oasis:names:tc:SAML:2.0:protocol",
					},
				},
				AssertionConsumerServices: []saml.IndexedEndpoint{
					{
						Index:     0,
						IsDefault: &isDefault,
						Binding:   saml.HTTPPostBinding,
						Location:  cfg.AcsUrl,
					},
				},
			},
		},
	}
}

// ═══════════════ 会话桥（IAM_OIDC_SESSION cookie → crewjam Session） ═══════════════

type samlSessionBridge struct {
	svc *SamlIdpService
}

// GetSession 返回当前登录会话；无会话必须完成响应（302 登录页）并返回 nil。
func (b *samlSessionBridge) GetSession(w http.ResponseWriter, r *http.Request, _ *saml.IdpAuthnRequest) *saml.Session {
	cookie, err := r.Cookie(sessionCookieName)
	if err != nil || cookie.Value == "" {
		b.redirectLogin(w, r)
		return nil
	}
	sess := b.svc.oidc.GetSession(r.Context(), cookie.Value)
	if sess == nil {
		b.redirectLogin(w, r)
		return nil
	}
	return &saml.Session{
		ID:           cookie.Value,
		CreateTime:   sess.CreatedAt,
		ExpireTime:   sess.CreatedAt.Add(8 * time.Hour),
		NameID:       sess.Username,
		NameIDFormat: string(saml.PersistentNameIDFormat),
		UserName:     sess.Username,
	}
}

func (b *samlSessionBridge) redirectLogin(w http.ResponseWriter, r *http.Request) {
	// 原样接力查询串（SAMLRequest/RelayState/Sig…），登录后由 handleLogin 的
	// saml_sso 分支送回本端点续走。
	http.Redirect(w, r, "/oauth2/v2/login?saml_sso=1&"+r.URL.RawQuery, http.StatusFound)
}
