package data

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/go-kratos/kratos/v2/log"
	"github.com/tx7do/kratos-bootstrap/bootstrap"

	"go-wind-iam/app/core/service/internal/data/ent"
	"go-wind-iam/app/core/service/internal/data/ent/identityprovider"
	"go-wind-iam/app/core/service/internal/data/ent/privacy"

	entCrud "github.com/tx7do/go-crud/entgo"
)

// 身份源类型常量（与 sys_identity_providers.type 一致）。
const (
	IdentityProviderTypeOIDC   = "oidc"
	IdentityProviderTypeOAuth2 = "oauth2"
	IdentityProviderTypeSAML   = "saml"
)

// IdentityProviderRepo 外部身份源（联邦登录 Provider）仓储。
type IdentityProviderRepo struct {
	entClient *entCrud.EntClient[*ent.Client]
	log       *log.Helper
}

func NewIdentityProviderRepo(ctx *bootstrap.Context, entClient *entCrud.EntClient[*ent.Client]) *IdentityProviderRepo {
	return &IdentityProviderRepo{
		entClient: entClient,
		log:       ctx.NewLoggerHelper("identity-provider/repo/core-service"),
	}
}

// IdentityProvider 身份源视图。
type IdentityProvider struct {
	ID           int64
	TenantID     int64
	Name         string
	Type         string
	DisplayName  string
	IconURL      string
	Config       string
	EmailDomains []string
	Enabled      bool
	SortOrder    int32
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

func (r *IdentityProviderRepo) toView(row *ent.IdentityProvider) *IdentityProvider {
	if row == nil {
		return nil
	}
	return &IdentityProvider{
		ID:           row.ID,
		TenantID:     derefInt64(row.TenantID),
		Name:         row.Name,
		Type:         row.Type,
		DisplayName:  row.DisplayName,
		IconURL:      row.IconURL,
		Config:       row.Config,
		EmailDomains: row.EmailDomains,
		Enabled:      row.Enabled,
		SortOrder:    row.SortOrder,
		CreatedAt:    derefTime(row.CreatedAt),
		UpdatedAt:    derefTime(row.UpdatedAt),
	}
}

// List 列出身份源。onlyEnabled 为真时只返回启用的（登录页用），
// 否则返回全部（管理页用）。均按 sort_order 升序、id 升序保证稳定输出。
func (r *IdentityProviderRepo) List(ctx context.Context, tenantID int64, onlyEnabled bool) ([]*IdentityProvider, error) {
	ctx = privacy.DecisionContext(ctx, privacy.Allow)
	q := r.entClient.Client().IdentityProvider.
		Query().
		Where(identityprovider.TenantIDEQ(tenantID))
	if onlyEnabled {
		q = q.Where(identityprovider.EnabledEQ(true))
	}
	rows, err := q.
		Order(ent.Asc(identityprovider.FieldSortOrder), ent.Asc(identityprovider.FieldID)).
		All(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]*IdentityProvider, 0, len(rows))
	for _, row := range rows {
		out = append(out, r.toView(row))
	}
	return out, nil
}

// ListAllEnabled 列出全部租户下启用的身份源（目录周期同步用）。
// 与 List 的区别是不按租户过滤：周期任务没有登录租户上下文。
func (r *IdentityProviderRepo) ListAllEnabled(ctx context.Context) ([]*IdentityProvider, error) {
	ctx = privacy.DecisionContext(ctx, privacy.Allow)
	rows, err := r.entClient.Client().IdentityProvider.
		Query().
		Where(identityprovider.EnabledEQ(true)).
		Order(ent.Asc(identityprovider.FieldID)).
		All(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]*IdentityProvider, 0, len(rows))
	for _, row := range rows {
		out = append(out, r.toView(row))
	}
	return out, nil
}

// Get 按 ID 查身份源。不存在返回 (nil, nil)。
func (r *IdentityProviderRepo) Get(ctx context.Context, id int64) (*IdentityProvider, error) {
	ctx = privacy.DecisionContext(ctx, privacy.Allow)
	row, err := r.entClient.Client().IdentityProvider.
		Query().
		Where(identityprovider.IDEQ(id)).
		Only(ctx)
	if err != nil {
		if ent.IsNotFound(err) {
			return nil, nil
		}
		return nil, err
	}
	return r.toView(row), nil
}

// GetByName 按 name 查身份源（登录页按 name 发起联邦登录）。不存在返回 (nil, nil)。
func (r *IdentityProviderRepo) GetByName(ctx context.Context, tenantID int64, name string) (*IdentityProvider, error) {
	ctx = privacy.DecisionContext(ctx, privacy.Allow)
	row, err := r.entClient.Client().IdentityProvider.
		Query().
		Where(
			identityprovider.TenantIDEQ(tenantID),
			identityprovider.NameEQ(name),
		).
		Only(ctx)
	if err != nil {
		if ent.IsNotFound(err) {
			return nil, nil
		}
		return nil, err
	}
	return r.toView(row), nil
}

// Create 创建身份源。
func (r *IdentityProviderRepo) Create(ctx context.Context, p *IdentityProvider) (*IdentityProvider, error) {
	ctx = privacy.DecisionContext(ctx, privacy.Allow)
	row, err := r.entClient.Client().IdentityProvider.
		Create().
		SetTenantID(p.TenantID).
		SetName(strings.ToLower(strings.TrimSpace(p.Name))).
		SetType(p.Type).
		SetDisplayName(p.DisplayName).
		SetIconURL(p.IconURL).
		SetConfig(p.Config).
		SetEmailDomains(p.EmailDomains).
		SetEnabled(p.Enabled).
		SetSortOrder(p.SortOrder).
		Save(ctx)
	if err != nil {
		return nil, err
	}
	return r.toView(row), nil
}

// Update 更新身份源（name 不可改，作为登录入口的稳定标识）。
func (r *IdentityProviderRepo) Update(ctx context.Context, p *IdentityProvider) error {
	ctx = privacy.DecisionContext(ctx, privacy.Allow)
	_, err := r.entClient.Client().IdentityProvider.
		UpdateOneID(p.ID).
		SetDisplayName(p.DisplayName).
		SetIconURL(p.IconURL).
		SetConfig(p.Config).
		SetEmailDomains(p.EmailDomains).
		SetEnabled(p.Enabled).
		SetSortOrder(p.SortOrder).
		Save(ctx)
	return err
}

// Delete 删除身份源（其下的账号链接由调用方负责清理）。
func (r *IdentityProviderRepo) Delete(ctx context.Context, id int64) error {
	ctx = privacy.DecisionContext(ctx, privacy.Allow)
	return r.entClient.Client().IdentityProvider.
		DeleteOneID(id).
		Exec(ctx)
}

// OIDCProviderConfig OIDC/OAuth2 类型的配置 JSON 结构。
//
// OIDC 与 OAuth2 社交登录共用同一套「授权码换令牌再取用户信息」流程，
// 差别只在是否走 OIDC discovery + id_token 校验（OIDC）还是直接读 userinfo（OAuth2）。
type OIDCProviderConfig struct {
	// Issuer OIDC 发现地址（OIDC 必填；配置后自动发现各端点）。
	Issuer string `json:"issuer,omitempty"`
	// ClientID / ClientSecret 应用在 IdP 注册的凭据。
	ClientID     string `json:"clientId,omitempty"`
	ClientSecret string `json:"clientSecret,omitempty"`
	// Scopes 申请 scope（OIDC 默认 openid profile email）。
	Scopes []string `json:"scopes,omitempty"`
	// AuthorizeURL / TokenURL / UserInfoURL 端点（OAuth2 必填；OIDC 可用 Issuer 发现）。
	AuthorizeURL string `json:"authorizeUrl,omitempty"`
	TokenURL     string `json:"tokenUrl,omitempty"`
	UserInfoURL  string `json:"userInfoUrl,omitempty"`
	// RedirectURI 回调地址（空则用部署的回调地址）。
	RedirectURI string `json:"redirectUri,omitempty"`
	// IDField 用户信息中作 external_id 的字段名（默认 sub / id）。
	IDField string `json:"idField,omitempty"`
	// EmailField / NameField / AvatarField 用户信息中的字段映射（留空用默认）。
	EmailField  string `json:"emailField,omitempty"`
	NameField   string `json:"nameField,omitempty"`
	AvatarField string `json:"avatarField,omitempty"`
}

// ParseOIDCConfig 解析 OIDC/OAuth2 身份源配置。
func ParseOIDCConfig(raw string) (*OIDCProviderConfig, error) {
	cfg := &OIDCProviderConfig{}
	if strings.TrimSpace(raw) == "" {
		return cfg, nil
	}
	if err := json.Unmarshal([]byte(raw), cfg); err != nil {
		return nil, err
	}
	return cfg, nil
}

// SAMLProviderConfig SAML 2.0 类型的配置 JSON 结构。
type SAMLProviderConfig struct {
	// MetadataURL IdP metadata 地址（与 MetadataXML 二选一）。
	MetadataURL string `json:"metadataUrl,omitempty"`
	// MetadataXML IdP metadata XML 原文（离线配置用）。
	MetadataXML string `json:"metadataXml,omitempty"`
	// EntityID SP 实体 ID（本平台在 IdP 处的标识）。
	EntityID string `json:"entityId,omitempty"`
	// ACSURL 断言消费服务地址（回调地址）。
	ACSURL string `json:"acsUrl,omitempty"`
	// NameIDFormat 期望的 NameID 格式（空则用 IdP 默认）。
	NameIDFormat string `json:"nameIdFormat,omitempty"`
	// EmailAttribute / NameAttribute 属性名映射。
	EmailAttribute string `json:"emailAttribute,omitempty"`
	NameAttribute  string `json:"nameAttribute,omitempty"`
}

// ParseSAMLConfig 解析 SAML 身份源配置。
func ParseSAMLConfig(raw string) (*SAMLProviderConfig, error) {
	cfg := &SAMLProviderConfig{}
	if strings.TrimSpace(raw) == "" {
		return cfg, nil
	}
	if err := json.Unmarshal([]byte(raw), cfg); err != nil {
		return nil, err
	}
	return cfg, nil
}
