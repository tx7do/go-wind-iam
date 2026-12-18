package data

import (
	"context"
	"strings"
	"time"

	"github.com/go-kratos/kratos/v2/log"
	"github.com/tx7do/kratos-bootstrap/bootstrap"

	"go-wind-iam/app/core/service/internal/data/ent"
	"go-wind-iam/app/core/service/internal/data/ent/oauthconsent"
	"go-wind-iam/app/core/service/internal/data/ent/privacy"

	entCrud "github.com/tx7do/go-crud/entgo"
)

// OAuthConsentRepo 用户对应用的授权同意记录仓储。
//
// 一 (用户, 客户端) 一行：同意即插入或覆盖 scope，撤销即删行。
// 不保留历史——审计靠 operation/登录审计日志，这里只表达「当前有效同意」。
type OAuthConsentRepo struct {
	entClient *entCrud.EntClient[*ent.Client]
	log       *log.Helper
}

func NewOAuthConsentRepo(ctx *bootstrap.Context, entClient *entCrud.EntClient[*ent.Client]) *OAuthConsentRepo {
	return &OAuthConsentRepo{
		entClient: entClient,
		log:       ctx.NewLoggerHelper("oauth-consent/repo/oidc-core"),
	}
}

// OAuthConsent 同意记录视图。
type OAuthConsent struct {
	ClientID  string
	Scope     string
	GrantedAt time.Time
}

// Get 查某用户对某客户端的有效同意记录。无记录返回 (nil, nil)。
func (r *OAuthConsentRepo) Get(ctx context.Context, tenantID, userID int64, clientID string) (*OAuthConsent, error) {
	ctx = privacy.DecisionContext(ctx, privacy.Allow)
	row, err := r.entClient.Client().OAuthConsent.
		Query().
		Where(
			oauthconsent.TenantIDEQ(tenantID),
			oauthconsent.UserIDEQ(userID),
			oauthconsent.ClientIDEQ(clientID),
		).
		Only(ctx)
	if err != nil {
		if ent.IsNotFound(err) {
			return nil, nil
		}
		return nil, err
	}
	return &OAuthConsent{
		ClientID:  row.ClientID,
		Scope:     row.Scope,
		GrantedAt: derefTime(row.GrantedAt),
	}, nil
}

// Grant 记录一次同意（已存在则覆盖 scope 并刷新同意时间）。
// scope 以空格分隔；空串表示只同意 openid 之外的零 scope（保持原样存空）。
func (r *OAuthConsentRepo) Grant(ctx context.Context, tenantID, userID int64, clientID, scope string) error {
	ctx = privacy.DecisionContext(ctx, privacy.Allow)
	scope = normalizeScope(scope)

	exists, err := r.entClient.Client().OAuthConsent.
		Query().
		Where(
			oauthconsent.TenantIDEQ(tenantID),
			oauthconsent.UserIDEQ(userID),
			oauthconsent.ClientIDEQ(clientID),
		).
		Exist(ctx)
	if err != nil {
		return err
	}

	if exists {
		return r.entClient.Client().OAuthConsent.
			Update().
			Where(
				oauthconsent.TenantIDEQ(tenantID),
				oauthconsent.UserIDEQ(userID),
				oauthconsent.ClientIDEQ(clientID),
			).
			SetScope(scope).
			SetGrantedAt(time.Now()).
			Exec(ctx)
	}

	_, err = r.entClient.Client().OAuthConsent.
		Create().
		SetTenantID(tenantID).
		SetUserID(userID).
		SetClientID(clientID).
		SetScope(scope).
		SetGrantedAt(time.Now()).
		Save(ctx)
	return err
}

// Revoke 撤销同意（删行），返回是否删到了记录。
func (r *OAuthConsentRepo) Revoke(ctx context.Context, tenantID, userID int64, clientID string) (bool, error) {
	ctx = privacy.DecisionContext(ctx, privacy.Allow)
	n, err := r.entClient.Client().OAuthConsent.
		Delete().
		Where(
			oauthconsent.TenantIDEQ(tenantID),
			oauthconsent.UserIDEQ(userID),
			oauthconsent.ClientIDEQ(clientID),
		).
		Exec(ctx)
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// ListByUser 列出某用户全部有效同意（用户自助「已授权应用」列表）。
func (r *OAuthConsentRepo) ListByUser(ctx context.Context, tenantID, userID int64) ([]*OAuthConsent, error) {
	ctx = privacy.DecisionContext(ctx, privacy.Allow)
	rows, err := r.entClient.Client().OAuthConsent.
		Query().
		Where(
			oauthconsent.TenantIDEQ(tenantID),
			oauthconsent.UserIDEQ(userID),
		).
		Order(ent.Desc(oauthconsent.FieldGrantedAt)).
		All(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]*OAuthConsent, 0, len(rows))
	for _, row := range rows {
		out = append(out, &OAuthConsent{
			ClientID:  row.ClientID,
			Scope:     row.Scope,
			GrantedAt: derefTime(row.GrantedAt),
		})
	}
	return out, nil
}

// derefTime 解引用可空时间字段，nil 返回零值。
func derefTime(t *time.Time) time.Time {
	if t == nil {
		return time.Time{}
	}
	return *t
}

// normalizeScope 规整 scope 串：去重、去空、按原顺序用单空格拼接。
// 比对与存储都用规整后的形式，避免「同 scope 不同空白」导致重复询问。
func normalizeScope(scope string) string {
	fields := strings.Fields(scope)
	if len(fields) == 0 {
		return ""
	}
	seen := make(map[string]bool, len(fields))
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		if seen[f] {
			continue
		}
		seen[f] = true
		out = append(out, f)
	}
	return strings.Join(out, " ")
}

// ScopeCovered 判断已同意 scope 是否覆盖本次请求 scope。
// 请求里每个 scope 都必须在已同意集合内才算覆盖（增量授权需重新同意）。
func ScopeCovered(granted, requested string) bool {
	grantedFields := strings.Fields(granted)
	if len(grantedFields) == 0 {
		return len(strings.Fields(requested)) == 0
	}
	set := make(map[string]bool, len(grantedFields))
	for _, f := range grantedFields {
		set[f] = true
	}
	for _, f := range strings.Fields(requested) {
		if !set[f] {
			return false
		}
	}
	return true
}
