package data

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"time"

	"github.com/go-kratos/kratos/v2/log"
	"github.com/tx7do/kratos-bootstrap/bootstrap"

	"go-wind-iam/app/core/service/internal/data/ent"
	"go-wind-iam/app/core/service/internal/data/ent/privacy"
	"go-wind-iam/app/core/service/internal/data/ent/scimtoken"

	entCrud "github.com/tx7do/go-crud/entgo"
)

// ScimTokenRepo SCIM 目录同步客户端令牌仓储。
type ScimTokenRepo struct {
	entClient *entCrud.EntClient[*ent.Client]
	log       *log.Helper
}

func NewScimTokenRepo(ctx *bootstrap.Context, entClient *entCrud.EntClient[*ent.Client]) *ScimTokenRepo {
	return &ScimTokenRepo{
		entClient: entClient,
		log:       ctx.NewLoggerHelper("scim-token/repo/scim-core"),
	}
}

// ScimToken 令牌视图。
type ScimToken struct {
	ID          int64
	TenantID    int64
	Name        string
	TokenHash   string
	TokenPrefix string
	Enabled     bool
	LastUsedAt  *time.Time
	ExpiresAt   *time.Time
	CreatedAt   *time.Time
}

// HashScimToken 计算令牌哈希（sha256 十六进制）。
func HashScimToken(plain string) string {
	sum := sha256.Sum256([]byte(plain))
	return hex.EncodeToString(sum[:])
}

// GenerateScimToken 生成令牌明文（scim_ + 48 位随机十六进制）。
func GenerateScimToken() (plain string, hash string, prefix string, err error) {
	buf := make([]byte, 24)
	if _, err = rand.Read(buf); err != nil {
		return "", "", "", err
	}
	plain = "scim_" + hex.EncodeToString(buf)
	return plain, HashScimToken(plain), plain[:9], nil
}

// Create 创建令牌，返回明文（仅此一次）。
func (r *ScimTokenRepo) Create(ctx context.Context, tenantID int64, name string, expiresAt *time.Time) (plain string, token *ScimToken, err error) {
	plain, hash, prefix, err := GenerateScimToken()
	if err != nil {
		return "", nil, err
	}

	ctx = privacy.DecisionContext(ctx, privacy.Allow)
	builder := r.entClient.Client().ScimToken.
		Create().
		SetTenantID(tenantID).
		SetName(name).
		SetTokenHash(hash).
		SetTokenPrefix(prefix).
		SetEnabled(true)
	if expiresAt != nil {
		builder = builder.SetExpiresAt(*expiresAt)
	}
	row, err := builder.Save(ctx)
	if err != nil {
		return "", nil, err
	}

	return plain, toScimToken(row), nil
}

// GetByToken 按令牌明文查找有效令牌（启用 + 未过期）。
func (r *ScimTokenRepo) GetByToken(ctx context.Context, plain string) (*ScimToken, error) {
	if strings.TrimSpace(plain) == "" {
		return nil, nil
	}
	hash := HashScimToken(plain)

	ctx = privacy.DecisionContext(ctx, privacy.Allow)
	row, err := r.entClient.Client().ScimToken.
		Query().
		Where(
			scimtoken.TokenHashEQ(hash),
			scimtoken.EnabledEQ(true),
			scimtoken.DeletedAtIsNil(),
		).
		Only(ctx)
	if err != nil {
		if ent.IsNotFound(err) {
			return nil, nil
		}
		return nil, err
	}
	if row.ExpiresAt != nil && !row.ExpiresAt.IsZero() && row.ExpiresAt.Before(time.Now()) {
		return nil, nil
	}

	return toScimToken(row), nil
}

// Touch 更新最近使用时间（失败不阻断主流程）。
func (r *ScimTokenRepo) Touch(ctx context.Context, id int64) {
	ctx = privacy.DecisionContext(ctx, privacy.Allow)
	_, err := r.entClient.Client().ScimToken.
		Update().
		Where(scimtoken.IDEQ(id)).
		SetLastUsedAt(time.Now()).
		Save(ctx)
	if err != nil {
		r.log.Errorf("touch scim token [%d] failed: %s", id, err.Error())
	}
}

// List 列出某租户下的全部令牌。
func (r *ScimTokenRepo) List(ctx context.Context, tenantID int64) ([]*ScimToken, error) {
	ctx = privacy.DecisionContext(ctx, privacy.Allow)
	rows, err := r.entClient.Client().ScimToken.
		Query().
		Where(
			scimtoken.TenantIDEQ(tenantID),
			scimtoken.DeletedAtIsNil(),
		).
		Order(ent.Desc(scimtoken.FieldCreatedAt)).
		All(ctx)
	if err != nil {
		return nil, err
	}

	out := make([]*ScimToken, 0, len(rows))
	for _, row := range rows {
		out = append(out, toScimToken(row))
	}
	return out, nil
}

// Delete 删除令牌（软删除）。
func (r *ScimTokenRepo) Delete(ctx context.Context, tenantID, id int64) error {
	ctx = privacy.DecisionContext(ctx, privacy.Allow)
	_, err := r.entClient.Client().ScimToken.
		Delete().
		Where(
			scimtoken.IDEQ(id),
			scimtoken.TenantIDEQ(tenantID),
		).
		Exec(ctx)
	return err
}

// SetEnabled 启用/禁用令牌。
func (r *ScimTokenRepo) SetEnabled(ctx context.Context, tenantID, id int64, enabled bool) error {
	ctx = privacy.DecisionContext(ctx, privacy.Allow)
	_, err := r.entClient.Client().ScimToken.
		Update().
		Where(
			scimtoken.IDEQ(id),
			scimtoken.TenantIDEQ(tenantID),
		).
		SetEnabled(enabled).
		Save(ctx)
	return err
}

func toScimToken(row *ent.ScimToken) *ScimToken {
	if row == nil {
		return nil
	}
	return &ScimToken{
		ID:          row.ID,
		TenantID:    derefInt64(row.TenantID),
		Name:        row.Name,
		TokenHash:   row.TokenHash,
		TokenPrefix: row.TokenPrefix,
		Enabled:     row.Enabled,
		LastUsedAt:  row.LastUsedAt,
		ExpiresAt:   row.ExpiresAt,
		CreatedAt:   row.CreatedAt,
	}
}
