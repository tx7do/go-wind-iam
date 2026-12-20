package data

import (
	"context"
	"fmt"
	"time"

	"github.com/go-kratos/kratos/v2/log"
	"github.com/tx7do/kratos-bootstrap/bootstrap"
	entCrud "github.com/tx7do/go-crud/entgo"

	"go-wind-iam/app/core/service/internal/data/ent"
	"go-wind-iam/app/core/service/internal/data/ent/apitoken"
)

// ApiTokenRepo Scoped 管理 API 令牌仓储（at_ 前缀 opaque token，库内只存摘要）。
type ApiTokenRepo struct {
	entClient *entCrud.EntClient[*ent.Client]
	log       *log.Helper
}

func NewApiTokenRepo(ctx *bootstrap.Context, entClient *entCrud.EntClient[*ent.Client]) *ApiTokenRepo {
	return &ApiTokenRepo{
		entClient: entClient,
		log:       ctx.NewLoggerHelper("api-token/repo"),
	}
}

// ApiTokenView 令牌视图（不含摘要；scopes 已解出）。
type ApiTokenView struct {
	ID         int64
	TenantID   int64
	Name       string
	Prefix     string
	Scopes     []string
	Status     string
	ExpiresAt  *time.Time
	LastUsedAt *time.Time
	CreatedAt  *time.Time
}

// Create 落一枚令牌（明文由调用方生成并只回传一次）。
func (r *ApiTokenRepo) Create(ctx context.Context, tenantID int64, name, tokenHash, prefix string, scopes []string, expiresAt *time.Time) (int64, error) {
	created, err := r.entClient.Client().ApiToken.Create().
		SetTenantID(tenantID).
		SetName(name).
		SetTokenHash(tokenHash).
		SetTokenPrefix(prefix).
		SetScopes(scopes).
		SetStatus(apitoken.StatusEnabled).
		SetNillableExpiresAt(expiresAt).
		Save(ctx)
	if err != nil {
		r.log.Errorf("create api token failed: %s", err.Error())
		return 0, fmt.Errorf("create api token failed")
	}
	return created.ID, nil
}

// GetByHash 按摘要取令牌（鉴权主路径）；命中 ENABLED 且未过期的才返回。
func (r *ApiTokenRepo) GetByHash(ctx context.Context, tokenHash string) (*ApiTokenView, error) {
	entity, err := r.entClient.Client().ApiToken.Query().
		Where(apitoken.TokenHashEQ(tokenHash)).
		Only(ctx)
	if err != nil {
		if ent.IsNotFound(err) {
			return nil, nil
		}
		r.log.Errorf("query api token by hash failed: %s", err.Error())
		return nil, fmt.Errorf("query api token failed")
	}
	if entity.Status != nil && *entity.Status != apitoken.StatusEnabled {
		return nil, nil
	}
	if entity.ExpiresAt != nil && entity.ExpiresAt.Before(time.Now()) {
		return nil, nil
	}
	return toApiTokenView(entity), nil
}

// List 列某租户全部令牌（管理面）。
func (r *ApiTokenRepo) List(ctx context.Context, tenantID int64) ([]*ApiTokenView, error) {
	entities, err := r.entClient.Client().ApiToken.Query().
		Where(apitoken.TenantIDEQ(tenantID)).
		Order(ent.Desc(apitoken.FieldID)).
		All(ctx)
	if err != nil {
		r.log.Errorf("list api tokens failed: %s", err.Error())
		return nil, fmt.Errorf("list api tokens failed")
	}
	out := make([]*ApiTokenView, 0, len(entities))
	for _, e := range entities {
		out = append(out, toApiTokenView(e))
	}
	return out, nil
}

// Delete 按 id 删除（归属校验在服务层）。
func (r *ApiTokenRepo) Delete(ctx context.Context, tenantID, id int64) (bool, error) {
	n, err := r.entClient.Client().ApiToken.Delete().
		Where(apitoken.TenantIDEQ(tenantID), apitoken.IDEQ(id)).
		Exec(ctx)
	if err != nil {
		r.log.Errorf("delete api token failed: %s", err.Error())
		return false, fmt.Errorf("delete api token failed")
	}
	return n > 0, nil
}

// UpdateStatus 启/停（启停语义=立即失效/恢复，不动摘要）。
func (r *ApiTokenRepo) UpdateStatus(ctx context.Context, tenantID, id int64, status string) error {
	var st apitoken.Status
	switch status {
	case string(apitoken.StatusEnabled):
		st = apitoken.StatusEnabled
	case string(apitoken.StatusDisabled):
		st = apitoken.StatusDisabled
	default:
		return fmt.Errorf("invalid status")
	}
	return r.entClient.Client().ApiToken.Update().
		Where(apitoken.TenantIDEQ(tenantID), apitoken.IDEQ(id)).
		SetStatus(st).
		Exec(ctx)
}

// UpdateLastUsed 刷新最近使用时间（鉴权命中后 best-effort）。
func (r *ApiTokenRepo) UpdateLastUsed(ctx context.Context, id int64, at time.Time) {
	_ = r.entClient.Client().ApiToken.UpdateOneID(id).SetLastUsedAt(at).Exec(ctx)
}

func toApiTokenView(e *ent.ApiToken) *ApiTokenView {
	v := &ApiTokenView{
		ID:         e.ID,
		TenantID:   derefInt64(e.TenantID),
		Name:       e.Name,
		Prefix:     e.TokenPrefix,
		Scopes:     e.Scopes,
		ExpiresAt:  e.ExpiresAt,
		LastUsedAt: e.LastUsedAt,
		CreatedAt:  e.CreatedAt,
	}
	if e.Status != nil {
		v.Status = string(*e.Status)
	}
	return v
}
