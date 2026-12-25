package data

import (
	"context"
	"time"

	"github.com/go-kratos/kratos/v2/log"
	"github.com/tx7do/kratos-bootstrap/bootstrap"

	"go-wind-iam/app/core/service/internal/data/ent"
	"go-wind-iam/app/core/service/internal/data/ent/privacy"
	"go-wind-iam/app/core/service/internal/data/ent/user"
	"go-wind-iam/app/core/service/internal/data/ent/useridentity"

	entCrud "github.com/tx7do/go-crud/entgo"
)

// UserIdentityRepo 用户外部身份绑定（账号链接）仓储。
type UserIdentityRepo struct {
	entClient *entCrud.EntClient[*ent.Client]
	log       *log.Helper
}

func NewUserIdentityRepo(ctx *bootstrap.Context, entClient *entCrud.EntClient[*ent.Client]) *UserIdentityRepo {
	return &UserIdentityRepo{
		entClient: entClient,
		log:       ctx.NewLoggerHelper("user-identity/repo/core-service"),
	}
}

// UserIdentity 账号链接视图。
type UserIdentity struct {
	ID          int64
	TenantID    int64
	UserID      int64
	ProviderID  int64
	ExternalID  string
	Email       string
	Username    string
	DisplayName string
	Avatar      string
	RawClaims   string
	LinkedAt    time.Time
	LastLoginAt time.Time
}

func (r *UserIdentityRepo) toView(row *ent.UserIdentity) *UserIdentity {
	if row == nil {
		return nil
	}
	return &UserIdentity{
		ID:          row.ID,
		TenantID:    derefInt64(row.TenantID),
		UserID:      row.UserID,
		ProviderID:  row.ProviderID,
		ExternalID:  row.ExternalID,
		Email:       row.Email,
		Username:    row.Username,
		DisplayName: row.DisplayName,
		Avatar:      row.Avatar,
		RawClaims:   row.RawClaims,
		LinkedAt:    derefTime(row.LinkedAt),
		LastLoginAt: derefTime(row.LastLoginAt),
	}
}

// GetByExternal 按 (身份源, 外部标识) 查账号链接。不存在返回 (nil, nil)。
func (r *UserIdentityRepo) GetByExternal(ctx context.Context, tenantID, providerID int64, externalID string) (*UserIdentity, error) {
	ctx = privacy.DecisionContext(ctx, privacy.Allow)
	row, err := r.entClient.Client().UserIdentity.
		Query().
		Where(
			useridentity.TenantIDEQ(tenantID),
			useridentity.ProviderIDEQ(providerID),
			useridentity.ExternalIDEQ(externalID),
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

// ListByUser 列出某用户绑定的全部外部身份（用户详情/个人中心用）。
func (r *UserIdentityRepo) ListByUser(ctx context.Context, tenantID, userID int64) ([]*UserIdentity, error) {
	ctx = privacy.DecisionContext(ctx, privacy.Allow)
	rows, err := r.entClient.Client().UserIdentity.
		Query().
		Where(
			useridentity.TenantIDEQ(tenantID),
			useridentity.UserIDEQ(userID),
		).
		Order(ent.Desc(useridentity.FieldID)).
		All(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]*UserIdentity, 0, len(rows))
	for _, row := range rows {
		out = append(out, r.toView(row))
	}
	return out, nil
}

// ListByProvider 列出某身份源下的全部账号链接。
func (r *UserIdentityRepo) ListByProvider(ctx context.Context, tenantID, providerID int64) ([]*UserIdentity, error) {
	ctx = privacy.DecisionContext(ctx, privacy.Allow)
	rows, err := r.entClient.Client().UserIdentity.
		Query().
		Where(
			useridentity.TenantIDEQ(tenantID),
			useridentity.ProviderIDEQ(providerID),
		).
		All(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]*UserIdentity, 0, len(rows))
	for _, row := range rows {
		out = append(out, r.toView(row))
	}
	return out, nil
}

// Link 建立一条账号链接。已存在同 (provider, external) 则更新其展示字段并返回原记录。
func (r *UserIdentityRepo) Link(ctx context.Context, in *UserIdentity) (*UserIdentity, error) {
	ctx = privacy.DecisionContext(ctx, privacy.Allow)

	existing, err := r.GetByExternal(ctx, 0, in.ProviderID, in.ExternalID)
	if err != nil {
		return nil, err
	}
	if existing != nil {
		return existing, nil
	}

	now := time.Now()
	row, err := r.entClient.Client().UserIdentity.
		Create().
		SetTenantID(in.TenantID).
		SetUserID(in.UserID).
		SetProviderID(in.ProviderID).
		SetExternalID(in.ExternalID).
		SetEmail(in.Email).
		SetUsername(in.Username).
		SetDisplayName(in.DisplayName).
		SetAvatar(in.Avatar).
		SetRawClaims(in.RawClaims).
		SetLinkedAt(now).
		SetLastLoginAt(now).
		Save(ctx)
	if err != nil {
		return nil, err
	}
	return r.toView(row), nil
}

// TouchLogin 刷新账号链接的最近登录时间与展示字段（每次联邦登录成功调用）。
func (r *UserIdentityRepo) TouchLogin(ctx context.Context, id int64, email, displayName, avatar, rawClaims string) error {
	ctx = privacy.DecisionContext(ctx, privacy.Allow)
	upd := r.entClient.Client().UserIdentity.
		UpdateOneID(id).
		SetLastLoginAt(time.Now())
	if email != "" {
		upd = upd.SetEmail(email)
	}
	if displayName != "" {
		upd = upd.SetDisplayName(displayName)
	}
	if avatar != "" {
		upd = upd.SetAvatar(avatar)
	}
	if rawClaims != "" {
		upd = upd.SetRawClaims(rawClaims)
	}
	return upd.Exec(ctx)
}

// Delete 解除一条账号链接。
func (r *UserIdentityRepo) Delete(ctx context.Context, id int64) error {
	ctx = privacy.DecisionContext(ctx, privacy.Allow)
	return r.entClient.Client().UserIdentity.
		DeleteOneID(id).
		Exec(ctx)
}

// DeleteByProvider 删除某身份源下的全部链接（删除身份源时调用）。
func (r *UserIdentityRepo) DeleteByProvider(ctx context.Context, tenantID, providerID int64) (int, error) {
	ctx = privacy.DecisionContext(ctx, privacy.Allow)
	n, err := r.entClient.Client().UserIdentity.
		Delete().
		Where(
			useridentity.TenantIDEQ(tenantID),
			useridentity.ProviderIDEQ(providerID),
		).
		Exec(ctx)
	return n, err
}

// FindUserIDByEmail 按邮箱找已存在的平台用户 ID（联邦登录自动匹配用）。
// 找不到返回 0；多个同名邮箱取第一条（登录名唯一约束在用户表）。
func (r *UserIdentityRepo) FindUserIDByEmail(ctx context.Context, email string) (int64, error) {
	if email == "" {
		return 0, nil
	}
	ctx = privacy.DecisionContext(ctx, privacy.Allow)
	rows, err := r.entClient.Client().User.
		Query().
		Where(user.EmailEQ(email)).
		Limit(1).
		All(ctx)
	if err != nil {
		return 0, err
	}
	if len(rows) == 0 {
		return 0, nil
	}
	return rows[0].ID, nil
}
