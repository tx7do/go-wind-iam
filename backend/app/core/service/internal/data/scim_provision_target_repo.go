package data

import (
	"context"
	"time"

	"github.com/go-kratos/kratos/v2/log"
	"github.com/tx7do/kratos-bootstrap/bootstrap"

	"go-wind-iam/app/core/service/internal/data/ent"
	"go-wind-iam/app/core/service/internal/data/ent/privacy"
	"go-wind-iam/app/core/service/internal/data/ent/scimprovisiontarget"

	entCrud "github.com/tx7do/go-crud/entgo"
)

// ScimProvisionTargetRepo SCIM 出向推送目标仓储。
type ScimProvisionTargetRepo struct {
	entClient *entCrud.EntClient[*ent.Client]
	log       *log.Helper
}

func NewScimProvisionTargetRepo(ctx *bootstrap.Context, entClient *entCrud.EntClient[*ent.Client]) *ScimProvisionTargetRepo {
	return &ScimProvisionTargetRepo{
		entClient: entClient,
		log:       ctx.NewLoggerHelper("scim-provision-target/repo/scim-core"),
	}
}

// ScimProvisionTarget 推送目标视图。
type ScimProvisionTarget struct {
	ID           int64
	TenantID     int64
	Name         string
	BaseURL      string
	Token        string // 密文
	Enabled      bool
	LastSyncedAt *time.Time
	LastError    string
	OrgUnitID    int64
	CreatedAt    *time.Time
}

func toScimProvisionTarget(row *ent.ScimProvisionTarget) *ScimProvisionTarget {
	if row == nil {
		return nil
	}
	return &ScimProvisionTarget{
		ID:           row.ID,
		TenantID:     derefInt64(row.TenantID),
		Name:         row.Name,
		BaseURL:      row.BaseURL,
		Token:        row.Token,
		Enabled:      row.Enabled,
		LastSyncedAt: row.LastSyncedAt,
		LastError:    row.LastError,
		OrgUnitID:    row.OrgUnitID,
		CreatedAt:    row.CreatedAt,
	}
}

// Create 创建推送目标。
func (r *ScimProvisionTargetRepo) Create(ctx context.Context, t *ScimProvisionTarget) (*ScimProvisionTarget, error) {
	ctx = privacy.DecisionContext(ctx, privacy.Allow)
	builder := r.entClient.Client().ScimProvisionTarget.
		Create().
		SetTenantID(t.TenantID).
		SetName(t.Name).
		SetBaseURL(t.BaseURL).
		SetToken(t.Token).
		SetEnabled(t.Enabled).
		SetOrgUnitID(t.OrgUnitID)
	row, err := builder.Save(ctx)
	if err != nil {
		return nil, err
	}
	return toScimProvisionTarget(row), nil
}

// List 列出某租户下的全部推送目标。
func (r *ScimProvisionTargetRepo) List(ctx context.Context, tenantID int64) ([]*ScimProvisionTarget, error) {
	ctx = privacy.DecisionContext(ctx, privacy.Allow)
	rows, err := r.entClient.Client().ScimProvisionTarget.
		Query().
		Where(
			scimprovisiontarget.TenantIDEQ(tenantID),
			scimprovisiontarget.DeletedAtIsNil(),
		).
		Order(ent.Desc(scimprovisiontarget.FieldCreatedAt)).
		All(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]*ScimProvisionTarget, 0, len(rows))
	for _, row := range rows {
		out = append(out, toScimProvisionTarget(row))
	}
	return out, nil
}

// ListEnabled 列出某租户下启用的推送目标。
func (r *ScimProvisionTargetRepo) ListEnabled(ctx context.Context, tenantID int64) ([]*ScimProvisionTarget, error) {
	ctx = privacy.DecisionContext(ctx, privacy.Allow)
	rows, err := r.entClient.Client().ScimProvisionTarget.
		Query().
		Where(
			scimprovisiontarget.TenantIDEQ(tenantID),
			scimprovisiontarget.EnabledEQ(true),
			scimprovisiontarget.DeletedAtIsNil(),
		).
		All(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]*ScimProvisionTarget, 0, len(rows))
	for _, row := range rows {
		out = append(out, toScimProvisionTarget(row))
	}
	return out, nil
}

// Get 取单个推送目标。
func (r *ScimProvisionTargetRepo) Get(ctx context.Context, tenantID, id int64) (*ScimProvisionTarget, error) {
	ctx = privacy.DecisionContext(ctx, privacy.Allow)
	row, err := r.entClient.Client().ScimProvisionTarget.
		Query().
		Where(
			scimprovisiontarget.IDEQ(id),
			scimprovisiontarget.TenantIDEQ(tenantID),
			scimprovisiontarget.DeletedAtIsNil(),
		).
		Only(ctx)
	if err != nil {
		if ent.IsNotFound(err) {
			return nil, nil
		}
		return nil, err
	}
	return toScimProvisionTarget(row), nil
}

// Update 更新推送目标。
func (r *ScimProvisionTargetRepo) Update(ctx context.Context, t *ScimProvisionTarget) error {
	ctx = privacy.DecisionContext(ctx, privacy.Allow)
	_, err := r.entClient.Client().ScimProvisionTarget.
		Update().
		Where(
			scimprovisiontarget.IDEQ(t.ID),
			scimprovisiontarget.TenantIDEQ(t.TenantID),
		).
		SetName(t.Name).
		SetBaseURL(t.BaseURL).
		SetToken(t.Token).
		SetEnabled(t.Enabled).
		SetOrgUnitID(t.OrgUnitID).
		Save(ctx)
	return err
}

// Delete 删除推送目标（软删除）。
func (r *ScimProvisionTargetRepo) Delete(ctx context.Context, tenantID, id int64) error {
	ctx = privacy.DecisionContext(ctx, privacy.Allow)
	_, err := r.entClient.Client().ScimProvisionTarget.
		Delete().
		Where(
			scimprovisiontarget.IDEQ(id),
			scimprovisiontarget.TenantIDEQ(tenantID),
		).
		Exec(ctx)
	return err
}

// MarkSynced 记录推送结果（成功清空 last_error，失败记录错误）。
func (r *ScimProvisionTargetRepo) MarkSynced(ctx context.Context, id int64, errMsg string) {
	ctx = privacy.DecisionContext(ctx, privacy.Allow)
	upd := r.entClient.Client().ScimProvisionTarget.
		Update().
		Where(scimprovisiontarget.IDEQ(id))
	if errMsg == "" {
		upd = upd.SetLastSyncedAt(time.Now()).SetLastError("")
	} else {
		upd = upd.SetLastError(errMsg)
	}
	if _, err := upd.Save(ctx); err != nil {
		r.log.Errorf("mark scim provision target [%d] failed: %s", id, err.Error())
	}
}
