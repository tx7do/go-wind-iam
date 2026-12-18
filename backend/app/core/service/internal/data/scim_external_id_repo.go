package data

import (
	"context"

	"github.com/go-kratos/kratos/v2/log"
	"github.com/tx7do/kratos-bootstrap/bootstrap"

	"go-wind-iam/app/core/service/internal/data/ent"
	"go-wind-iam/app/core/service/internal/data/ent/scimexternalid"
	"go-wind-iam/app/core/service/internal/data/ent/privacy"

	entCrud "github.com/tx7do/go-crud/entgo"
)

// SCIM 资源类型。
const (
	ScimResourceTypeUser  = "user"
	ScimResourceTypeGroup = "group"
)

// ScimExternalIDRepo SCIM 外部标识映射仓储。
type ScimExternalIDRepo struct {
	entClient *entCrud.EntClient[*ent.Client]
	log       *log.Helper
}

func NewScimExternalIDRepo(ctx *bootstrap.Context, entClient *entCrud.EntClient[*ent.Client]) *ScimExternalIDRepo {
	return &ScimExternalIDRepo{
		entClient: entClient,
		log:       ctx.NewLoggerHelper("scim-external-id/repo/scim-core"),
	}
}

// GetByExternalID 按 externalId 查平台资源 ID。找不到返回 (0, nil)。
func (r *ScimExternalIDRepo) GetByExternalID(ctx context.Context, tenantID int64, resourceType, externalID string) (int64, error) {
	if externalID == "" {
		return 0, nil
	}

	ctx = privacy.DecisionContext(ctx, privacy.Allow)
	row, err := r.entClient.Client().ScimExternalID.
		Query().
		Where(
			scimexternalid.TenantIDEQ(tenantID),
			scimexternalid.ResourceTypeEQ(resourceType),
			scimexternalid.ExternalIDEQ(externalID),
		).
		Only(ctx)
	if err != nil {
		if ent.IsNotFound(err) {
			return 0, nil
		}
		return 0, err
	}
	return row.ResourceID, nil
}

// GetExternalIDByResource 按平台资源 ID 反查 externalId。找不到返回空串。
func (r *ScimExternalIDRepo) GetExternalIDByResource(ctx context.Context, tenantID int64, resourceType string, resourceID int64) (string, error) {
	ctx = privacy.DecisionContext(ctx, privacy.Allow)
	row, err := r.entClient.Client().ScimExternalID.
		Query().
		Where(
			scimexternalid.TenantIDEQ(tenantID),
			scimexternalid.ResourceTypeEQ(resourceType),
			scimexternalid.ResourceIDEQ(resourceID),
		).
		Only(ctx)
	if err != nil {
		if ent.IsNotFound(err) {
			return "", nil
		}
		return "", err
	}
	return row.ExternalID, nil
}

// Upsert 建立或更新 externalId 映射。
func (r *ScimExternalIDRepo) Upsert(ctx context.Context, tenantID int64, resourceType string, resourceID int64, externalID string) error {
	if externalID == "" {
		return nil
	}

	ctx = privacy.DecisionContext(ctx, privacy.Allow)

	// 先尝试更新既有映射（同一资源）
	n, err := r.entClient.Client().ScimExternalID.
		Update().
		Where(
			scimexternalid.TenantIDEQ(tenantID),
			scimexternalid.ResourceTypeEQ(resourceType),
			scimexternalid.ResourceIDEQ(resourceID),
		).
		SetExternalID(externalID).
		Save(ctx)
	if err != nil {
		return err
	}
	if n > 0 {
		return nil
	}

	// 再尝试更新（同一 externalId，资源变更）
	n, err = r.entClient.Client().ScimExternalID.
		Update().
		Where(
			scimexternalid.TenantIDEQ(tenantID),
			scimexternalid.ResourceTypeEQ(resourceType),
			scimexternalid.ExternalIDEQ(externalID),
		).
		SetResourceID(resourceID).
		Save(ctx)
	if err != nil {
		return err
	}
	if n > 0 {
		return nil
	}

	// 都没有则新建
	_, err = r.entClient.Client().ScimExternalID.
		Create().
		SetTenantID(tenantID).
		SetResourceType(resourceType).
		SetResourceID(resourceID).
		SetExternalID(externalID).
		Save(ctx)
	return err
}

// DeleteByResource 删除某资源的 externalId 映射。
func (r *ScimExternalIDRepo) DeleteByResource(ctx context.Context, tenantID int64, resourceType string, resourceID int64) error {
	ctx = privacy.DecisionContext(ctx, privacy.Allow)
	_, err := r.entClient.Client().ScimExternalID.
		Delete().
		Where(
			scimexternalid.TenantIDEQ(tenantID),
			scimexternalid.ResourceTypeEQ(resourceType),
			scimexternalid.ResourceIDEQ(resourceID),
		).
		Exec(ctx)
	return err
}
