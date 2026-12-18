package data

import (
	"context"
	"encoding/base64"
	"fmt"
	"time"

	"github.com/go-kratos/kratos/v2/log"
	"github.com/tx7do/kratos-bootstrap/bootstrap"

	"go-wind-iam/app/core/service/internal/data/ent"
	"go-wind-iam/app/core/service/internal/data/ent/userwebauthncredential"

	entCrud "github.com/tx7do/go-crud/entgo"
)

// UserWebauthnCredentialRepo WebAuthn 凭据仓储。
//
// 一个用户可以有多个凭据（多设备）。凭据 ID 由认证器生成，全库唯一，
// 断言登录时靠它反查归属。
type UserWebauthnCredentialRepo struct {
	entClient *entCrud.EntClient[*ent.Client]
	log       *log.Helper
}

func NewUserWebauthnCredentialRepo(ctx *bootstrap.Context, entClient *entCrud.EntClient[*ent.Client]) *UserWebauthnCredentialRepo {
	return &UserWebauthnCredentialRepo{
		entClient: entClient,
		log:       ctx.NewLoggerHelper("user-webauthn-credential/repo/mfa-core"),
	}
}

// strPtr 取可空字符串字段的值。
func strPtr(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// CredentialData 仓储层的凭据快照，与 ent 解耦（也便于单测构造）。
type CredentialData struct {
	CredentialID   string
	PublicKey      []byte
	SignCount      uint32
	Transports     []string
	AAGUID         string
	BackupEligible bool
	BackupState    bool
	DisplayName    string
}

// ListByUser 返回用户全部凭据。
func (r *UserWebauthnCredentialRepo) ListByUser(ctx context.Context, tenantID, userID int64) ([]*CredentialData, error) {
	rows, err := r.entClient.Client().UserWebauthnCredential.Query().
		Where(
			userwebauthncredential.TenantIDEQ(tenantID),
			userwebauthncredential.UserIDEQ(userID),
		).
		Order(ent.Asc(userwebauthncredential.FieldID)).
		All(ctx)
	if err != nil {
		r.log.Errorf("list webauthn credentials failed: %s", err.Error())
		return nil, fmt.Errorf("list webauthn credentials failed")
	}

	out := make([]*CredentialData, 0, len(rows))
	for _, row := range rows {
		out = append(out, &CredentialData{
			CredentialID:   row.CredentialID,
			PublicKey:      row.PublicKey,
			SignCount:      row.SignCount,
			Transports:     row.Transports,
			AAGUID:         strPtr(row.Aaguid),
			BackupEligible: row.BackupEligible,
			BackupState:    row.BackupState,
			DisplayName:    strPtr(row.DisplayName),
		})
	}
	return out, nil
}

// GetByCredentialID 按凭据 ID 反查归属；不存在返回 (nil, nil)。
func (r *UserWebauthnCredentialRepo) GetByCredentialID(ctx context.Context, credentialID string) (*CredentialData, int64, int64, error) {
	row, err := r.entClient.Client().UserWebauthnCredential.Query().
		Where(userwebauthncredential.CredentialIDEQ(credentialID)).
		Only(ctx)
	if err != nil {
		if ent.IsNotFound(err) {
			return nil, 0, 0, nil
		}
		r.log.Errorf("query webauthn credential failed: %s", err.Error())
		return nil, 0, 0, fmt.Errorf("query webauthn credential failed")
	}

	var uid, tid int64
	if row.UserID != nil {
		uid = *row.UserID
	}
	if row.TenantID != nil {
		tid = *row.TenantID
	}
	return &CredentialData{
		CredentialID:   row.CredentialID,
		PublicKey:      row.PublicKey,
		SignCount:      row.SignCount,
		Transports:     row.Transports,
		AAGUID:         strPtr(row.Aaguid),
		BackupEligible: row.BackupEligible,
		BackupState:    row.BackupState,
		DisplayName:    strPtr(row.DisplayName),
	}, uid, tid, nil
}

// Create 落库新凭据。同 ID 已存在时视为重复注册。
func (r *UserWebauthnCredentialRepo) Create(ctx context.Context, tenantID, userID int64, data *CredentialData) (int64, error) {
	builder := r.entClient.Client().UserWebauthnCredential.Create().
		SetTenantID(tenantID).
		SetUserID(userID).
		SetCredentialID(data.CredentialID).
		SetPublicKey(data.PublicKey).
		SetSignCount(data.SignCount).
		SetBackupEligible(data.BackupEligible).
		SetBackupState(data.BackupState)
	if len(data.Transports) > 0 {
		builder = builder.SetTransports(data.Transports)
	}
	if data.AAGUID != "" {
		builder = builder.SetAaguid(data.AAGUID)
	}
	if data.DisplayName != "" {
		builder = builder.SetDisplayName(data.DisplayName)
	}

	row, err := builder.Save(ctx)
	if err != nil {
		r.log.Errorf("create webauthn credential failed: %s", err.Error())
		return 0, fmt.Errorf("create webauthn credential failed")
	}
	return row.ID, nil
}

// UpdateAfterAssertion 断言成功后更新计数器与最近使用时间。
// 计数器回退说明凭据可能被克隆，交由调用方判定并告警。
func (r *UserWebauthnCredentialRepo) UpdateAfterAssertion(ctx context.Context, credentialID string, signCount uint32) error {
	_, err := r.entClient.Client().UserWebauthnCredential.Update().
		Where(userwebauthncredential.CredentialIDEQ(credentialID)).
		SetSignCount(signCount).
		SetLastUsedAt(time.Now()).
		Save(ctx)
	if err != nil {
		r.log.Errorf("update webauthn credential failed: %s", err.Error())
		return fmt.Errorf("update webauthn credential failed")
	}
	return nil
}

// Delete 删除一张凭据。
func (r *UserWebauthnCredentialRepo) Delete(ctx context.Context, tenantID, userID int64, credentialID string) (bool, error) {
	affected, err := r.entClient.Client().UserWebauthnCredential.Delete().
		Where(
			userwebauthncredential.TenantIDEQ(tenantID),
			userwebauthncredential.UserIDEQ(userID),
			userwebauthncredential.CredentialIDEQ(credentialID),
		).Exec(ctx)
	if err != nil {
		r.log.Errorf("delete webauthn credential failed: %s", err.Error())
		return false, fmt.Errorf("delete webauthn credential failed")
	}
	return affected > 0, nil
}

// Count 返回用户凭据数量。
func (r *UserWebauthnCredentialRepo) Count(ctx context.Context, tenantID, userID int64) int {
	n, err := r.entClient.Client().UserWebauthnCredential.Query().
		Where(
			userwebauthncredential.TenantIDEQ(tenantID),
			userwebauthncredential.UserIDEQ(userID),
		).Count(ctx)
	if err != nil {
		return 0
	}
	return n
}

// EncodeCredentialID / DecodeCredentialID 统一 base64url 无填充编解码，
// 与 WebAuthn 协议线上格式一致，避免前端/库之间格式错配。
func EncodeCredentialID(raw []byte) string {
	return base64.RawURLEncoding.EncodeToString(raw)
}

func DecodeCredentialID(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(s)
}

// DeleteAllForUser 删除某用户的全部凭据（解绑所有 Passkey 设备）。
func (r *UserWebauthnCredentialRepo) DeleteAllForUser(ctx context.Context, tenantID, userID int64) (bool, error) {
	affected, err := r.entClient.Client().UserWebauthnCredential.Delete().
		Where(
			userwebauthncredential.TenantIDEQ(tenantID),
			userwebauthncredential.UserIDEQ(userID),
		).Exec(ctx)
	if err != nil {
		r.log.Errorf("delete all webauthn credentials failed: %s", err.Error())
		return false, fmt.Errorf("delete all webauthn credentials failed")
	}
	return affected > 0, nil
}
