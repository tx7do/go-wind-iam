package data

import (
	"context"
	"time"

	"github.com/go-kratos/kratos/v2/log"

	entCrud "github.com/tx7do/go-crud/entgo"
	"github.com/tx7do/kratos-bootstrap/bootstrap"

	"go-wind-iam/app/core/service/internal/data/ent"
	"go-wind-iam/app/core/service/internal/data/ent/authorizationcode"
)

// AuthorizationCodeRepo OAuth2 授权码仓储。
//
// 协议运行时数据（短生命周期、一次性消费），非管理 CRUD 域，不做分页列表，
// 用直接 ent 调用而非泛型仓储骨架（与 application 等资源域的差异是有意为之）。
type AuthorizationCodeRepo struct {
	log       *log.Helper
	entClient *entCrud.EntClient[*ent.Client]
}

func NewAuthorizationCodeRepo(ctx *bootstrap.Context, entClient *entCrud.EntClient[*ent.Client]) *AuthorizationCodeRepo {
	return &AuthorizationCodeRepo{
		log:       ctx.NewLoggerHelper("authorization-code/repo/core-service"),
		entClient: entClient,
	}
}

// CodeRecord 授权码落库记录（协议运行时视图，不经 protobuf DTO）。
type CodeRecord struct {
	Code                string
	ClientID            string
	UserID              int64
	RedirectURI         string
	Scope               string
	CodeChallenge       *string
	CodeChallengeMethod *string
	Nonce               *string
	ExpiresAt           time.Time
	Used                bool
}

// Create 落一条授权码。
func (r *AuthorizationCodeRepo) Create(ctx context.Context, rec *CodeRecord) error {
	builder := r.entClient.Client().AuthorizationCode.Create().
		SetCode(rec.Code).
		SetClientID(rec.ClientID).
		SetUserID(rec.UserID).
		SetRedirectURI(rec.RedirectURI).
		SetScope(rec.Scope).
		SetExpiresAt(rec.ExpiresAt).
		SetUsed(false)

	if rec.CodeChallenge != nil {
		builder.SetCodeChallenge(*rec.CodeChallenge)
	}
	if rec.CodeChallengeMethod != nil {
		builder.SetCodeChallengeMethod(*rec.CodeChallengeMethod)
	}
	if rec.Nonce != nil {
		builder.SetNonce(*rec.Nonce)
	}

	if _, err := builder.Save(ctx); err != nil {
		r.log.Errorf("insert authorization code failed: %s", err.Error())
		return err
	}
	return nil
}

// GetByCode 按 code 取授权码记录。
func (r *AuthorizationCodeRepo) GetByCode(ctx context.Context, code string) (*CodeRecord, error) {
	entity, err := r.entClient.Client().AuthorizationCode.Query().
		Where(authorizationcode.CodeEQ(code)).
		Only(ctx)
	if err != nil {
		return nil, err
	}

	return &CodeRecord{
		Code:                entity.Code,
		ClientID:            entity.ClientID,
		UserID:              entity.UserID,
		RedirectURI:         entity.RedirectURI,
		Scope:               entity.Scope,
		CodeChallenge:       entity.CodeChallenge,
		CodeChallengeMethod: entity.CodeChallengeMethod,
		Nonce:               entity.Nonce,
		ExpiresAt:           entity.ExpiresAt,
		Used:                entity.Used,
	}, nil
}

// MarkUsedIfUnused 原子消费授权码（一次性语义）。
//
// Where 带 used=false 守卫：并发同码的两个 token 请求只有一个能把
// used 置 1（受影响行数=1），另一个受影响 0 行 → 按重放拒绝。
// 修复审计#3-1：原实现无条件 UPDATE，「先查后改」的并发窗口内同码可双花。
func (r *AuthorizationCodeRepo) MarkUsedIfUnused(ctx context.Context, code string) (bool, error) {
	n, err := r.entClient.Client().AuthorizationCode.Update().
		Where(
			authorizationcode.CodeEQ(code),
			authorizationcode.UsedEQ(false),
		).
		SetUsed(true).
		Save(ctx)
	if err != nil {
		return false, err
	}
	return n == 1, nil
}

// DeleteExpired 清理过期码（asynq 周期任务调用）。
func (r *AuthorizationCodeRepo) DeleteExpired(ctx context.Context) (int, error) {
	count, err := r.entClient.Client().AuthorizationCode.Delete().
		Where(authorizationcode.ExpiresAtLT(time.Now())).
		Exec(ctx)
	if err != nil {
		r.log.Errorf("delete expired authorization codes failed: %s", err.Error())
		return 0, err
	}
	return count, nil
}
