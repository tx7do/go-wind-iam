package data

import (
	"context"
	"encoding/base64"
	"fmt"
	"strings"
	"time"

	"entgo.io/ent/dialect/sql"
	"github.com/go-kratos/kratos/v2/log"
	"github.com/tx7do/kratos-bootstrap/bootstrap"

	paginationV1 "github.com/tx7do/go-crud/api/gen/go/pagination/v1"
	entCrud "github.com/tx7do/go-crud/entgo"

	"github.com/tx7do/go-utils/copierutil"
	"github.com/tx7do/go-utils/crypto"
	"github.com/tx7do/go-utils/mapper"
	"github.com/tx7do/go-utils/password"
	"github.com/tx7do/go-utils/trans"

	"go-wind-iam/app/core/service/internal/data/ent"
	"go-wind-iam/app/core/service/internal/data/ent/predicate"
	"go-wind-iam/app/core/service/internal/data/ent/usercredential"
	auth "go-wind-iam/pkg/middleware/auth"

	authenticationV1 "go-wind-iam/api/gen/go/authentication/service/v1"
	identityV1 "go-wind-iam/api/gen/go/identity/service/v1"

	"go-wind-iam/pkg/passwordpolicy"
)

type UserCredentialRepo struct {
	entClient *entCrud.EntClient[*ent.Client]
	log       *log.Helper

	mapper                  *mapper.CopierMapper[authenticationV1.UserCredential, ent.UserCredential]
	statusConverter         *mapper.EnumTypeConverter[authenticationV1.UserCredential_Status, usercredential.Status]
	identityTypeConverter   *mapper.EnumTypeConverter[authenticationV1.UserCredential_IdentityType, usercredential.IdentityType]
	credentialTypeConverter *mapper.EnumTypeConverter[authenticationV1.UserCredential_CredentialType, usercredential.CredentialType]

	passwordCrypto password.Crypto

	repository *entCrud.Repository[
		ent.UserCredentialQuery, ent.UserCredentialSelect,
		ent.UserCredentialCreate, ent.UserCredentialCreateBulk,
		ent.UserCredentialUpdate, ent.UserCredentialUpdateOne,
		ent.UserCredentialDelete,
		predicate.UserCredential,
		authenticationV1.UserCredential, ent.UserCredential,
	]
}

func NewUserCredentialRepo(ctx *bootstrap.Context, entClient *entCrud.EntClient[*ent.Client], passwordCrypto password.Crypto) *UserCredentialRepo {
	repo := &UserCredentialRepo{
		log:                     ctx.NewLoggerHelper("user-credentials/repo/core-service"),
		entClient:               entClient,
		passwordCrypto:          passwordCrypto,
		mapper:                  mapper.NewCopierMapper[authenticationV1.UserCredential, ent.UserCredential](),
		statusConverter:         mapper.NewEnumTypeConverter[authenticationV1.UserCredential_Status, usercredential.Status](authenticationV1.UserCredential_Status_name, authenticationV1.UserCredential_Status_value),
		identityTypeConverter:   mapper.NewEnumTypeConverter[authenticationV1.UserCredential_IdentityType, usercredential.IdentityType](authenticationV1.UserCredential_IdentityType_name, authenticationV1.UserCredential_IdentityType_value),
		credentialTypeConverter: mapper.NewEnumTypeConverter[authenticationV1.UserCredential_CredentialType, usercredential.CredentialType](authenticationV1.UserCredential_CredentialType_name, authenticationV1.UserCredential_CredentialType_value),
	}

	repo.init()

	return repo
}

func (r *UserCredentialRepo) init() {
	r.repository = entCrud.NewRepository[
		ent.UserCredentialQuery, ent.UserCredentialSelect,
		ent.UserCredentialCreate, ent.UserCredentialCreateBulk,
		ent.UserCredentialUpdate, ent.UserCredentialUpdateOne,
		ent.UserCredentialDelete,
		predicate.UserCredential,
		authenticationV1.UserCredential, ent.UserCredential,
	](r.mapper)

	r.mapper.AppendConverters(copierutil.NewTimeStringConverterPair())
	r.mapper.AppendConverters(copierutil.NewTimeTimestamppbConverterPair())

	r.mapper.AppendConverters(r.statusConverter.NewConverterPair())
	r.mapper.AppendConverters(r.identityTypeConverter.NewConverterPair())
	r.mapper.AppendConverters(r.credentialTypeConverter.NewConverterPair())
}

func (r *UserCredentialRepo) IsExist(ctx context.Context, id int64) (bool, error) {
	exist, err := r.entClient.Client().UserCredential.Query().
		Where(usercredential.IDEQ(id)).
		Exist(ctx)
	if err != nil {
		r.log.Errorf("query exist failed: %s", err.Error())
		return false, authenticationV1.ErrorInternalServerError("query exist failed")
	}
	return exist, nil
}

func (r *UserCredentialRepo) Count(ctx context.Context, whereCond []func(s *sql.Selector)) (int, error) {
	builder := r.entClient.Client().UserCredential.Query()
	if len(whereCond) != 0 {
		builder.Modify(whereCond...)
	}

	count, err := builder.Count(ctx)
	if err != nil {
		r.log.Errorf("query count failed: %s", err.Error())
		return 0, authenticationV1.ErrorInternalServerError("query count failed")
	}

	return count, nil
}

func (r *UserCredentialRepo) List(ctx context.Context, req *paginationV1.PagingRequest) (*authenticationV1.ListUserCredentialResponse, error) {
	if req == nil {
		return nil, authenticationV1.ErrorBadRequest("invalid parameter")
	}

	builder := r.entClient.Client().UserCredential.Query()

	ret, err := r.repository.ListWithPaging(ctx, builder, builder.Clone(), req)
	if err != nil {
		return nil, err
	}
	if ret == nil {
		return &authenticationV1.ListUserCredentialResponse{Total: 0, Items: nil}, nil
	}

	return &authenticationV1.ListUserCredentialResponse{
		Total: ret.Total,
		Items: ret.Items,
	}, nil
}

func (r *UserCredentialRepo) Create(ctx context.Context, req *authenticationV1.CreateUserCredentialRequest) (err error) {
	if req == nil || req.Data == nil {
		return identityV1.ErrorBadRequest("invalid parameter")
	}

	var tx *ent.Tx
	tx, err = r.entClient.Client().Tx(ctx)
	if err != nil {
		r.log.Errorf("start transaction failed: %s", err.Error())
		return identityV1.ErrorInternalServerError("start transaction failed")
	}
	defer func() {
		if err != nil {
			if rollbackErr := tx.Rollback(); rollbackErr != nil {
				r.log.Errorf("transaction rollback failed: %s", rollbackErr.Error())
			}
			return
		}
		if commitErr := tx.Commit(); commitErr != nil {
			r.log.Errorf("transaction commit failed: %s", commitErr.Error())
			err = identityV1.ErrorInternalServerError("transaction commit failed")
		}
	}()

	return r.CreateWithTx(ctx, tx, req.GetData())
}

func (r *UserCredentialRepo) CreateWithTx(ctx context.Context, tx *ent.Tx, data *authenticationV1.UserCredential) error {
	if data == nil {
		return authenticationV1.ErrorBadRequest("invalid request")
	}

	var err error

	if data.Credential != nil {
		var newCredential string
		newCredential, err = r.prepareCredential(ctx, r.credentialTypeConverter.ToEntity(data.CredentialType), data.GetCredential())
		if err != nil {
			// 口令策略（复杂度等）错误原样透传，便于前端给出可操作的提示
			r.log.Warnf("prepare new credential rejected: %s", err.Error())
			return err
		}
		data.Credential = trans.Ptr(newCredential)
	}

	builder := tx.UserCredential.Create()
	builder.
		SetUserID(data.GetUserId()).
		SetNillableTenantID(data.TenantId).
		SetNillableIdentityType(r.identityTypeConverter.ToEntity(data.IdentityType)).
		SetNillableIdentifier(data.Identifier).
		SetNillableCredentialType(r.credentialTypeConverter.ToEntity(data.CredentialType)).
		SetNillableCredential(data.Credential).
		SetNillableIsPrimary(data.IsPrimary).
		SetNillableStatus(r.statusConverter.ToEntity(data.Status)).
		SetNillableExtraInfo(data.ExtraInfo).
		SetNillableProvider(data.Provider).
		SetNillableProviderAccountID(data.ProviderAccountId).
		SetCreatedAt(time.Now())

	if err = builder.Exec(ctx); err != nil {
		r.log.Errorf("insert user credential failed: %s [%v]", err.Error(), data)
		return authenticationV1.ErrorInternalServerError("insert user credential failed")
	}

	return nil
}

func (r *UserCredentialRepo) Update(ctx context.Context, req *authenticationV1.UpdateUserCredentialRequest) error {
	if req == nil || req.Data == nil {
		return authenticationV1.ErrorBadRequest("invalid request")
	}

	// 如果不存在则创建
	if req.GetAllowMissing() {
		exist, err := r.IsExist(ctx, req.GetId())
		if err != nil {
			return err
		}
		if !exist {
			err = r.Create(ctx, &authenticationV1.CreateUserCredentialRequest{Data: req.Data})
			return err
		}
	}

	var err error

	if req.Data.Credential != nil {
		var newCredential string
		newCredential, err = r.prepareCredential(ctx, r.credentialTypeConverter.ToEntity(req.Data.CredentialType), req.Data.GetCredential())
		if err != nil {
			// 口令策略（复杂度等）错误原样透传，便于前端给出可操作的提示
			r.log.Warnf("prepare new credential rejected: %s", err.Error())
			return err
		}
		req.Data.Credential = trans.Ptr(newCredential)
	}

	builder := r.entClient.Client().UserCredential.Update()
	err = r.repository.UpdateX(ctx, builder, req.Data, req.GetUpdateMask(),
		func(dto *authenticationV1.UserCredential) {
			builder.
				SetNillableIdentityType(r.identityTypeConverter.ToEntity(req.Data.IdentityType)).
				SetNillableIdentifier(req.Data.Identifier).
				SetNillableCredentialType(r.credentialTypeConverter.ToEntity(req.Data.CredentialType)).
				SetNillableCredential(req.Data.Credential).
				SetNillableIsPrimary(req.Data.IsPrimary).
				SetNillableStatus(r.statusConverter.ToEntity(req.Data.Status)).
				SetNillableExtraInfo(req.Data.ExtraInfo).
				SetNillableProvider(req.Data.Provider).
				SetNillableProviderAccountID(req.Data.ProviderAccountId).
				SetUpdatedAt(time.Now())
		},
		func(s *sql.Selector) {
			s.Where(sql.EQ(usercredential.FieldID, req.GetId()))
		},
	)

	return err
}

func (r *UserCredentialRepo) Delete(ctx context.Context, id int64) error {
	builder := r.entClient.Client().UserCredential.Delete()
	builder.Where(usercredential.IDEQ(id))
	if affected, err := builder.Exec(ctx); err != nil {
		if ent.IsNotFound(err) {
			return authenticationV1.ErrorNotFound("user credential not found")
		}

		r.log.Errorf("delete one data failed: %s", err.Error())

		return authenticationV1.ErrorInternalServerError("delete one data failed")
	} else {
		if affected == 0 {
			return authenticationV1.ErrorNotFound("user credential not found")
		} else {
			return nil
		}
	}
}

func (r *UserCredentialRepo) DeleteByUserId(ctx context.Context, userId int64) error {
	builder := r.entClient.Client().UserCredential.Delete()
	builder.Where(usercredential.UserIDEQ(userId))
	if affected, err := builder.Exec(ctx); err != nil {
		if ent.IsNotFound(err) {
			return authenticationV1.ErrorNotFound("user credential not found")
		}

		r.log.Errorf("delete one data failed: %s", err.Error())

		return authenticationV1.ErrorInternalServerError("delete one data failed")
	} else {
		if affected == 0 {
			return authenticationV1.ErrorNotFound("user credential not found")
		} else {
			return nil
		}
	}
}

func (r *UserCredentialRepo) DeleteByIdentifier(ctx context.Context, identityType authenticationV1.UserCredential_IdentityType, identifier string) error {
	builder := r.entClient.Client().UserCredential.Delete()
	builder.Where(
		usercredential.IdentityTypeEQ(*r.identityTypeConverter.ToEntity(&identityType)),
		usercredential.IdentifierEQ(identifier),
	)
	if affected, err := builder.Exec(ctx); err != nil {
		if ent.IsNotFound(err) {
			return authenticationV1.ErrorNotFound("user credential not found")
		}

		r.log.Errorf("delete one data failed: %s", err.Error())

		return authenticationV1.ErrorInternalServerError("delete one data failed")
	} else {
		if affected == 0 {
			return authenticationV1.ErrorNotFound("user credential not found")
		} else {
			return nil
		}
	}
}

func (r *UserCredentialRepo) Get(ctx context.Context, req *authenticationV1.GetUserCredentialRequest) (*authenticationV1.UserCredential, error) {
	if req == nil {
		return nil, authenticationV1.ErrorBadRequest("invalid parameter")
	}

	builder := r.entClient.Client().UserCredential.Query()

	var whereCond []func(s *sql.Selector)
	switch req.QueryBy.(type) {
	default:
	case *authenticationV1.GetUserCredentialRequest_Id:
		whereCond = append(whereCond, usercredential.IDEQ(req.GetId()))
	}

	dto, err := r.repository.Get(ctx, builder, req.GetViewMask(), whereCond...)
	if err != nil {
		return nil, err
	}

	return dto, err
}

// GetEnabledTotpSecretByUserID 取用户已启用的 TOTP 凭证 secret（OIDC 登录页二段式校验用；
// 无绑定返回空串。secret 经全局加密器落库的解密在调用方按需处理）。
func (r *UserCredentialRepo) GetEnabledTotpSecretByUserID(ctx context.Context, userID int64) (string, error) {
	entity, err := r.entClient.Client().UserCredential.Query().
		Where(
			usercredential.UserIDEQ(userID),
			usercredential.CredentialTypeEQ(usercredential.CredentialTypeTOTP),
			usercredential.StatusEQ(usercredential.StatusEnabled),
		).
		Only(ctx)
	if err != nil {
		if ent.IsNotFound(err) {
			return "", nil
		}
		r.log.Errorf("query totp credential failed: %s", err.Error())
		return "", authenticationV1.ErrorInternalServerError("query totp credential failed")
	}
	if entity.Credential == nil {
		return "", nil
	}
	return *entity.Credential, nil
}

func (r *UserCredentialRepo) GetByIdentifier(ctx context.Context, req *authenticationV1.GetUserCredentialByIdentifierRequest) (*authenticationV1.UserCredential, error) {
	builder := r.entClient.Client().UserCredential.Query()

	builder.Where(
		usercredential.IdentityTypeEQ(*r.identityTypeConverter.ToEntity(trans.Ptr(req.GetIdentityType()))),
		usercredential.IdentifierEQ(req.GetIdentifier()),
	)

	entity, err := builder.Only(ctx)
	if err != nil {
		if ent.IsNotFound(err) {
			return nil, authenticationV1.ErrorNotFound("user credential not found")
		}

		r.log.Errorf("query one data failed: %s", err.Error())

		return nil, authenticationV1.ErrorInternalServerError("query data failed")
	}

	return r.mapper.ToDTO(entity), nil
}

func (r *UserCredentialRepo) VerifyCredential(ctx context.Context, req *authenticationV1.VerifyCredentialRequest) (*authenticationV1.VerifyCredentialResponse, error) {
	if req.GetNeedDecrypt() {
		// 解密密码
		bytesPass, err := base64.StdEncoding.DecodeString(req.GetCredential())
		if err != nil {
			r.log.Errorf("decode base64 credential failed: %s", err.Error())
			return nil, authenticationV1.ErrorBadRequest("invalid credential format")
		}
		plainPassword, err := crypto.AesDecrypt(bytesPass, crypto.DefaultAESKey, nil)
		if err != nil {
			r.log.Errorf("decrypt credential failed: %s", err.Error())
			return nil, authenticationV1.ErrorBadRequest("decrypt credential failed")
		}

		req.Credential = string(plainPassword)
	}

	entity, err := r.entClient.Client().UserCredential.Query().
		Select(usercredential.FieldCredentialType, usercredential.FieldCredential, usercredential.FieldStatus).
		Where(
			usercredential.IdentityTypeEQ(*r.identityTypeConverter.ToEntity(trans.Ptr(req.GetIdentityType()))),
			usercredential.IdentifierEQ(req.GetIdentifier()),
		).
		Only(ctx)
	if err != nil {
		if ent.IsNotFound(err) {
			return nil, authenticationV1.ErrorUserNotFound("user not found")
		}

		r.log.Errorf("query one data failed: %s", err.Error())

		return nil, authenticationV1.ErrorServiceUnavailable("db error")
	}

	if *entity.Status != usercredential.StatusEnabled {
		return nil, authenticationV1.ErrorUserFreeze("account has freeze")
	}

	if !r.verifyCredential(entity.CredentialType, req.GetCredential(), *entity.Credential) {
		return nil, authenticationV1.ErrorInvalidPassword("incorrect password")
	}

	return &authenticationV1.VerifyCredentialResponse{
		Success: true,
	}, nil
}

func (r *UserCredentialRepo) verifyCredential(credentialType *usercredential.CredentialType, plainCredential, targetCredential string) bool {
	if credentialType == nil || plainCredential == "" {
		return false
	}

	switch *credentialType {
	case usercredential.CredentialTypePasswordHash:
		ok, err := r.passwordCrypto.Verify(plainCredential, targetCredential)
		if err != nil {
			r.log.Errorf("verify password failed: %s", err.Error())
			return false
		}
		return ok
	default:
		return plainCredential == targetCredential
	}
}

func (r *UserCredentialRepo) prepareCredential(ctx context.Context, credentialType *usercredential.CredentialType, plainCredential string) (string, error) {
	var newCredential string
	switch *credentialType {
	case usercredential.CredentialTypePasswordHash:
		// 密码策略：哈希前对明文做复杂度校验（覆盖创建/修改/重置全部路径）。
		// 策略来自 authenticator.yaml 的 password_policy 段（管理台可改，现读现校验），
		// 未配置时基线=最小长度 8。
		tenantID := int64(0)
		if op, opErr := auth.FromContext(ctx); opErr == nil && op != nil {
			tenantID = int64(op.GetTenantId())
		}
		if violations := passwordpolicy.ValidatePasswordForTenant(tenantID, plainCredential); len(violations) > 0 {
			return "", authenticationV1.ErrorBadRequest(
				"password policy: %s", strings.Join(violations, "; "))
		}
		var err error
		// 加密明文密码
		newCredential, err = r.passwordCrypto.Encrypt(plainCredential)
		if err != nil {
			r.log.Errorf("hash new password failed: %s", err.Error())
			return "", authenticationV1.ErrorBadRequest("hash new password failed")
		}

	default:
		newCredential = plainCredential
	}

	return newCredential, nil
}

// ChangeCredential 修改认证信息
func (r *UserCredentialRepo) ChangeCredential(ctx context.Context, req *authenticationV1.ChangeCredentialRequest) error {
	if req.GetNeedDecrypt() {
		// 解密旧密码
		oldBytes, err := base64.StdEncoding.DecodeString(req.GetOldCredential())
		if err != nil {
			r.log.Errorf("decode base64 old credential failed: %s", err.Error())
			return authenticationV1.ErrorBadRequest("invalid old credential format")
		}
		oldPlain, err := crypto.AesDecrypt(oldBytes, crypto.DefaultAESKey, nil)
		if err != nil {
			r.log.Errorf("decrypt old credential failed: %s", err.Error())
			return authenticationV1.ErrorBadRequest("decrypt old credential failed")
		}
		req.OldCredential = string(oldPlain)

		// 解密新密码。base64/AES 错误不能吞掉，否则解密失败会把空串/垃圾串当成
		// 新口令哈希存储，导致后续登录恒失败且难以排查。
		newBytes, err := base64.StdEncoding.DecodeString(req.GetNewCredential())
		if err != nil {
			r.log.Errorf("decode base64 new credential failed: %s", err.Error())
			return authenticationV1.ErrorBadRequest("invalid new credential format")
		}
		newPlain, err := crypto.AesDecrypt(newBytes, crypto.DefaultAESKey, nil)
		if err != nil {
			r.log.Errorf("decrypt new credential failed: %s", err.Error())
			return authenticationV1.ErrorBadRequest("decrypt new credential failed")
		}
		req.NewCredential = string(newPlain)
	}

	entity, err := r.entClient.Client().UserCredential.
		Query().
		Select(
			usercredential.FieldCredentialType,
			usercredential.FieldCredential,
		).
		Where(
			usercredential.IdentityTypeEQ(*r.identityTypeConverter.ToEntity(trans.Ptr(req.GetIdentityType()))),
			usercredential.IdentifierEQ(req.GetIdentifier()),
		).
		Only(ctx)
	if err != nil {
		r.log.Errorf("query one data failed: %s", err.Error())
		return authenticationV1.ErrorInternalServerError("query one data failed")
	}

	if entity.CredentialType == nil {
		return authenticationV1.ErrorNotFound("user credential not found")
	}

	// 验证旧认证信息
	if !r.verifyCredential(entity.CredentialType, req.GetOldCredential(), *entity.Credential) {
		return authenticationV1.ErrorBadRequest("invalid old password")
	}

	// 新凭据必须取 NewCredential 生成；此前误用 OldCredential，
	// 导致改密后旧密码照旧可用、新密码永不生效
	var newCredential string
	newCredential, err = r.prepareCredential(ctx, entity.CredentialType, req.GetNewCredential())
	if err != nil {
		r.log.Errorf("prepare new credential failed: %s", err.Error())
		// prepareCredential 产出的是已带原因的 kratos 错误（密码策略违规等），
		// 直接透传，保证调用方看到具体违规项而非笼统失败。
		return err
	}

	if newCredential == "" {
		return authenticationV1.ErrorBadRequest("new credential cannot be empty")
	}

	builder := r.entClient.Client().UserCredential.Update()
	builder.Where(
		usercredential.IdentityTypeEQ(*r.identityTypeConverter.ToEntity(trans.Ptr(req.GetIdentityType()))),
		usercredential.IdentifierEQ(req.GetIdentifier()),
	)
	builder.
		SetCredential(newCredential).
		SetUpdatedAt(time.Now())
	if err = builder.Exec(ctx); err != nil {
		r.log.Errorf("update one data failed: %s", err.Error())
		return authenticationV1.ErrorInternalServerError("update data failed")
	}

	return nil
}

// ResetCredential 修改认证信息
func (r *UserCredentialRepo) ResetCredential(ctx context.Context, req *authenticationV1.ResetCredentialRequest) error {
	if req.GetNeedDecrypt() {
		// 解密新密码。base64/AES 错误不能吞掉，否则解密失败会把空串/垃圾串当成
		// 新口令哈希存储，导致后续登录恒失败且难以排查。
		newBytes, err := base64.StdEncoding.DecodeString(req.GetNewCredential())
		if err != nil {
			r.log.Errorf("decode base64 new credential failed: %s", err.Error())
			return authenticationV1.ErrorBadRequest("invalid new credential format")
		}
		newPlain, err := crypto.AesDecrypt(newBytes, crypto.DefaultAESKey, nil)
		if err != nil {
			r.log.Errorf("decrypt new credential failed: %s", err.Error())
			return authenticationV1.ErrorBadRequest("decrypt new credential failed")
		}
		req.NewCredential = string(newPlain)
	}

	entity, err := r.entClient.Client().UserCredential.
		Query().
		Select(
			usercredential.FieldCredentialType,
		).
		Where(
			usercredential.IdentityTypeEQ(*r.identityTypeConverter.ToEntity(trans.Ptr(req.GetIdentityType()))),
			usercredential.IdentifierEQ(req.GetIdentifier()),
		).
		Only(ctx)
	if err != nil {
		r.log.Errorf("query one data failed: %s", err.Error())
		return authenticationV1.ErrorInternalServerError("query one data failed")
	}

	if entity.CredentialType == nil {
		return authenticationV1.ErrorNotFound("user credential not found")
	}

	var newCredential string
	newCredential, err = r.prepareCredential(ctx, entity.CredentialType, req.GetNewCredential())
	if err != nil {
		r.log.Errorf("prepare new credential failed: %s", err.Error())
		// prepareCredential 产出的是已带原因的 kratos 错误（密码策略违规等），
		// 直接透传，保证调用方看到具体违规项而非笼统失败。
		return err
	}

	if newCredential == "" {
		return authenticationV1.ErrorBadRequest("new credential cannot be empty")
	}

	builder := r.entClient.Client().UserCredential.Update()
	builder.Where(
		usercredential.IdentityTypeEQ(*r.identityTypeConverter.ToEntity(trans.Ptr(req.GetIdentityType()))),
		usercredential.IdentifierEQ(req.GetIdentifier()),
	)
	builder.
		SetCredential(newCredential).
		SetUpdatedAt(time.Now())
	if err = builder.Exec(ctx); err != nil {
		r.log.Errorf("update one data failed: %s", err.Error())
		return authenticationV1.ErrorInternalServerError("update data failed")
	}

	return nil
}

// UpdatePasswordByUserID 按用户 ID 更新密码凭证（找回密码/自助注册场景）。
//
// 定位该用户的 USERNAME + PASSWORD_HASH 凭证；不存在时创建一条。
// 密码复杂度校验与加密走 prepareCredential（与创建/修改路径一致）。
func (r *UserCredentialRepo) UpdatePasswordByUserID(ctx context.Context, userID int64, plainPassword string) error {
	if userID <= 0 {
		return authenticationV1.ErrorBadRequest("invalid user id")
	}

	hashed, err := r.prepareCredential(ctx, trans.Ptr(usercredential.CredentialTypePasswordHash), plainPassword)
	if err != nil {
		return err
	}

	entities, err := r.entClient.Client().UserCredential.Query().
		Where(
			usercredential.UserIDEQ(userID),
			usercredential.IdentityTypeEQ(usercredential.IdentityTypeUsername),
			usercredential.CredentialTypeEQ(usercredential.CredentialTypePasswordHash),
		).
		Limit(1).
		All(ctx)
	if err != nil {
		r.log.Errorf("query user credential by user id failed: %s", err.Error())
		return authenticationV1.ErrorInternalServerError("query user credential failed")
	}

	if len(entities) == 0 {
		// 该用户没有密码凭证（如纯联邦用户）：新建一条
		entity, createErr := r.entClient.Client().UserCredential.Create().
			SetUserID(userID).
			SetIdentityType(usercredential.IdentityTypeUsername).
			SetIdentifier(fmt.Sprintf("user%d", userID)).
			SetCredentialType(usercredential.CredentialTypePasswordHash).
			SetCredential(hashed).
			SetIsPrimary(true).
			SetStatus(usercredential.StatusEnabled).
			Save(ctx)
		if createErr != nil {
			r.log.Errorf("create password credential failed: %s", createErr.Error())
			return authenticationV1.ErrorInternalServerError("create password credential failed")
		}
		_ = entity
		return nil
	}

	if err = r.entClient.Client().UserCredential.UpdateOneID(entities[0].ID).
		SetCredential(hashed).
		SetStatus(usercredential.StatusEnabled).
		SetUpdatedAt(time.Now()).
		Exec(ctx); err != nil {
		r.log.Errorf("update password credential failed: %s", err.Error())
		return authenticationV1.ErrorInternalServerError("update password credential failed")
	}

	return nil
}
