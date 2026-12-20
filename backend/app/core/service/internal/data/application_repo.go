package data

import (
	"context"
	"os"
	"time"

	"entgo.io/ent/dialect/sql"
	"github.com/go-kratos/kratos/v2/log"

	"github.com/tx7do/kratos-bootstrap/bootstrap"

	paginationV1 "github.com/tx7do/go-crud/api/gen/go/pagination/v1"
	entCrud "github.com/tx7do/go-crud/entgo"
	"github.com/tx7do/go-crud/entgo/field"

	"github.com/tx7do/go-utils/copierutil"
	"github.com/tx7do/go-utils/mapper"
	"github.com/tx7do/go-utils/trans"

	"go-wind-iam/app/core/service/internal/data/ent"
	"go-wind-iam/app/core/service/internal/data/ent/application"
	"go-wind-iam/app/core/service/internal/data/ent/predicate"

	applicationV1 "go-wind-iam/api/gen/go/application/service/v1"
	auth "go-wind-iam/pkg/middleware/auth"
)

type ApplicationRepo struct {
	entClient *entCrud.EntClient[*ent.Client]
	log       *log.Helper

	mapper *mapper.CopierMapper[applicationV1.Application, ent.Application]

	repository *entCrud.Repository[
		ent.ApplicationQuery, ent.ApplicationSelect,
		ent.ApplicationCreate, ent.ApplicationCreateBulk,
		ent.ApplicationUpdate, ent.ApplicationUpdateOne,
		ent.ApplicationDelete,
		predicate.Application,
		applicationV1.Application, ent.Application,
	]
}

func NewApplicationRepo(ctx *bootstrap.Context, entClient *entCrud.EntClient[*ent.Client]) *ApplicationRepo {
	repo := &ApplicationRepo{
		log:       ctx.NewLoggerHelper("application/repo/core-service"),
		entClient: entClient,
		mapper:    mapper.NewCopierMapper[applicationV1.Application, ent.Application](),
	}

	repo.init()

	return repo
}

func (r *ApplicationRepo) init() {
	r.repository = entCrud.NewRepository[
		ent.ApplicationQuery, ent.ApplicationSelect,
		ent.ApplicationCreate, ent.ApplicationCreateBulk,
		ent.ApplicationUpdate, ent.ApplicationUpdateOne,
		ent.ApplicationDelete,
		predicate.Application,
		applicationV1.Application, ent.Application,
	](r.mapper)

	r.mapper.AppendConverters(copierutil.NewTimeStringConverterPair())
	r.mapper.AppendConverters(copierutil.NewTimeTimestamppbConverterPair())
}

func (r *ApplicationRepo) Count(ctx context.Context, req *paginationV1.PagingRequest) (int, error) {
	builder := r.entClient.Client().Application.Query()

	whereSelectors, _, _ := r.repository.BuildListSelectorWithPaging(builder, req)
	if len(whereSelectors) != 0 {
		builder.Modify(whereSelectors...)
	}

	count, err := builder.Count(ctx)
	if err != nil {
		r.log.Errorf("query application count failed: %s", err.Error())
		return 0, applicationV1.ErrorInternalServerError("query count failed")
	}

	return count, nil
}

func (r *ApplicationRepo) List(ctx context.Context, req *paginationV1.PagingRequest) (*applicationV1.ListApplicationResponse, error) {
	if req == nil {
		return nil, applicationV1.ErrorBadRequest("invalid parameter")
	}

	builder := r.entClient.Client().Application.Query()
	countBuilder := r.entClient.Client().Application.Query()

	whereSelectors, _, err := r.repository.BuildListSelectorWithPaging(builder, req)
	if err != nil {
		r.log.Errorf("parse list param error [%s]", err.Error())
		return nil, applicationV1.ErrorBadRequest("invalid query parameter")
	}

	entities, err := builder.All(ctx)
	if err != nil {
		r.log.Errorf("query application list failed: %s", err.Error())
		return nil, applicationV1.ErrorInternalServerError("query application list failed")
	}

	dtos := make([]*applicationV1.Application, 0, len(entities))
	for _, entity := range entities {
		dto := r.mapper.ToDTO(entity)
		dto.HasClientSecret = trans.Ptr(entity.ClientSecretHash != nil && *entity.ClientSecretHash != "")
		dtos = append(dtos, dto)
	}

	if len(whereSelectors) != 0 {
		countBuilder.Modify(whereSelectors...)
	}
	count, err := countBuilder.Count(ctx)
	if err != nil {
		r.log.Errorf("query application count failed: %s", err.Error())
		return nil, applicationV1.ErrorInternalServerError("query count failed")
	}

	return &applicationV1.ListApplicationResponse{
		Total: int64(count),
		Items: dtos,
	}, nil
}

func (r *ApplicationRepo) IsExist(ctx context.Context, id int64) (bool, error) {
	exist, err := r.entClient.Client().Application.Query().
		Where(application.IDEQ(id)).
		Exist(ctx)
	if err != nil {
		r.log.Errorf("query exist failed: %s", err.Error())
		return false, applicationV1.ErrorInternalServerError("query exist failed")
	}
	return exist, nil
}

func (r *ApplicationRepo) Get(ctx context.Context, req *applicationV1.GetApplicationRequest) (*applicationV1.Application, error) {
	if req == nil {
		return nil, applicationV1.ErrorBadRequest("invalid parameter")
	}

	builder := r.entClient.Client().Application.Query()

	var whereCond []func(s *sql.Selector)
	switch req.QueryBy.(type) {
	default:
	case *applicationV1.GetApplicationRequest_Id:
		whereCond = append(whereCond, application.IDEQ(req.GetId()))

	case *applicationV1.GetApplicationRequest_ClientId:
		whereCond = append(whereCond, application.ClientIDEQ(req.GetClientId()))
	}

	if len(whereCond) > 0 {
		builder.Modify(whereCond...)
	}

	viewMask := req.GetViewMask()
	field.NormalizeFieldMaskPaths(viewMask)
	if viewMask != nil && len(viewMask.GetPaths()) > 0 {
		builder.Select(viewMask.GetPaths()...)
	}

	entity, err := builder.Only(ctx)
	if err != nil {
		return nil, err
	}

	dto := r.mapper.ToDTO(entity)
	dto.HasClientSecret = trans.Ptr(entity.ClientSecretHash != nil && *entity.ClientSecretHash != "")

	return dto, nil
}

func (r *ApplicationRepo) Create(ctx context.Context, data *applicationV1.Application, clientSecretHash string) (*applicationV1.Application, error) {
	if data == nil {
		return nil, applicationV1.ErrorBadRequest("invalid parameter")
	}

	builder := r.entClient.Client().Application.Create().
		SetNillableTenantID(data.TenantId).
		SetName(data.GetName()).
		SetClientID(data.GetClientId()).
		SetClientSecretHash(clientSecretHash).
		SetRedirectUris(data.RedirectUris).
		SetGrantTypes(data.GrantTypes).
		SetScopes(data.Scopes).
		SetNillableLogoURL(data.LogoUrl).
		SetNillableDescription(data.Description).
		SetNillableStatus(data.Status).
		SetNillableRemark(data.Remark).
		SetNillableBackchannelLogoutURI(data.BackchannelLogoutUri).
		SetNillableFrontchannelLogoutURI(data.FrontchannelLogoutUri).
		SetNillableCustomClaimsJSON(data.CustomClaimsJson).
		SetNillableSamlConfigJSON(data.SamlConfigJson).
		SetNillableCreatedBy(data.CreatedBy).
		SetCreatedAt(time.Now())

	ret, err := builder.Save(ctx)
	if err != nil {
		r.log.Errorf("insert application failed: %s", err.Error())
		return nil, applicationV1.ErrorInternalServerError("insert application failed")
	}
	return r.mapper.ToDTO(ret), nil
}

func (r *ApplicationRepo) Update(ctx context.Context, req *applicationV1.UpdateApplicationRequest) error {
	if req == nil || req.Data == nil {
		return applicationV1.ErrorBadRequest("invalid parameter")
	}
	if req.GetId() == 0 {
		return applicationV1.ErrorBadRequest("id is required")
	}

	builder := r.entClient.Client().Application.Update()
	err := r.repository.UpdateX(ctx, builder, req.Data, req.GetUpdateMask(),
		func(dto *applicationV1.Application) {
			builder.
				SetNillableName(req.Data.Name).
				SetNillableLogoURL(req.Data.LogoUrl).
				SetNillableDescription(req.Data.Description).
				SetNillableStatus(req.Data.Status).
				SetNillableRemark(req.Data.Remark).
				SetNillableUpdatedBy(req.Data.UpdatedBy).
				SetUpdatedAt(time.Now())
			if req.Data.RedirectUris != nil {
				builder.SetRedirectUris(req.Data.RedirectUris)
			}
			if req.Data.GrantTypes != nil {
				builder.SetGrantTypes(req.Data.GrantTypes)
			}
			if req.Data.Scopes != nil {
				builder.SetScopes(req.Data.Scopes)
			}
			if req.Data.BackchannelLogoutUri != nil {
				builder.SetBackchannelLogoutURI(*req.Data.BackchannelLogoutUri)
			}
			if req.Data.FrontchannelLogoutUri != nil {
				builder.SetFrontchannelLogoutURI(*req.Data.FrontchannelLogoutUri)
			}
			if req.Data.CustomClaimsJson != nil {
				builder.SetNillableCustomClaimsJSON(req.Data.CustomClaimsJson)
			}
			if req.Data.SamlConfigJson != nil {
				builder.SetNillableSamlConfigJSON(req.Data.SamlConfigJson)
			}
		},
		func(s *sql.Selector) {
			s.Where(sql.EQ(application.FieldID, req.GetId()))
		},
	)

	return err
}

func (r *ApplicationRepo) Delete(ctx context.Context, req *applicationV1.DeleteApplicationRequest) error {
	if req == nil {
		return applicationV1.ErrorBadRequest("invalid parameter")
	}

	// 软删：置 deleted_at/deleted_by（回收站可恢复；查询被 RecyclableInterceptor
	// 自动过滤——协议运行时按 client_id 取应用同样看不到已删应用，令牌流程即拒）。
	now := time.Now()
	deleter := int64(0)
	if op, opErr := auth.FromContext(ctx); opErr == nil && op != nil {
		deleter = op.UserId
	}

	affected, err := r.entClient.Client().Application.Update().
		Where(
			application.IDEQ(req.GetId()),
			application.DeletedAtIsNil(), // 已软删的行幂等拒绝
		).
		SetDeletedAt(now).
		SetDeletedBy(deleter).
		SetUpdatedAt(now).
		Save(ctx)
	if err != nil {
		r.log.Errorf("soft delete application failed: %s", err.Error())
		return applicationV1.ErrorInternalServerError("delete application failed")
	}
	if affected == 0 {
		return applicationV1.ErrorNotFound("application not found")
	}

	return nil
}

// GetByClientID 协议运行时取应用（authorize/token 流程用；不过 pagination）。
func (r *ApplicationRepo) GetByClientID(ctx context.Context, clientID string) (*ent.Application, error) {
	return r.entClient.Client().Application.Query().
		Where(application.ClientIDEQ(clientID)).
		Only(ctx)
}

// UpdateClientSecretHash 重置客户端密钥哈希（ResetClientSecret 流程用）。
func (r *ApplicationRepo) UpdateClientSecretHash(ctx context.Context, id int64, hash string) error {
	return r.entClient.Client().Application.UpdateOneID(id).
		SetClientSecretHash(hash).
		SetUpdatedAt(time.Now()).
		Exec(ctx)
}

// ═══════════════ 动态客户端注册（RFC 7591/7592 专用） ═══════════════
// 刻意不走管理台 DTO/proto：registration_token_hash 是内部凭据哈希，
// 不进 copier 映射即不进任何管理端响应。

// DynamicClientRow 动态注册读路径的窄投影（不含 hash 原文）。
type DynamicClientRow struct {
	ID                   int64
	TenantID             int64
	ClientID             string
	ClientSecretHash     string
	ClientName           string
	RedirectUris         []string
	GrantTypes           []string
	Scopes               []string
	TokenEndpointAuth    string
	RegistrationTokenSet bool
	Status               string
}

// CreateDynamicClient 动态注册建行：client_id/secret hash/注册令牌 hash 一次写入。
// token_endpoint_auth_method 无独立列——机密性由 clientSecretHash 是否为空表达
// （空即 public client，响应侧据此回填 none）。
func (r *ApplicationRepo) CreateDynamicClient(
	ctx context.Context,
	clientID, name, clientSecretHash, registrationTokenHash string,
	redirectUris, grantTypes, scopes []string,
) (*DynamicClientRow, error) {
	if name == "" {
		name = "dcr-" + clientID
	}
	builder := r.entClient.Client().Application.Create().
		SetName(name).
		SetClientID(clientID).
		SetClientSecretHash(clientSecretHash).
		SetRedirectUris(redirectUris).
		SetGrantTypes(grantTypes).
		SetScopes(scopes).
		SetStatus("ON").
		SetCreatedAt(time.Now())
	if registrationTokenHash != "" {
		builder = builder.SetRegistrationTokenHash(registrationTokenHash)
	}
	ret, err := builder.Save(ctx)
	if err != nil {
		return nil, err
	}
	return DynamicRowOf(ret), nil
}

// GetDynamicClient 按 client_id 读动态注册投影；非动态注册行(registration_token_hash
// 空)返回 ErrNotExist——管理端点不得操作手工建的应用。
func (r *ApplicationRepo) GetDynamicClient(ctx context.Context, clientID string) (*DynamicClientRow, error) {
	row, err := r.GetByClientID(ctx, clientID)
	if err != nil {
		return nil, err
	}
	if row.RegistrationTokenHash == nil || *row.RegistrationTokenHash == "" {
		return nil, os.ErrNotExist
	}
	return DynamicRowOf(row), nil
}

// UpdateDynamicClient 动态注册更新（仅白名单字段；name/status 不在 DCR 可改域）。
func (r *ApplicationRepo) UpdateDynamicClient(
	ctx context.Context, clientID string,
	redirectUris, grantTypes, scopes []string,
) error {
	return r.entClient.Client().Application.Update().
		Where(application.ClientIDEQ(clientID)).
		SetRedirectUris(redirectUris).
		SetGrantTypes(grantTypes).
		SetScopes(scopes).
		SetUpdatedAt(time.Now()).
		Exec(ctx)
}

// DeleteDynamicClient 软删动态注册的应用（RFC 7592 §2.5）。
func (r *ApplicationRepo) DeleteDynamicClient(ctx context.Context, clientID string) error {
	now := time.Now()
	return r.entClient.Client().Application.Update().
		Where(application.ClientIDEQ(clientID)).
		SetDeletedAt(now).
		SetUpdatedAt(now).
		Exec(ctx)
}

// DynamicRowOf ent 行 → 窄投影（导出：service 层 DCR 校验复用）。
func DynamicRowOf(row *ent.Application) *DynamicClientRow {
	tokenSet := row.RegistrationTokenHash != nil && *row.RegistrationTokenHash != ""
	secretHash := ""
	if row.ClientSecretHash != nil {
		secretHash = *row.ClientSecretHash
	}
	auth := "client_secret_basic"
	if secretHash == "" {
		auth = "none"
	}
	status := "ON"
	if row.Status != nil {
		status = *row.Status
	}
	var tenantID int64
	if row.TenantID != nil {
		tenantID = *row.TenantID
	}
	return &DynamicClientRow{
		ID:                   row.ID,
		TenantID:             tenantID,
		ClientID:             row.ClientID,
		ClientSecretHash:     secretHash,
		ClientName:           row.Name,
		RedirectUris:         row.RedirectUris,
		GrantTypes:           row.GrantTypes,
		Scopes:               row.Scopes,
		TokenEndpointAuth:    auth,
		RegistrationTokenSet: tokenSet,
		Status:               status,
	}
}
