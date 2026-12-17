package data

import (
	"context"

	"time"

	"entgo.io/ent/dialect/sql"
	"github.com/go-kratos/kratos/v2/log"
	"github.com/tx7do/kratos-bootstrap/bootstrap"

	paginationV1 "github.com/tx7do/go-crud/api/gen/go/pagination/v1"
	entCrud "github.com/tx7do/go-crud/entgo"

	"go-wind-iam/app/core/service/internal/data/ent"
	"go-wind-iam/app/core/service/internal/data/ent/api"
	"go-wind-iam/app/core/service/internal/data/ent/predicate"

	"github.com/tx7do/go-utils/copierutil"
	"github.com/tx7do/go-utils/mapper"

	resourceV1 "go-wind-iam/api/gen/go/resource/service/v1"
)

type ApiRepo struct {
	entClient *entCrud.EntClient[*ent.Client]
	log       *log.Helper

	mapper          *mapper.CopierMapper[resourceV1.Api, ent.Api]
	scopeConverter  *mapper.EnumTypeConverter[resourceV1.Api_Scope, api.Scope]
	statusConverter *mapper.EnumTypeConverter[resourceV1.Api_Status, api.Status]

	repository *entCrud.Repository[
		ent.APIQuery, ent.APISelect,
		ent.APICreate, ent.APICreateBulk,
		ent.APIUpdate, ent.APIUpdateOne,
		ent.APIDelete,
		predicate.Api,
		resourceV1.Api, ent.Api,
	]
}

func NewApiRepo(ctx *bootstrap.Context, entClient *entCrud.EntClient[*ent.Client]) *ApiRepo {
	repo := &ApiRepo{
		log:       ctx.NewLoggerHelper("api/repo/core-service"),
		entClient: entClient,
		mapper:    mapper.NewCopierMapper[resourceV1.Api, ent.Api](),
		scopeConverter: mapper.NewEnumTypeConverter[resourceV1.Api_Scope, api.Scope](
			resourceV1.Api_Scope_name, resourceV1.Api_Scope_value,
		),
		statusConverter: mapper.NewEnumTypeConverter[resourceV1.Api_Status, api.Status](
			resourceV1.Api_Status_name, resourceV1.Api_Status_value,
		),
	}

	repo.init()

	return repo
}

func (r *ApiRepo) init() {
	r.repository = entCrud.NewRepository[
		ent.APIQuery, ent.APISelect,
		ent.APICreate, ent.APICreateBulk,
		ent.APIUpdate, ent.APIUpdateOne,
		ent.APIDelete,
		predicate.Api,
		resourceV1.Api, ent.Api,
	](r.mapper)

	r.mapper.AppendConverters(copierutil.NewTimeStringConverterPair())
	r.mapper.AppendConverters(copierutil.NewTimeTimestamppbConverterPair())

	r.mapper.AppendConverters(r.scopeConverter.NewConverterPair())
	r.mapper.AppendConverters(r.statusConverter.NewConverterPair())
}

func (r *ApiRepo) Count(ctx context.Context, req *paginationV1.PagingRequest) (*resourceV1.CountApiResponse, error) {
	builder := r.entClient.Client().Api.Query()

	whereSelectors, _, err := r.repository.BuildListSelectorWithPaging(builder, req)
	if len(whereSelectors) != 0 {
		builder.Modify(whereSelectors...)
	}

	count, err := builder.Count(ctx)
	if err != nil {
		r.log.Errorf("query api count failed: %s", err.Error())
		return nil, resourceV1.ErrorInternalServerError("query api count failed")
	}

	return &resourceV1.CountApiResponse{
		Count: int64(count),
	}, nil
}

// ListAll 列出全部 API 行（模板权限播种期按端点语义过滤用；id+path 足够判定，
// 其余字段不参与）。
func (r *ApiRepo) ListAll(ctx context.Context) ([]*resourceV1.Api, error) {
	entities, err := r.entClient.Client().Api.Query().All(ctx)
	if err != nil {
		r.log.Errorf("list all apis failed: %s", err.Error())
		return nil, resourceV1.ErrorInternalServerError("list all apis failed")
	}
	dtos := make([]*resourceV1.Api, 0, len(entities))
	for _, e := range entities {
		dtos = append(dtos, r.mapper.ToDTO(e))
	}
	return dtos, nil
}

func (r *ApiRepo) List(ctx context.Context, req *paginationV1.PagingRequest) (*resourceV1.ListApiResponse, error) {
	if req == nil {
		return nil, resourceV1.ErrorBadRequest("invalid parameter")
	}

	builder := r.entClient.Client().Api.Query()

	ret, err := r.repository.ListWithPaging(ctx, builder, builder.Clone(), req)
	if err != nil {
		return nil, err
	}
	if ret == nil {
		return &resourceV1.ListApiResponse{Total: 0, Items: nil}, nil
	}

	return &resourceV1.ListApiResponse{
		Total: ret.Total,
		Items: ret.Items,
	}, nil
}

func (r *ApiRepo) IsExist(ctx context.Context, id int64) (bool, error) {
	exist, err := r.entClient.Client().Api.Query().
		Where(api.IDEQ(id)).
		Exist(ctx)
	if err != nil {
		r.log.Errorf("query exist failed: %s", err.Error())
		return false, resourceV1.ErrorInternalServerError("query exist failed")
	}
	return exist, nil
}

func (r *ApiRepo) Get(ctx context.Context, req *resourceV1.GetApiRequest) (*resourceV1.Api, error) {
	if req == nil {
		return nil, resourceV1.ErrorBadRequest("invalid parameter")
	}

	builder := r.entClient.Client().Api.Query()

	var whereCond []func(s *sql.Selector)
	switch req.QueryBy.(type) {
	default:
	case *resourceV1.GetApiRequest_Id:
		whereCond = append(whereCond, api.IDEQ(req.GetId()))
	}

	dto, err := r.repository.Get(ctx, builder, req.GetViewMask(), whereCond...)
	if err != nil {
		return nil, err
	}

	return dto, err
}

// GetApiByEndpoint 根据路径和方法获取API资源
func (r *ApiRepo) GetApiByEndpoint(ctx context.Context, path, method string) (*resourceV1.Api, error) {
	if path == "" || method == "" {
		return nil, resourceV1.ErrorBadRequest("invalid parameter")
	}

	entity, err := r.entClient.Client().Api.Query().
		Where(
			api.PathEQ(path),
			api.MethodEQ(method),
		).
		Only(ctx)
	if err != nil {
		if ent.IsNotFound(err) {
			return nil, resourceV1.ErrorNotFound("api not found")
		}

		r.log.Errorf("query one data failed: %s", err.Error())

		return nil, resourceV1.ErrorInternalServerError("query data failed")
	}

	return r.mapper.ToDTO(entity), nil
}

// GetApiByIDs 根据ID列表获取API资源
func (r *ApiRepo) GetApiByIDs(ctx context.Context, ids []int64) ([]*resourceV1.Api, error) {
	if len(ids) == 0 {
		return nil, resourceV1.ErrorBadRequest("invalid parameter")
	}

	entities, err := r.entClient.Client().Api.Query().
		Where(
			api.IDIn(ids...),
		).
		All(ctx)
	if err != nil {
		if ent.IsNotFound(err) {
			return nil, resourceV1.ErrorNotFound("api not found")
		}

		r.log.Errorf("query one data failed: %s", err.Error())

		return nil, resourceV1.ErrorInternalServerError("query data failed")
	}

	dtos := make([]*resourceV1.Api, 0, len(entities))
	for _, entity := range entities {
		dto := r.mapper.ToDTO(entity)
		dtos = append(dtos, dto)
	}

	return dtos, nil
}

func (r *ApiRepo) Create(ctx context.Context, req *resourceV1.CreateApiRequest) error {
	if req == nil || req.Data == nil {
		return resourceV1.ErrorBadRequest("invalid parameter")
	}

	builder := r.newApiCreate(req.Data)

	if err := builder.Exec(ctx); err != nil {
		r.log.Errorf("insert api failed: %s", err.Error())
		return resourceV1.ErrorInternalServerError("insert api failed")
	}

	return nil
}

func (r *ApiRepo) newApiCreate(api *resourceV1.Api) *ent.APICreate {
	builder := r.entClient.Client().Api.Create().
		SetNillableDescription(api.Description).
		SetNillableModule(api.Module).
		SetNillableModuleDescription(api.ModuleDescription).
		SetNillableOperation(api.Operation).
		SetNillablePath(api.Path).
		SetNillableMethod(api.Method).
		SetNillableScope(r.scopeConverter.ToEntity(api.Scope)).
		SetNillableCreatedBy(api.CreatedBy).
		SetCreatedAt(time.Now())

	if api.Id != nil {
		builder.SetID(api.GetId())
	}

	return builder
}

// BatchCreate 批量同步端点资源(upsert 语义)。
//
// 启动期播种只在空表时跑,此后新增端点靠 SyncApis 增量同步——因此这里必须
// upsert 而非纯 insert,否则老库永远收不到新端点(纯 insert 会整批撞唯一索引失败)。
//
// 不依赖数据库级 ON CONFLICT:同步入参自带 id,而库里同一业务键的旧行 id 可能
// 不同,单一冲突目标(主键或业务键)都兜不住。改为「按业务键查已有 → 分派新增/更新」,
// 业务键 = (module, path, method, scope)。
func (r *ApiRepo) BatchCreate(ctx context.Context, apis []*resourceV1.Api) error {
	if len(apis) == 0 {
		return nil
	}

	// 1. 取库里现有端点,建立业务键 → id 映射
	existing, err := r.entClient.Client().Api.Query().
		Select(api.FieldID, api.FieldModule, api.FieldPath, api.FieldMethod, api.FieldScope).
		All(ctx)
	if err != nil {
		r.log.Errorf("query existing apis failed: %s", err.Error())
		return resourceV1.ErrorInternalServerError("query existing apis failed")
	}
	idByKey := make(map[string]int64, len(existing))
	for _, e := range existing {
		idByKey[apiBizKey(derefStr(e.Module), derefStr(e.Path), derefStr(e.Method), e.Scope.String())] = e.ID
	}

	// 2. 分派:业务键已存在则更新描述字段,否则新增
	var toCreate []*ent.APICreate
	for _, dto := range apis {
		// scope 缺失时按后台端点处理:0 值会让业务键与库里 ADMIN 行错位
		scope := dto.GetScope()
		if scope == resourceV1.Api_API_SCOPE_INVALID {
			scope = resourceV1.Api_ADMIN
		}
		key := apiBizKey(dto.GetModule(), dto.GetPath(), dto.GetMethod(), r.scopeConverter.ToEntity(&scope).String())
		if id, ok := idByKey[key]; ok {
			builder := r.entClient.Client().Api.UpdateOneID(id).
				SetNillableDescription(dto.Description).
				SetNillableModuleDescription(dto.ModuleDescription).
				SetNillableOperation(dto.Operation)
			if err = builder.Exec(ctx); err != nil {
				r.log.Errorf("update api %d failed: %s", id, err.Error())
				return resourceV1.ErrorInternalServerError("update api failed")
			}
			continue
		}
		// 新增时丢弃入参 id:库内自增序号才是权威,避免与已占用 id 冲突
		dto.Id = nil
		toCreate = append(toCreate, r.newApiCreate(dto))
	}

	r.log.Infof("apis sync: total=%d existing=%d toCreate=%d", len(apis), len(idByKey), len(toCreate))
	if len(toCreate) == 0 {
		return nil
	}

	if err = r.entClient.Client().Api.CreateBulk(toCreate...).Exec(ctx); err != nil {
		r.log.Errorf("batch insert apis failed: %s", err.Error())
		return resourceV1.ErrorInternalServerError("batch insert apis failed")
	}

	return nil
}

// apiBizKey 端点业务唯一键(与 idx_sys_api_res_module_path_method_scope 一致)。
func apiBizKey(module, path, method, scope string) string {
	return module + "\x00" + path + "\x00" + method + "\x00" + scope
}

func (r *ApiRepo) Update(ctx context.Context, req *resourceV1.UpdateApiRequest) error {
	if req == nil || req.Data == nil {
		return resourceV1.ErrorBadRequest("invalid parameter")
	}

	// 如果不存在则创建
	if req.GetAllowMissing() {
		exist, err := r.IsExist(ctx, req.GetId())
		if err != nil {
			return err
		}
		if !exist {
			createReq := &resourceV1.CreateApiRequest{Data: req.Data}
			createReq.Data.CreatedBy = createReq.Data.UpdatedBy
			createReq.Data.UpdatedBy = nil
			return r.Create(ctx, createReq)
		}
	}

	builder := r.entClient.Client().Api.Update()
	err := r.repository.UpdateX(ctx, builder, req.Data, req.GetUpdateMask(),
		func(dto *resourceV1.Api) {
			builder.
				SetNillableDescription(req.Data.Description).
				SetNillableModule(req.Data.Module).
				SetNillableModuleDescription(req.Data.ModuleDescription).
				SetNillableOperation(req.Data.Operation).
				SetNillablePath(req.Data.Path).
				SetNillableMethod(req.Data.Method).
				SetNillableScope(r.scopeConverter.ToEntity(req.Data.Scope)).
				SetNillableUpdatedBy(req.Data.UpdatedBy).
				SetUpdatedAt(time.Now())
		},
		func(s *sql.Selector) {
			s.Where(sql.EQ(api.FieldID, req.GetId()))
		},
	)

	return err
}

func (r *ApiRepo) Delete(ctx context.Context, req *resourceV1.DeleteApiRequest) error {
	if req == nil {
		return resourceV1.ErrorBadRequest("invalid parameter")
	}

	builder := r.entClient.Client().Api.Delete()

	_, err := r.repository.Delete(ctx, builder, func(s *sql.Selector) {
		s.Where(sql.EQ(api.FieldID, req.GetId()))
	})
	if err != nil {
		r.log.Errorf("delete api failed: %s", err.Error())
		return resourceV1.ErrorInternalServerError("delete api failed")
	}

	return nil
}

// Truncate 清空表数据
func (r *ApiRepo) Truncate(ctx context.Context) error {
	if _, err := r.entClient.Client().Api.Delete().Exec(ctx); err != nil {
		r.log.Errorf("failed to truncate apis table: %s", err.Error())
		return resourceV1.ErrorInternalServerError("truncate failed")
	}
	return nil
}
