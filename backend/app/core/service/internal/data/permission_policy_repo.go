package data

import (
	"context"

	"entgo.io/ent/dialect/sql"
	"github.com/go-kratos/kratos/v2/log"
	paginationV1 "github.com/tx7do/go-crud/api/gen/go/pagination/v1"
	entCrud "github.com/tx7do/go-crud/entgo"
	"github.com/tx7do/go-utils/copierutil"
	"github.com/tx7do/go-utils/mapper"
	"github.com/tx7do/kratos-bootstrap/bootstrap"
	"google.golang.org/protobuf/types/known/fieldmaskpb"

	"google.golang.org/protobuf/types/known/timestamppb"

	"go-wind-iam/app/core/service/internal/data/ent"
	"go-wind-iam/app/core/service/internal/data/ent/permissionpolicy"
	"go-wind-iam/app/core/service/internal/data/ent/predicate"

	permissionV1 "go-wind-iam/api/gen/go/permission/service/v1"
)

// PermissionPolicyRepo 权限点动态策略表（ABAC 条件收窄）数据访问。
type PermissionPolicyRepo struct {
	entClient *entCrud.EntClient[*ent.Client]
	log       *log.Helper

	mapper *mapper.CopierMapper[permissionV1.PermissionPolicy, ent.PermissionPolicy]

	// ent 的 engine/status 是字符串枚举列，proto 侧是枚举字段：copier 无法直接拷贝，
	// 必须注册枚举转换器，否则 List 出来的行恒为 UNSPECIFIED（Get/ListAllEnabled 走
	// toProto 手动转换不受影响）。
	engineConverter *mapper.EnumTypeConverter[permissionV1.PermissionPolicy_PolicyEngine, permissionpolicy.PolicyEngine]
	statusConverter *mapper.EnumTypeConverter[permissionV1.PermissionPolicy_Status, permissionpolicy.Status]

	repository *entCrud.Repository[
		ent.PermissionPolicyQuery, ent.PermissionPolicySelect,
		ent.PermissionPolicyCreate, ent.PermissionPolicyCreateBulk,
		ent.PermissionPolicyUpdate, ent.PermissionPolicyUpdateOne,
		ent.PermissionPolicyDelete,
		predicate.PermissionPolicy,
		permissionV1.PermissionPolicy, ent.PermissionPolicy,
	]
}

func NewPermissionPolicyRepo(ctx *bootstrap.Context, entClient *entCrud.EntClient[*ent.Client]) *PermissionPolicyRepo {
	repo := &PermissionPolicyRepo{
		log:       ctx.NewLoggerHelper("permission-policy/repo/core-service"),
		entClient: entClient,
		mapper:    mapper.NewCopierMapper[permissionV1.PermissionPolicy, ent.PermissionPolicy](),
		engineConverter: mapper.NewEnumTypeConverter[permissionV1.PermissionPolicy_PolicyEngine, permissionpolicy.PolicyEngine](
			permissionV1.PermissionPolicy_PolicyEngine_name, permissionV1.PermissionPolicy_PolicyEngine_value,
		),
		statusConverter: mapper.NewEnumTypeConverter[permissionV1.PermissionPolicy_Status, permissionpolicy.Status](
			permissionV1.PermissionPolicy_Status_name, permissionV1.PermissionPolicy_Status_value,
		),
	}

	repo.init()

	return repo
}

func (r *PermissionPolicyRepo) init() {
	r.repository = entCrud.NewRepository[
		ent.PermissionPolicyQuery, ent.PermissionPolicySelect,
		ent.PermissionPolicyCreate, ent.PermissionPolicyCreateBulk,
		ent.PermissionPolicyUpdate, ent.PermissionPolicyUpdateOne,
		ent.PermissionPolicyDelete,
		predicate.PermissionPolicy,
		permissionV1.PermissionPolicy, ent.PermissionPolicy,
	](r.mapper)

	r.mapper.AppendConverters(copierutil.NewTimeStringConverterPair())
	r.mapper.AppendConverters(copierutil.NewTimeTimestamppbConverterPair())

	r.mapper.AppendConverters(r.engineConverter.NewConverterPair())
	r.mapper.AppendConverters(r.statusConverter.NewConverterPair())
}

func (r *PermissionPolicyRepo) Count(ctx context.Context, whereCond []func(s *sql.Selector)) (int, error) {
	builder := r.entClient.Client().PermissionPolicy.Query()
	if len(whereCond) != 0 {
		builder.Modify(whereCond...)
	}

	count, err := builder.Count(ctx)
	if err != nil {
		r.log.Errorf("query count failed: %s", err.Error())
		return 0, permissionV1.ErrorInternalServerError("query count failed")
	}

	return count, nil
}

func (r *PermissionPolicyRepo) List(ctx context.Context, req *paginationV1.PagingRequest) (*permissionV1.ListPermissionPolicyResponse, error) {
	if req == nil {
		return nil, permissionV1.ErrorBadRequest("invalid parameter")
	}

	builder := r.entClient.Client().PermissionPolicy.Query()

	ret, err := r.repository.ListWithPaging(ctx, builder, builder.Clone(), req)
	if err != nil {
		return nil, err
	}
	if ret == nil {
		return &permissionV1.ListPermissionPolicyResponse{Total: 0, Items: nil}, nil
	}

	return &permissionV1.ListPermissionPolicyResponse{
		Total: ret.Total,
		Items: ret.Items,
	}, nil
}

func (r *PermissionPolicyRepo) IsExist(ctx context.Context, id int64) (bool, error) {
	exist, err := r.entClient.Client().PermissionPolicy.Query().
		Where(permissionpolicy.IDEQ(id)).
		Exist(ctx)
	if err != nil {
		r.log.Errorf("query exist failed: %s", err.Error())
		return false, permissionV1.ErrorInternalServerError("query exist failed")
	}
	return exist, nil
}

func (r *PermissionPolicyRepo) Get(ctx context.Context, req *permissionV1.GetPermissionPolicyRequest) (*permissionV1.PermissionPolicy, error) {
	if req == nil {
		return nil, permissionV1.ErrorBadRequest("invalid parameter")
	}

	builder := r.entClient.Client().PermissionPolicy.Query()

	var whereCond []func(s *sql.Selector)
	switch req.QueryBy.(type) {
	default:
	case *permissionV1.GetPermissionPolicyRequest_Id:
		whereCond = append(whereCond, permissionpolicy.IDEQ(req.GetId()))
	}

	dto, err := r.repository.Get(ctx, builder, req.GetViewMask(), whereCond...)
	if err != nil {
		return nil, err
	}

	return dto, err
}

// GetByPermissionID 取权限点关联的全部启用策略（按 eval_order 升序）。
func (r *PermissionPolicyRepo) GetByPermissionID(ctx context.Context, permissionID int64) ([]*permissionV1.PermissionPolicy, error) {
	rows, err := r.entClient.Client().PermissionPolicy.Query().
		Where(
			permissionpolicy.PermissionIDEQ(permissionID),
			permissionpolicy.StatusEQ(permissionpolicy.StatusOn),
		).
		Order(ent.Asc(permissionpolicy.FieldEvalOrder)).
		All(ctx)
	if err != nil {
		r.log.Errorf("query permission policies failed: %s", err.Error())
		return nil, permissionV1.ErrorInternalServerError("query permission policies failed")
	}

	items := make([]*permissionV1.PermissionPolicy, 0, len(rows))
	for _, row := range rows {
		if row == nil {
			continue
		}
		items = append(items, r.toProto(row))
	}
	return items, nil
}

// ListByPermissionIDs 批量取权限点关联的启用策略（授权引擎装载用）。
func (r *PermissionPolicyRepo) ListByPermissionIDs(ctx context.Context, permissionIDs []int64) ([]*permissionV1.PermissionPolicy, error) {
	if len(permissionIDs) == 0 {
		return nil, nil
	}

	rows, err := r.entClient.Client().PermissionPolicy.Query().
		Where(
			permissionpolicy.PermissionIDIn(permissionIDs...),
			permissionpolicy.StatusEQ(permissionpolicy.StatusOn),
		).
		Order(ent.Asc(permissionpolicy.FieldEvalOrder)).
		All(ctx)
	if err != nil {
		r.log.Errorf("list permission policies failed: %s", err.Error())
		return nil, permissionV1.ErrorInternalServerError("list permission policies failed")
	}

	items := make([]*permissionV1.PermissionPolicy, 0, len(rows))
	for _, row := range rows {
		if row == nil {
			continue
		}
		items = append(items, r.toProto(row))
	}
	return items, nil
}

// ListAllEnabled 列出全部启用策略（授权引擎装载用，按 eval_order 升序）。
func (r *PermissionPolicyRepo) ListAllEnabled(ctx context.Context) ([]*permissionV1.PermissionPolicy, error) {
	rows, err := r.entClient.Client().PermissionPolicy.Query().
		Where(permissionpolicy.StatusEQ(permissionpolicy.StatusOn)).
		Order(ent.Asc(permissionpolicy.FieldEvalOrder)).
		All(ctx)
	if err != nil {
		r.log.Errorf("list all permission policies failed: %s", err.Error())
		return nil, permissionV1.ErrorInternalServerError("list permission policies failed")
	}

	items := make([]*permissionV1.PermissionPolicy, 0, len(rows))
	for _, row := range rows {
		if row == nil {
			continue
		}
		items = append(items, r.toProto(row))
	}
	return items, nil
}

func (r *PermissionPolicyRepo) Create(ctx context.Context, req *permissionV1.CreatePermissionPolicyRequest) error {
	if req == nil || req.Data == nil {
		return permissionV1.ErrorBadRequest("invalid parameter")
	}

	builder := r.entClient.Client().PermissionPolicy.
		Create().
		SetNillablePolicyEngine(convertPolicyEngine(req.Data.PolicyEngine)).
		SetNillableDefinition(req.Data.Definition).
		SetNillableVersion(req.Data.Version).
		SetNillableEvalOrder(req.Data.EvalOrder).
		SetNillableCacheTTL(req.Data.CacheTtl).
		SetNillableStatus(convertPolicyStatus(req.Data.Status)).
		SetNillableCreatedBy(req.Data.CreatedBy)
	if req.Data.PermissionId != nil {
		builder.SetPermissionID(*req.Data.PermissionId)
	}

	err := builder.Exec(ctx)
	if err != nil {
		r.log.Errorf("insert permission policy failed: %s", err.Error())
		return permissionV1.ErrorInternalServerError("insert permission policy failed")
	}

	return nil
}

func (r *PermissionPolicyRepo) Update(ctx context.Context, req *permissionV1.UpdatePermissionPolicyRequest) error {
	if req == nil || req.Data == nil {
		return permissionV1.ErrorBadRequest("invalid parameter")
	}

	// 未指定 field mask 时，只更新入参中非空的字段。
	updateMask := req.GetUpdateMask()
	if len(updateMask.GetPaths()) == 0 {
		updateMask = &fieldmaskpb.FieldMask{}
		if req.Data.PermissionId != nil {
			updateMask.Paths = append(updateMask.Paths, "permission_id")
		}
		if req.Data.PolicyEngine != nil {
			updateMask.Paths = append(updateMask.Paths, "policy_engine")
		}
		if req.Data.Definition != nil {
			updateMask.Paths = append(updateMask.Paths, "definition")
		}
		if req.Data.Version != nil {
			updateMask.Paths = append(updateMask.Paths, "version")
		}
		if req.Data.EvalOrder != nil {
			updateMask.Paths = append(updateMask.Paths, "eval_order")
		}
		if req.Data.CacheTtl != nil {
			updateMask.Paths = append(updateMask.Paths, "cache_ttl")
		}
		if req.Data.TenantId != nil {
			updateMask.Paths = append(updateMask.Paths, "tenant_id")
		}
		if req.Data.Status != nil {
			updateMask.Paths = append(updateMask.Paths, "status")
		}
		if req.Data.UpdatedBy != nil {
			updateMask.Paths = append(updateMask.Paths, "updated_by")
		}
	}

	builder := r.entClient.Client().PermissionPolicy.
		UpdateOneID(req.Data.GetId()).
		SetNillablePolicyEngine(convertPolicyEngine(req.Data.PolicyEngine)).
		SetNillableDefinition(req.Data.Definition).
		SetNillableVersion(req.Data.Version).
		SetNillableEvalOrder(req.Data.EvalOrder).
		SetNillableCacheTTL(req.Data.CacheTtl).
		SetNillableStatus(convertPolicyStatus(req.Data.Status)).
		SetNillableUpdatedBy(req.Data.UpdatedBy)
	if req.Data.PermissionId != nil {
		builder.SetPermissionID(*req.Data.PermissionId)
	}

	err := builder.Exec(ctx)
	if err != nil {
		r.log.Errorf("update permission policy failed: %s", err.Error())
		return permissionV1.ErrorInternalServerError("update permission policy failed")
	}

	return nil
}

func (r *PermissionPolicyRepo) Delete(ctx context.Context, req *permissionV1.DeletePermissionPolicyRequest) error {
	if req == nil {
		return permissionV1.ErrorBadRequest("invalid parameter")
	}

	err := r.entClient.Client().PermissionPolicy.
		DeleteOneID(req.GetId()).
		Exec(ctx)
	if err != nil {
		r.log.Errorf("delete permission policy failed: %s", err.Error())
		return permissionV1.ErrorInternalServerError("delete permission policy failed")
	}

	return nil
}

// toProto 把 ent 实体转成 proto（避免依赖 copier 的全字段映射）。
func (r *PermissionPolicyRepo) toProto(row *ent.PermissionPolicy) *permissionV1.PermissionPolicy {
	out := &permissionV1.PermissionPolicy{}
	if row == nil {
		return out
	}
	out.Id = &row.ID
	out.PermissionId = row.PermissionID
	out.Definition = row.Definition
	out.Version = row.Version
	out.EvalOrder = row.EvalOrder
	out.CacheTtl = row.CacheTTL
	out.CreatedBy = row.CreatedBy
	out.UpdatedBy = row.UpdatedBy
	out.DeletedBy = row.DeletedBy

	if row.PolicyEngine != nil {
		engine := convertEntPolicyEngine(*row.PolicyEngine)
		out.PolicyEngine = &engine
	}
	if row.Status != nil {
		status := convertEntPolicyStatus(*row.Status)
		out.Status = &status
	}
	if row.CreatedAt != nil {
		out.CreatedAt = timestamppb.New(*row.CreatedAt)
	}
	if row.UpdatedAt != nil {
		out.UpdatedAt = timestamppb.New(*row.UpdatedAt)
	}
	if row.DeletedAt != nil {
		out.DeletedAt = timestamppb.New(*row.DeletedAt)
	}
	return out
}

// convertPolicyEngine proto → ent 枚举（nil 透传）。
func convertPolicyEngine(e *permissionV1.PermissionPolicy_PolicyEngine) *permissionpolicy.PolicyEngine {
	if e == nil {
		return nil
	}
	v := permissionpolicy.PolicyEngineCasbin
	switch *e {
	case permissionV1.PermissionPolicy_CEL:
		v = permissionpolicy.PolicyEngineCel
	case permissionV1.PermissionPolicy_SQL:
		v = permissionpolicy.PolicyEngineSql
	case permissionV1.PermissionPolicy_OPA:
		v = permissionpolicy.PolicyEngineOpa
	}
	return &v
}

// convertEntPolicyEngine ent → proto 枚举。
func convertEntPolicyEngine(e permissionpolicy.PolicyEngine) permissionV1.PermissionPolicy_PolicyEngine {
	switch e {
	case permissionpolicy.PolicyEngineCel:
		return permissionV1.PermissionPolicy_CEL
	case permissionpolicy.PolicyEngineSql:
		return permissionV1.PermissionPolicy_SQL
	case permissionpolicy.PolicyEngineOpa:
		return permissionV1.PermissionPolicy_OPA
	default:
		return permissionV1.PermissionPolicy_CASBIN
	}
}

// convertPolicyStatus proto → ent 状态。
func convertPolicyStatus(s *permissionV1.PermissionPolicy_Status) *permissionpolicy.Status {
	if s == nil {
		return nil
	}
	v := permissionpolicy.StatusOff
	if *s == permissionV1.PermissionPolicy_ON {
		v = permissionpolicy.StatusOn
	}
	return &v
}

// convertEntPolicyStatus ent → proto 状态。
func convertEntPolicyStatus(s permissionpolicy.Status) permissionV1.PermissionPolicy_Status {
	if s == permissionpolicy.StatusOn {
		return permissionV1.PermissionPolicy_ON
	}
	return permissionV1.PermissionPolicy_OFF
}
