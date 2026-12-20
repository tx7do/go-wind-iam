package data

import (
	"context"
	"time"

	"entgo.io/ent/dialect/sql"
	"github.com/go-kratos/kratos/v2/log"
	paginationV1 "github.com/tx7do/go-crud/api/gen/go/pagination/v1"
	entCrud "github.com/tx7do/go-crud/entgo"
	"github.com/tx7do/go-utils/copierutil"
	"github.com/tx7do/go-utils/mapper"
	"github.com/tx7do/go-utils/trans"
	"github.com/tx7do/kratos-bootstrap/bootstrap"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	identityV1 "go-wind-iam/api/gen/go/identity/service/v1"
	permissionV1 "go-wind-iam/api/gen/go/permission/service/v1"

	"go-wind-iam/app/core/service/internal/data/ent"
	"go-wind-iam/app/core/service/internal/data/ent/dynamicgroup"
	"go-wind-iam/app/core/service/internal/data/ent/predicate"
	"go-wind-iam/app/core/service/internal/data/ent/user"
	"go-wind-iam/app/core/service/internal/data/ent/userrole"
)

// DynamicGroupRepo 动态组数据访问。
type DynamicGroupRepo struct {
	entClient *entCrud.EntClient[*ent.Client]
	log       *log.Helper

	mapper *mapper.CopierMapper[permissionV1.DynamicGroup, ent.DynamicGroup]

	// ent 的 status 是字符串枚举列，proto 侧是枚举字段：copier 无法直接拷贝，
	// 必须注册枚举转换器，否则 List 出来的行 status 恒为 DISABLED(0)。
	statusConverter *mapper.EnumTypeConverter[permissionV1.DynamicGroup_Status, dynamicgroup.Status]

	repository *entCrud.Repository[
		ent.DynamicGroupQuery, ent.DynamicGroupSelect,
		ent.DynamicGroupCreate, ent.DynamicGroupCreateBulk,
		ent.DynamicGroupUpdate, ent.DynamicGroupUpdateOne,
		ent.DynamicGroupDelete,
		predicate.DynamicGroup,
		permissionV1.DynamicGroup, ent.DynamicGroup,
	]
}

// EntClient 暴露底层 ent 客户端（供服务层做动态绑定写操作）。
func (r *DynamicGroupRepo) EntClient() *entCrud.EntClient[*ent.Client] {
	return r.entClient
}

func NewDynamicGroupRepo(ctx *bootstrap.Context, entClient *entCrud.EntClient[*ent.Client]) *DynamicGroupRepo {
	repo := &DynamicGroupRepo{
		log:       ctx.NewLoggerHelper("dynamic-group/repo/core-service"),
		entClient: entClient,
		mapper:    mapper.NewCopierMapper[permissionV1.DynamicGroup, ent.DynamicGroup](),
		statusConverter: mapper.NewEnumTypeConverter[permissionV1.DynamicGroup_Status, dynamicgroup.Status](
			permissionV1.DynamicGroup_Status_name, permissionV1.DynamicGroup_Status_value,
		),
	}

	repo.init()

	return repo
}

func (r *DynamicGroupRepo) init() {
	r.repository = entCrud.NewRepository[
		ent.DynamicGroupQuery, ent.DynamicGroupSelect,
		ent.DynamicGroupCreate, ent.DynamicGroupCreateBulk,
		ent.DynamicGroupUpdate, ent.DynamicGroupUpdateOne,
		ent.DynamicGroupDelete,
		predicate.DynamicGroup,
		permissionV1.DynamicGroup, ent.DynamicGroup,
	](r.mapper)

	r.mapper.AppendConverters(copierutil.NewTimeStringConverterPair())
	r.mapper.AppendConverters(copierutil.NewTimeTimestamppbConverterPair())

	r.mapper.AppendConverters(r.statusConverter.NewConverterPair())
}

func (r *DynamicGroupRepo) List(ctx context.Context, req *paginationV1.PagingRequest) (*permissionV1.ListDynamicGroupResponse, error) {
	if req == nil {
		return nil, permissionV1.ErrorBadRequest("invalid parameter")
	}

	builder := r.entClient.Client().DynamicGroup.Query()

	ret, err := r.repository.ListWithPaging(ctx, builder, builder.Clone(), req)
	if err != nil {
		return nil, err
	}
	if ret == nil {
		return &permissionV1.ListDynamicGroupResponse{Total: 0, Items: nil}, nil
	}

	return &permissionV1.ListDynamicGroupResponse{
		Total: uint32(ret.Total),
		Items: ret.Items,
	}, nil
}

func (r *DynamicGroupRepo) Get(ctx context.Context, req *permissionV1.GetDynamicGroupRequest) (*permissionV1.DynamicGroup, error) {
	if req == nil {
		return nil, permissionV1.ErrorBadRequest("invalid parameter")
	}

	builder := r.entClient.Client().DynamicGroup.Query()

	var whereCond []func(s *sql.Selector)
	switch req.QueryBy.(type) {
	default:
	case *permissionV1.GetDynamicGroupRequest_Id:
		whereCond = append(whereCond, dynamicgroup.IDEQ(req.GetId()))
	case *permissionV1.GetDynamicGroupRequest_Code:
		whereCond = append(whereCond, dynamicgroup.CodeEQ(req.GetCode()))
	}

	var viewMask *fieldmaskpb.FieldMask

	return r.repository.Get(ctx, builder, viewMask, whereCond...)
}

func (r *DynamicGroupRepo) Create(ctx context.Context, req *permissionV1.CreateDynamicGroupRequest) error {
	if req == nil || req.Data == nil {
		return permissionV1.ErrorBadRequest("invalid parameter")
	}

	builder := r.entClient.Client().DynamicGroup.
		Create().
		SetNillableName(req.Data.Name).
		SetNillableCode(req.Data.Code).
		SetNillableDescription(req.Data.Description).
		SetNillableRule(req.Data.Rule).
		SetNillableRoleID(req.Data.RoleId).
		SetNillableTenantID(req.Data.TenantId).
		SetNillableMemberCount(req.Data.MemberCount).
		SetNillableCreatedBy(req.Data.CreatedBy)

	if req.Data.Status != nil {
		builder.SetStatus(dynamicgroup.Status(req.Data.GetStatus().String()))
	}

	if err := builder.Exec(ctx); err != nil {
		r.log.Errorf("insert dynamic group failed: %s", err.Error())
		return permissionV1.ErrorInternalServerError("insert dynamic group failed")
	}

	return nil
}

func (r *DynamicGroupRepo) Update(ctx context.Context, req *permissionV1.UpdateDynamicGroupRequest) error {
	if req == nil || req.Data == nil || req.Data.GetId() <= 0 {
		return permissionV1.ErrorBadRequest("invalid parameter")
	}

	builder := r.entClient.Client().DynamicGroup.
		UpdateOneID(req.Data.GetId()).
		SetNillableName(req.Data.Name).
		SetNillableDescription(req.Data.Description).
		SetNillableRule(req.Data.Rule).
		SetNillableRoleID(req.Data.RoleId).
		SetNillableUpdatedBy(req.Data.UpdatedBy)

	if req.Data.Status != nil {
		builder.SetStatus(dynamicgroup.Status(req.Data.GetStatus().String()))
	}

	if err := builder.Exec(ctx); err != nil {
		r.log.Errorf("update dynamic group failed: %s", err.Error())
		return permissionV1.ErrorInternalServerError("update dynamic group failed")
	}

	return nil
}

func (r *DynamicGroupRepo) Delete(ctx context.Context, req *permissionV1.DeleteDynamicGroupRequest) error {
	if req == nil || req.GetId() <= 0 {
		return permissionV1.ErrorBadRequest("invalid parameter")
	}

	if err := r.entClient.Client().DynamicGroup.DeleteOneID(req.GetId()).Exec(ctx); err != nil {
		r.log.Errorf("delete dynamic group failed: %s", err.Error())
		return permissionV1.ErrorInternalServerError("delete dynamic group failed")
	}

	return nil
}

// ListAllEnabled 列出全部启用的动态组（重算任务用）。
func (r *DynamicGroupRepo) ListAllEnabled(ctx context.Context) ([]*permissionV1.DynamicGroup, error) {
	rows, err := r.entClient.Client().DynamicGroup.Query().
		Where(dynamicgroup.StatusEQ(dynamicgroup.StatusEnabled)).
		All(ctx)
	if err != nil {
		r.log.Errorf("list dynamic groups failed: %s", err.Error())
		return nil, permissionV1.ErrorInternalServerError("list dynamic groups failed")
	}

	items := make([]*permissionV1.DynamicGroup, 0, len(rows))
	for _, row := range rows {
		items = append(items, r.toProto(row))
	}
	return items, nil
}

// MarkReconciled 记录重算结果（时间 + 命中人数）。
func (r *DynamicGroupRepo) MarkReconciled(ctx context.Context, id int64, memberCount int32) error {
	if id <= 0 {
		return nil
	}

	err := r.entClient.Client().DynamicGroup.
		UpdateOneID(id).
		SetLastReconciledAt(time.Now()).
		SetMemberCount(memberCount).
		Exec(ctx)
	if err != nil {
		r.log.Errorf("mark dynamic group reconciled failed: %s", err.Error())
		return permissionV1.ErrorInternalServerError("mark dynamic group reconciled failed")
	}
	return nil
}

// ListUsersByTenant 列出参与动态组求值的用户（按租户过滤，tenantID=0 表示全部）。
// ListEnabledCodesByRoleIDs 按角色绑定反查启用动态组的编码（嵌套组成员资格用）。
func (r *DynamicGroupRepo) ListEnabledCodesByRoleIDs(ctx context.Context, roleIDs []int64) []string {
	if len(roleIDs) == 0 {
		return nil
	}
	rows, err := r.entClient.Client().DynamicGroup.Query().
		Where(
			dynamicgroup.RoleIDIn(roleIDs...),
			dynamicgroup.StatusEQ(dynamicgroup.StatusEnabled),
		).
		All(ctx)
	if err != nil {
		r.log.Errorf("list dynamic group codes by roles failed: %s", err.Error())
		return nil
	}
	out := make([]string, 0, len(rows))
	for _, row := range rows {
		if row.Code != nil && *row.Code != "" {
			out = append(out, *row.Code)
		}
	}
	return out
}

func (r *DynamicGroupRepo) ListUsersByTenant(ctx context.Context, tenantID int64) ([]*identityV1.User, error) {
	q := r.entClient.Client().User.Query()
	if tenantID > 0 {
		q = q.Where(user.TenantIDEQ(tenantID))
	}

	rows, err := q.All(ctx)
	if err != nil {
		r.log.Errorf("list users for dynamic group failed: %s", err.Error())
		return nil, permissionV1.ErrorInternalServerError("list users failed")
	}

	userIDs := make([]int64, 0, len(rows))
	for _, row := range rows {
		userIDs = append(userIDs, row.ID)
	}

	roleMap, err := r.roleIDsByUserIDs(ctx, userIDs)
	if err != nil {
		return nil, err
	}

	items := make([]*identityV1.User, 0, len(rows))
	for _, row := range rows {
		items = append(items, userEntityToProto(row, roleMap[row.ID]))
	}
	return items, nil
}

// GetUser 取单个用户（动态组规则求值用，含角色ID）。
func (r *DynamicGroupRepo) GetUser(ctx context.Context, userID int64) (*identityV1.User, error) {
	if userID <= 0 {
		return nil, nil
	}

	row, err := r.entClient.Client().User.Get(ctx, userID)
	if err != nil {
		if ent.IsNotFound(err) {
			return nil, nil
		}
		r.log.Errorf("query user failed: %s", err.Error())
		return nil, permissionV1.ErrorInternalServerError("query user failed")
	}

	roleIDs, err := r.roleIDsByUserIDs(ctx, []int64{userID})
	if err != nil {
		return nil, err
	}

	return userEntityToProto(row, roleIDs[userID]), nil
}

// roleIDsByUserIDs 批量取用户的角色ID列表（动态组规则可用 role_ids 字段）。
func (r *DynamicGroupRepo) roleIDsByUserIDs(ctx context.Context, userIDs []int64) (map[int64][]int64, error) {
	out := make(map[int64][]int64, len(userIDs))
	if len(userIDs) == 0 {
		return out, nil
	}

	rows, err := r.entClient.Client().UserRole.Query().
		Where(
			userrole.UserIDIn(userIDs...),
			// 只取生效中的绑定：动态组规则求值不应看到已过期/禁用的历史绑定。
			userrole.StatusEQ(userrole.StatusActive),
			userrole.Or(
				userrole.EndAtIsNil(),
				userrole.EndAtGT(time.Now()),
			),
		).
		All(ctx)
	if err != nil {
		r.log.Errorf("query user roles failed: %s", err.Error())
		return nil, permissionV1.ErrorInternalServerError("query user roles failed")
	}
	for _, row := range rows {
		if row.UserID == nil || row.RoleID == nil {
			continue
		}
		out[*row.UserID] = append(out[*row.UserID], *row.RoleID)
	}
	return out, nil
}

// userEntityToProto 把 ent 用户实体转成 proto（仅动态组求值所需字段）。
func userEntityToProto(row *ent.User, roleIDs []int64) *identityV1.User {
	out := &identityV1.User{
		Id:      &row.ID,
		RoleIds: roleIDs,
	}
	if row.TenantID != nil {
		out.TenantId = row.TenantID
	}
	if row.Username != nil {
		out.Username = row.Username
	}
	if row.Nickname != nil {
		out.Nickname = row.Nickname
	}
	if row.Realname != nil {
		out.Realname = row.Realname
	}
	if row.Email != nil {
		out.Email = row.Email
	}
	if row.Mobile != nil {
		out.Mobile = row.Mobile
	}
	if row.Telephone != nil {
		out.Telephone = row.Telephone
	}
	if row.Status != nil {
		if v, ok := identityV1.User_Status_value[string(*row.Status)]; ok {
			out.Status = trans.Ptr(identityV1.User_Status(v))
		}
	}
	if row.Gender != nil {
		if v, ok := identityV1.User_Gender_value[string(*row.Gender)]; ok {
			out.Gender = trans.Ptr(identityV1.User_Gender(v))
		}
	}
	return out
}

func (r *DynamicGroupRepo) toProto(row *ent.DynamicGroup) *permissionV1.DynamicGroup {
	out := &permissionV1.DynamicGroup{}
	if row == nil {
		return out
	}
	out.Id = &row.ID
	out.Name = row.Name
	out.Code = row.Code
	out.Description = row.Description
	out.Rule = row.Rule
	out.RoleId = row.RoleID
	out.TenantId = row.TenantID
	out.MemberCount = row.MemberCount
	out.CreatedBy = row.CreatedBy
	out.UpdatedBy = row.UpdatedBy
	if row.Status != nil {
		v := permissionV1.DynamicGroup_DISABLED
		if *row.Status == dynamicgroup.StatusEnabled {
			v = permissionV1.DynamicGroup_ENABLED
		}
		out.Status = &v
	}
	if row.LastReconciledAt != nil {
		out.LastReconciledAt = timestamppb.New(*row.LastReconciledAt)
	}
	if row.CreatedAt != nil {
		out.CreatedAt = timestamppb.New(*row.CreatedAt)
	}
	if row.UpdatedAt != nil {
		out.UpdatedAt = timestamppb.New(*row.UpdatedAt)
	}
	return out
}
