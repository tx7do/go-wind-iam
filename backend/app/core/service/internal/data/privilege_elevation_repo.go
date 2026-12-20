package data

import (
	"context"
	"time"

	"github.com/go-kratos/kratos/v2/log"
	paginationV1 "github.com/tx7do/go-crud/api/gen/go/pagination/v1"
	entCrud "github.com/tx7do/go-crud/entgo"
	"github.com/tx7do/go-utils/copierutil"
	"github.com/tx7do/go-utils/mapper"
	"github.com/tx7do/kratos-bootstrap/bootstrap"
	"google.golang.org/protobuf/types/known/timestamppb"

	permissionV1 "go-wind-iam/api/gen/go/permission/service/v1"

	"go-wind-iam/app/core/service/internal/data/ent"
	"go-wind-iam/app/core/service/internal/data/ent/predicate"
	"go-wind-iam/app/core/service/internal/data/ent/privilegeelevation"
)

// PrivilegeElevationRepo 特权激活申请数据访问。
type PrivilegeElevationRepo struct {
	entClient *entCrud.EntClient[*ent.Client]
	log       *log.Helper

	mapper *mapper.CopierMapper[permissionV1.PrivilegeElevation, ent.PrivilegeElevation]

	// ent 的 status 是字符串枚举列，proto 侧是枚举字段：copier 无法直接拷贝，
	// 必须注册枚举转换器，否则 List 出来的行 status 恒为 STATUS_UNSPECIFIED
	// （toProto 手动转换的路径不受影响，但 List 走 copier）。
	statusConverter *mapper.EnumTypeConverter[permissionV1.PrivilegeElevation_Status, privilegeelevation.Status]

	repository *entCrud.Repository[
		ent.PrivilegeElevationQuery, ent.PrivilegeElevationSelect,
		ent.PrivilegeElevationCreate, ent.PrivilegeElevationCreateBulk,
		ent.PrivilegeElevationUpdate, ent.PrivilegeElevationUpdateOne,
		ent.PrivilegeElevationDelete,
		predicate.PrivilegeElevation,
		permissionV1.PrivilegeElevation, ent.PrivilegeElevation,
	]
}

// EntClient 暴露底层 ent 客户端（供服务层写临时角色绑定）。
func (r *PrivilegeElevationRepo) EntClient() *entCrud.EntClient[*ent.Client] {
	return r.entClient
}

func NewPrivilegeElevationRepo(ctx *bootstrap.Context, entClient *entCrud.EntClient[*ent.Client]) *PrivilegeElevationRepo {
	repo := &PrivilegeElevationRepo{
		log:       ctx.NewLoggerHelper("privilege-elevation/repo/core-service"),
		entClient: entClient,
		mapper:    mapper.NewCopierMapper[permissionV1.PrivilegeElevation, ent.PrivilegeElevation](),
		statusConverter: mapper.NewEnumTypeConverter[permissionV1.PrivilegeElevation_Status, privilegeelevation.Status](
			permissionV1.PrivilegeElevation_Status_name, permissionV1.PrivilegeElevation_Status_value,
		),
	}
	repo.init()
	return repo
}

func (r *PrivilegeElevationRepo) init() {
	r.repository = entCrud.NewRepository[
		ent.PrivilegeElevationQuery, ent.PrivilegeElevationSelect,
		ent.PrivilegeElevationCreate, ent.PrivilegeElevationCreateBulk,
		ent.PrivilegeElevationUpdate, ent.PrivilegeElevationUpdateOne,
		ent.PrivilegeElevationDelete,
		predicate.PrivilegeElevation,
		permissionV1.PrivilegeElevation, ent.PrivilegeElevation,
	](r.mapper)

	r.mapper.AppendConverters(copierutil.NewTimeStringConverterPair())
	r.mapper.AppendConverters(copierutil.NewTimeTimestamppbConverterPair())

	r.mapper.AppendConverters(r.statusConverter.NewConverterPair())
}

func (r *PrivilegeElevationRepo) List(ctx context.Context, req *paginationV1.PagingRequest) (*permissionV1.ListPrivilegeElevationResponse, error) {
	if req == nil {
		return nil, permissionV1.ErrorBadRequest("invalid parameter")
	}

	builder := r.entClient.Client().PrivilegeElevation.Query()

	ret, err := r.repository.ListWithPaging(ctx, builder, builder.Clone(), req)
	if err != nil {
		return nil, err
	}
	if ret == nil {
		return &permissionV1.ListPrivilegeElevationResponse{Total: 0, Items: nil}, nil
	}

	return &permissionV1.ListPrivilegeElevationResponse{
		Total: uint32(ret.Total),
		Items: ret.Items,
	}, nil
}

func (r *PrivilegeElevationRepo) Get(ctx context.Context, req *permissionV1.GetPrivilegeElevationRequest) (*permissionV1.PrivilegeElevation, error) {
	if req == nil || req.GetId() <= 0 {
		return nil, permissionV1.ErrorBadRequest("invalid parameter")
	}

	row, err := r.entClient.Client().PrivilegeElevation.Get(ctx, req.GetId())
	if err != nil {
		if ent.IsNotFound(err) {
			return nil, permissionV1.ErrorNotFound("privilege elevation not found")
		}
		r.log.Errorf("query privilege elevation failed: %s", err.Error())
		return nil, permissionV1.ErrorInternalServerError("query privilege elevation failed")
	}

	return r.toProto(row), nil
}

// GetEntity 取 ent 实体（内部流转用）。
func (r *PrivilegeElevationRepo) GetEntity(ctx context.Context, id int64) (*ent.PrivilegeElevation, error) {
	row, err := r.entClient.Client().PrivilegeElevation.Get(ctx, id)
	if err != nil {
		if ent.IsNotFound(err) {
			return nil, permissionV1.ErrorNotFound("privilege elevation not found")
		}
		r.log.Errorf("query privilege elevation failed: %s", err.Error())
		return nil, permissionV1.ErrorInternalServerError("query privilege elevation failed")
	}
	return row, nil
}

func (r *PrivilegeElevationRepo) Create(ctx context.Context, data *permissionV1.PrivilegeElevation) (*ent.PrivilegeElevation, error) {
	if data == nil {
		return nil, permissionV1.ErrorBadRequest("invalid parameter")
	}

	builder := r.entClient.Client().PrivilegeElevation.
		Create().
		SetNillableTenantID(data.TenantId).
		SetNillableUserID(data.UserId).
		SetNillableRoleID(data.RoleId).
		SetNillableReason(data.Reason).
		SetNillableDurationMinutes(data.DurationMinutes).
		SetNillableRequireApproval(data.RequireApproval).
		SetNillableCreatedBy(data.CreatedBy)

	if data.Status != nil {
		builder.SetStatus(privilegeelevation.Status(data.GetStatus().String()))
	}

	row, err := builder.Save(ctx)
	if err != nil {
		r.log.Errorf("insert privilege elevation failed: %s", err.Error())
		return nil, permissionV1.ErrorInternalServerError("insert privilege elevation failed")
	}
	return row, nil
}

// UpdateStatus 更新状态与审批相关字段（审批/撤销/到期时调用）。
func (r *PrivilegeElevationRepo) UpdateStatus(
	ctx context.Context,
	id int64,
	status permissionV1.PrivilegeElevation_Status,
	approverID int64,
	comment string,
	approvedAt, startAt, expiresAt *time.Time,
) error {
	if id <= 0 {
		return permissionV1.ErrorBadRequest("invalid parameter")
	}

	builder := r.entClient.Client().PrivilegeElevation.
		UpdateOneID(id).
		SetStatus(privilegeelevation.Status(status.String()))

	if approverID > 0 {
		builder.SetApproverID(approverID)
	}
	if comment != "" {
		builder.SetApproveComment(comment)
	}
	if approvedAt != nil {
		builder.SetApprovedAt(*approvedAt)
	}
	if startAt != nil {
		builder.SetStartAt(*startAt)
	}
	if expiresAt != nil {
		builder.SetExpiresAt(*expiresAt)
	}

	if err := builder.Exec(ctx); err != nil {
		r.log.Errorf("update privilege elevation status failed: %s", err.Error())
		return permissionV1.ErrorInternalServerError("update privilege elevation status failed")
	}
	return nil
}

// ListActiveForUser 查询某用户当前生效中的激活（APPROVED 且未到期）。
func (r *PrivilegeElevationRepo) ListActiveForUser(ctx context.Context, userID int64) ([]*permissionV1.PrivilegeElevation, error) {
	if userID <= 0 {
		return []*permissionV1.PrivilegeElevation{}, nil
	}

	now := time.Now()
	rows, err := r.entClient.Client().PrivilegeElevation.Query().
		Where(
			privilegeelevation.UserIDEQ(userID),
			privilegeelevation.StatusEQ(privilegeelevation.StatusApproved),
			privilegeelevation.Or(
				privilegeelevation.ExpiresAtIsNil(),
				privilegeelevation.ExpiresAtGT(now),
			),
		).
		All(ctx)
	if err != nil {
		r.log.Errorf("list active privilege elevations failed: %s", err.Error())
		return nil, permissionV1.ErrorInternalServerError("list active privilege elevations failed")
	}

	items := make([]*permissionV1.PrivilegeElevation, 0, len(rows))
	for _, row := range rows {
		items = append(items, r.toProto(row))
	}
	return items, nil
}

// ListExpired 列出已到期但状态仍为 APPROVED 的激活（到期回收任务用）。
func (r *PrivilegeElevationRepo) ListExpired(ctx context.Context, userID int64) ([]*permissionV1.PrivilegeElevation, error) {
	now := time.Now()

	q := r.entClient.Client().PrivilegeElevation.Query().
		Where(
			privilegeelevation.StatusEQ(privilegeelevation.StatusApproved),
			privilegeelevation.ExpiresAtNotNil(),
			privilegeelevation.ExpiresAtLTE(now),
		)
	if userID > 0 {
		q = q.Where(privilegeelevation.UserIDEQ(userID))
	}

	rows, err := q.All(ctx)
	if err != nil {
		r.log.Errorf("list expired privilege elevations failed: %s", err.Error())
		return nil, permissionV1.ErrorInternalServerError("list expired privilege elevations failed")
	}

	items := make([]*permissionV1.PrivilegeElevation, 0, len(rows))
	for _, row := range rows {
		items = append(items, r.toProto(row))
	}
	return items, nil
}

// ListByStatus 按状态列出激活（管理面筛选/统计用）。
func (r *PrivilegeElevationRepo) ListByStatus(ctx context.Context, status permissionV1.PrivilegeElevation_Status) ([]*permissionV1.PrivilegeElevation, error) {
	rows, err := r.entClient.Client().PrivilegeElevation.Query().
		Where(privilegeelevation.StatusEQ(privilegeelevation.Status(status.String()))).
		All(ctx)
	if err != nil {
		r.log.Errorf("list privilege elevations by status failed: %s", err.Error())
		return nil, permissionV1.ErrorInternalServerError("list privilege elevations failed")
	}

	items := make([]*permissionV1.PrivilegeElevation, 0, len(rows))
	for _, row := range rows {
		items = append(items, r.toProto(row))
	}
	return items, nil
}

// ListExpiringSoon 列出将在 within 内到期、且尚未发过到期提醒的生效激活。
// 供 JIT 到期提醒的周期任务扫描（提醒只发一次，靠 notified_at 把关）。
func (r *PrivilegeElevationRepo) ListExpiringSoon(ctx context.Context, within time.Duration) ([]*permissionV1.PrivilegeElevation, error) {
	now := time.Now()

	rows, err := r.entClient.Client().PrivilegeElevation.Query().
		Where(
			privilegeelevation.StatusEQ(privilegeelevation.StatusApproved),
			privilegeelevation.ExpiresAtNotNil(),
			privilegeelevation.ExpiresAtGT(now),
			privilegeelevation.ExpiresAtLTE(now.Add(within)),
			privilegeelevation.NotifiedAtIsNil(),
		).
		All(ctx)
	if err != nil {
		r.log.Errorf("list expiring privilege elevations failed: %s", err.Error())
		return nil, permissionV1.ErrorInternalServerError("list expiring privilege elevations failed")
	}

	items := make([]*permissionV1.PrivilegeElevation, 0, len(rows))
	for _, row := range rows {
		items = append(items, r.toProto(row))
	}
	return items, nil
}

// MarkNotified 落「已发到期提醒」时间戳（提醒只发一次的依据）。
func (r *PrivilegeElevationRepo) MarkNotified(ctx context.Context, id int64, at time.Time) error {
	return r.entClient.Client().PrivilegeElevation.UpdateOneID(id).
		SetNillableNotifiedAt(&at).
		Exec(ctx)
}

// ListByUser 列出某用户的全部激活申请（含历史）。
func (r *PrivilegeElevationRepo) ListByUser(ctx context.Context, userID int64) ([]*permissionV1.PrivilegeElevation, error) {
	if userID <= 0 {
		return []*permissionV1.PrivilegeElevation{}, nil
	}

	rows, err := r.entClient.Client().PrivilegeElevation.Query().
		Where(privilegeelevation.UserIDEQ(userID)).
		Order(ent.Desc(privilegeelevation.FieldCreatedAt)).
		All(ctx)
	if err != nil {
		r.log.Errorf("list privilege elevations by user failed: %s", err.Error())
		return nil, permissionV1.ErrorInternalServerError("list privilege elevations failed")
	}

	items := make([]*permissionV1.PrivilegeElevation, 0, len(rows))
	for _, row := range rows {
		items = append(items, r.toProto(row))
	}
	return items, nil
}

// HasPending 判断用户是否已有同角色的待审批申请（避免重复提交）。
func (r *PrivilegeElevationRepo) HasPending(ctx context.Context, userID, roleID int64) (bool, error) {
	return r.entClient.Client().PrivilegeElevation.Query().
		Where(
			privilegeelevation.UserIDEQ(userID),
			privilegeelevation.RoleIDEQ(roleID),
			privilegeelevation.StatusEQ(privilegeelevation.StatusPending),
		).
		Exist(ctx)
}

// ListPendingByUser 列出某用户待审批的申请。
func (r *PrivilegeElevationRepo) ListPendingByUser(ctx context.Context, userID int64) ([]*permissionV1.PrivilegeElevation, error) {
	rows, err := r.entClient.Client().PrivilegeElevation.Query().
		Where(
			privilegeelevation.UserIDEQ(userID),
			privilegeelevation.StatusEQ(privilegeelevation.StatusPending),
		).
		All(ctx)
	if err != nil {
		r.log.Errorf("list pending privilege elevations failed: %s", err.Error())
		return nil, permissionV1.ErrorInternalServerError("list pending privilege elevations failed")
	}

	items := make([]*permissionV1.PrivilegeElevation, 0, len(rows))
	for _, row := range rows {
		items = append(items, r.toProto(row))
	}
	return items, nil
}

// ListByStatuses 按多个状态列出（如待审批 + 生效中）。
func (r *PrivilegeElevationRepo) ListByStatuses(ctx context.Context, statuses ...permissionV1.PrivilegeElevation_Status) ([]*permissionV1.PrivilegeElevation, error) {
	if len(statuses) == 0 {
		return []*permissionV1.PrivilegeElevation{}, nil
	}

	names := make([]privilegeelevation.Status, 0, len(statuses))
	for _, s := range statuses {
		names = append(names, privilegeelevation.Status(s.String()))
	}

	rows, err := r.entClient.Client().PrivilegeElevation.Query().
		Where(privilegeelevation.StatusIn(names...)).
		All(ctx)
	if err != nil {
		r.log.Errorf("list privilege elevations by statuses failed: %s", err.Error())
		return nil, permissionV1.ErrorInternalServerError("list privilege elevations failed")
	}

	items := make([]*permissionV1.PrivilegeElevation, 0, len(rows))
	for _, row := range rows {
		items = append(items, r.toProto(row))
	}
	return items, nil
}

// CountByStatuses 统计各状态数量（按 ent 分组）。
func (r *PrivilegeElevationRepo) CountByStatuses(ctx context.Context) (map[privilegeelevation.Status]int, error) {
	type statusCount struct {
		Status privilegeelevation.Status `json:"status"`
		Count  int                       `json:"count"`
	}
	var rows []statusCount
	err := r.entClient.Client().PrivilegeElevation.Query().
		GroupBy(privilegeelevation.FieldStatus).
		Aggregate(ent.Count()).
		Scan(ctx, &rows)
	if err != nil {
		r.log.Errorf("count privilege elevations by status failed: %s", err.Error())
		return nil, permissionV1.ErrorInternalServerError("count privilege elevations failed")
	}
	out := make(map[privilegeelevation.Status]int, len(rows))
	for _, row := range rows {
		out[row.Status] = row.Count
	}
	return out, nil
}

// ListAll 列出全部激活申请（批量导出/巡检用）。
func (r *PrivilegeElevationRepo) ListAll(ctx context.Context) ([]*permissionV1.PrivilegeElevation, error) {
	rows, err := r.entClient.Client().PrivilegeElevation.Query().
		Order(ent.Desc(privilegeelevation.FieldCreatedAt)).
		All(ctx)
	if err != nil {
		r.log.Errorf("list all privilege elevations failed: %s", err.Error())
		return nil, permissionV1.ErrorInternalServerError("list privilege elevations failed")
	}

	items := make([]*permissionV1.PrivilegeElevation, 0, len(rows))
	for _, row := range rows {
		items = append(items, r.toProto(row))
	}
	return items, nil
}

// ListByTenant 按租户列出激活申请。
func (r *PrivilegeElevationRepo) ListByTenant(ctx context.Context, tenantID int64) ([]*permissionV1.PrivilegeElevation, error) {
	q := r.entClient.Client().PrivilegeElevation.Query()
	if tenantID > 0 {
		q = q.Where(privilegeelevation.TenantIDEQ(tenantID))
	}

	rows, err := q.All(ctx)
	if err != nil {
		r.log.Errorf("list privilege elevations by tenant failed: %s", err.Error())
		return nil, permissionV1.ErrorInternalServerError("list privilege elevations failed")
	}

	items := make([]*permissionV1.PrivilegeElevation, 0, len(rows))
	for _, row := range rows {
		items = append(items, r.toProto(row))
	}
	return items, nil
}

// ExistsActive 判断用户是否已有某角色上的生效中激活（防重复激活）。
func (r *PrivilegeElevationRepo) ExistsActive(ctx context.Context, userID, roleID int64) (bool, error) {
	now := time.Now()
	return r.entClient.Client().PrivilegeElevation.Query().
		Where(
			privilegeelevation.UserIDEQ(userID),
			privilegeelevation.RoleIDEQ(roleID),
			privilegeelevation.StatusEQ(privilegeelevation.StatusApproved),
			privilegeelevation.Or(
				privilegeelevation.ExpiresAtIsNil(),
				privilegeelevation.ExpiresAtGT(now),
			),
		).
		Exist(ctx)
}

// Delete 删除激活记录（硬删，清理历史用）。
func (r *PrivilegeElevationRepo) Delete(ctx context.Context, id int64) error {
	if id <= 0 {
		return permissionV1.ErrorBadRequest("invalid parameter")
	}
	if err := r.entClient.Client().PrivilegeElevation.DeleteOneID(id).Exec(ctx); err != nil {
		r.log.Errorf("delete privilege elevation failed: %s", err.Error())
		return permissionV1.ErrorInternalServerError("delete privilege elevation failed")
	}
	return nil
}

// toProto 把 ent 实体转成 proto。
func (r *PrivilegeElevationRepo) toProto(row *ent.PrivilegeElevation) *permissionV1.PrivilegeElevation {
	out := &permissionV1.PrivilegeElevation{}
	if row == nil {
		return out
	}
	out.Id = &row.ID
	out.TenantId = row.TenantID
	out.UserId = row.UserID
	out.RoleId = row.RoleID
	out.Reason = row.Reason
	out.ApproveComment = row.ApproveComment
	out.ApproverId = row.ApproverID
	out.DurationMinutes = row.DurationMinutes
	out.RequireApproval = row.RequireApproval
	out.CreatedBy = row.CreatedBy
	out.UpdatedBy = row.UpdatedBy
	if row.Status != nil {
		if v, ok := permissionV1.PrivilegeElevation_Status_value[string(*row.Status)]; ok {
			st := permissionV1.PrivilegeElevation_Status(v)
			out.Status = &st
		}
	}
	if row.ApprovedAt != nil {
		out.ApprovedAt = timestamppb.New(*row.ApprovedAt)
	}
	if row.StartAt != nil {
		out.StartAt = timestamppb.New(*row.StartAt)
	}
	if row.ExpiresAt != nil {
		out.ExpiresAt = timestamppb.New(*row.ExpiresAt)
	}
	if row.CreatedAt != nil {
		out.CreatedAt = timestamppb.New(*row.CreatedAt)
	}
	if row.UpdatedAt != nil {
		out.UpdatedAt = timestamppb.New(*row.UpdatedAt)
	}
	return out
}

// GetByID 取激活 proto（内部工具）。
func (r *PrivilegeElevationRepo) GetByID(ctx context.Context, id int64) (*permissionV1.PrivilegeElevation, error) {
	if id <= 0 {
		return nil, permissionV1.ErrorBadRequest("invalid parameter")
	}
	row, err := r.entClient.Client().PrivilegeElevation.Get(ctx, id)
	if err != nil {
		if ent.IsNotFound(err) {
			return nil, permissionV1.ErrorNotFound("privilege elevation not found")
		}
		r.log.Errorf("query privilege elevation failed: %s", err.Error())
		return nil, permissionV1.ErrorInternalServerError("query privilege elevation failed")
	}
	return r.toProto(row), nil
}

// WithTx 事务执行（审批 + 临时角色绑定落库需原子）。
func (r *PrivilegeElevationRepo) WithTx(ctx context.Context, fn func(tx *ent.Tx) error) error {
	tx, err := r.entClient.Client().Tx(ctx)
	if err != nil {
		r.log.Errorf("start transaction failed: %s", err.Error())
		return permissionV1.ErrorInternalServerError("start transaction failed")
	}
	if err = fn(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	if err = tx.Commit(); err != nil {
		r.log.Errorf("transaction commit failed: %s", err.Error())
		return permissionV1.ErrorInternalServerError("transaction commit failed")
	}
	return nil
}
