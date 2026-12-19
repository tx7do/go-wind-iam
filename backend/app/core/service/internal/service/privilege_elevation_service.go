package service

import (
	"context"
	"fmt"
	"go-wind-iam/pkg/hook"
	"time"

	"github.com/go-kratos/kratos/v2/log"
	paginationV1 "github.com/tx7do/go-crud/api/gen/go/pagination/v1"
	"github.com/tx7do/go-utils/trans"
	"github.com/tx7do/kratos-bootstrap/bootstrap"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/timestamppb"

	identityV1 "go-wind-iam/api/gen/go/identity/service/v1"
	notificationV1 "go-wind-iam/api/gen/go/notification/service/v1"
	permissionV1 "go-wind-iam/api/gen/go/permission/service/v1"

	"go-wind-iam/app/core/service/internal/data"
	"go-wind-iam/app/core/service/internal/data/ent"
	"go-wind-iam/app/core/service/internal/data/ent/userrole"
	appViewer "go-wind-iam/pkg/entgo/viewer"
	"go-wind-iam/pkg/metadata"
	"go-wind-iam/pkg/task"
)

// 特权激活默认时长与上限（分钟）。
const (
	defaultElevationMinutes = 60
	maxElevationMinutes     = 24 * 60
)

// PrivilegeElevationService 特权激活（JIT / PIM 式）。
//
// 用户平时只有基础角色，需要时临时申请一个高权限角色，经审批（可选）后
// 在限定时间窗内生效，到期自动回收。生效期间以「带有效期的角色绑定」
// （sys_user_roles.source = JIT）落库，到期由 Expire 回收。
type PrivilegeElevationService struct {
	permissionV1.UnimplementedPrivilegeElevationServiceServer

	log *log.Helper

	elevationRepo *data.PrivilegeElevationRepo
	userRoleRepo  *data.UserRoleRepo

	// userRepo 查申请人邮箱（到期提醒收件人）。为 nil 时跳过提醒（兼容单测）。
	userRepo data.UserRepo
	// notifier 到期提醒通知出口（PRIVILEGE_EXPIRING 事件，显式走 EMAIL 投递给本人）。
	notifier Notifier

	// hooks 事件钩子（Hook/Action 扩展点）。为 nil 时跳过（兼容单测）。
	hooks *hook.Handler

	// periodicStore 周期任务配置（开关管理面可停）。为 nil 时视为启用（兼容单测）。
	periodicStore *task.PeriodicConfigStore
}

// SetHookHandler 注入事件钩子分发器（wiring 在构造完成后调用）。
func (s *PrivilegeElevationService) SetHookHandler(h *hook.Handler) {
	s.hooks = h
}

// SetPeriodicStore 注入周期任务配置存储（wiring 在构造完成后调用）。
func (s *PrivilegeElevationService) SetPeriodicStore(st *task.PeriodicConfigStore) {
	s.periodicStore = st
}

// SetUserRepo 注入用户仓储（到期提醒查收件人邮箱用，wiring 在构造完成后调用）。
func (s *PrivilegeElevationService) SetUserRepo(r data.UserRepo) {
	s.userRepo = r
}

// SetNotifier 注入通知出口（到期提醒用，wiring 在构造完成后调用）。
func (s *PrivilegeElevationService) SetNotifier(n Notifier) {
	s.notifier = n
}

// emitHook 派发事件（fail-open：失败只记日志，不影响主流程）。
func (s *PrivilegeElevationService) emitHook(ctx context.Context, t hook.EventType, tenantID, actorID, subjectID int64, payload map[string]any) {
	if s.hooks == nil {
		return
	}
	for _, res := range s.hooks.DispatchType(ctx, t, tenantID, actorID, subjectID, payload) {
		if res.Err != nil {
			s.log.Errorf("hook [%s] action [%s] failed: %s", t, res.Action, res.ErrorMessage)
		}
	}
}

func NewPrivilegeElevationService(
	ctx *bootstrap.Context,
	elevationRepo *data.PrivilegeElevationRepo,
	userRoleRepo *data.UserRoleRepo,
) *PrivilegeElevationService {
	return &PrivilegeElevationService{
		log:           ctx.NewLoggerHelper("privilege-elevation/service/core-service"),
		elevationRepo: elevationRepo,
		userRoleRepo:  userRoleRepo,
	}
}

func (s *PrivilegeElevationService) List(ctx context.Context, req *paginationV1.PagingRequest) (*permissionV1.ListPrivilegeElevationResponse, error) {
	return s.elevationRepo.List(ctx, req)
}

func (s *PrivilegeElevationService) Get(ctx context.Context, req *permissionV1.GetPrivilegeElevationRequest) (*permissionV1.PrivilegeElevation, error) {
	if req == nil || req.GetId() <= 0 {
		return nil, permissionV1.ErrorBadRequest("invalid parameter")
	}
	return s.elevationRepo.Get(ctx, req)
}

// Create 提交特权激活申请。
//
// require_approval = false 时申请即生效（直接落临时角色绑定）；
// 否则置 PENDING 等待审批。
func (s *PrivilegeElevationService) Create(ctx context.Context, req *permissionV1.CreatePrivilegeElevationRequest) (*permissionV1.PrivilegeElevation, error) {
	if req == nil || req.GetData() == nil {
		return nil, permissionV1.ErrorBadRequest("invalid parameter")
	}

	d := req.GetData()
	if d.GetUserId() <= 0 || d.GetRoleId() <= 0 {
		return nil, permissionV1.ErrorBadRequest("user_id and role_id are required")
	}

	// 激活时长：缺省 60 分钟，上限 24 小时
	minutes := d.GetDurationMinutes()
	if minutes <= 0 {
		minutes = defaultElevationMinutes
	}
	if minutes > maxElevationMinutes {
		minutes = maxElevationMinutes
	}

	requireApproval := true
	if d.RequireApproval != nil {
		requireApproval = d.GetRequireApproval()
	}

	// 防重复：已有同角色待审批申请时拒绝
	if hasPending, err := s.elevationRepo.HasPending(ctx, d.GetUserId(), d.GetRoleId()); err != nil {
		return nil, err
	} else if hasPending {
		return nil, permissionV1.ErrorBadRequest("a pending elevation for this role already exists")
	}

	if requireApproval {
		// 待审批
		status := permissionV1.PrivilegeElevation_PENDING
		d.Status = &status
	} else {
		// 申请即生效
		now := time.Now()
		status := permissionV1.PrivilegeElevation_APPROVED
		d.Status = &status
		d.ApproverId = nil
		startAt := now
		expiresAt := now.Add(time.Duration(minutes) * time.Minute)
		d.StartAt = timestamppb.New(startAt)
		d.ExpiresAt = timestamppb.New(expiresAt)
	}
	d.DurationMinutes = &minutes
	d.RequireApproval = &requireApproval

	if d.GetCreatedBy() == 0 {
		if operator, err := metadata.FromServerContext(ctx); err == nil && operator != nil {
			d.CreatedBy = &operator.UserId
		}
	}

	row, err := s.elevationRepo.Create(ctx, d)
	if err != nil {
		return nil, err
	}

	// 申请即生效时，立即下发临时角色绑定
	if !requireApproval {
		if err = s.grantTemporaryRole(ctx, d.GetUserId(), d.GetTenantId(), d.GetRoleId(), d.GetStartAt(), d.GetExpiresAt(), d.GetCreatedBy()); err != nil {
			s.log.Errorf("grant temporary role failed: %s", err.Error())
			return nil, err
		}
	}

	out, gerr := s.elevationRepo.GetByID(ctx, row.ID)
	if gerr != nil {
		return nil, gerr
	}

	s.emitHook(ctx, hook.EventElevationRequested, d.GetTenantId(), d.GetUserId(), row.ID, map[string]any{
		"elevation_id":     row.ID,
		"user_id":          d.GetUserId(),
		"role_id":          d.GetRoleId(),
		"duration_minutes": minutes,
		"require_approval": requireApproval,
		"status":           d.GetStatus().String(),
	})

	return out, nil
}

// Approve 审批：批准后按 duration_minutes 计算有效期并下发临时角色绑定；驳回则仅改状态。
func (s *PrivilegeElevationService) Approve(ctx context.Context, req *permissionV1.ApprovePrivilegeElevationRequest) (*emptypb.Empty, error) {
	if req == nil || req.GetId() <= 0 {
		return nil, permissionV1.ErrorBadRequest("invalid parameter")
	}

	entity, err := s.elevationRepo.GetEntity(ctx, req.GetId())
	if err != nil {
		return nil, err
	}

	if entity.Status != nil && *entity.Status != "PENDING" {
		return nil, permissionV1.ErrorBadRequest("elevation is not pending")
	}

	var approverID int64
	if operator, merr := metadata.FromServerContext(ctx); merr == nil && operator != nil {
		approverID = int64(operator.UserId)
	}

	now := time.Now()

	if !req.GetApproved() {
		if err = s.elevationRepo.UpdateStatus(
			ctx, req.GetId(),
			permissionV1.PrivilegeElevation_REJECTED,
			approverID, req.GetComment(),
			&now, nil, nil,
		); err != nil {
			return nil, err
		}
		s.emitHook(ctx, hook.EventElevationApproved, entityTenantID(entity), approverID, req.GetId(), map[string]any{
			"elevation_id": req.GetId(),
			"approved":     false,
			"comment":      req.GetComment(),
		})
		return &emptypb.Empty{}, nil
	}

	minutes := req.GetDurationMinutes()
	if minutes <= 0 {
		if entity.DurationMinutes != nil {
			minutes = *entity.DurationMinutes
		}
	}
	if minutes <= 0 {
		minutes = defaultElevationMinutes
	}
	if minutes > maxElevationMinutes {
		minutes = maxElevationMinutes
	}

	startAt := now
	expiresAt := now.Add(time.Duration(minutes) * time.Minute)

	// 先落状态再下发绑定，保证失败可重试（状态为 APPROVED 但绑定缺失会被 Expire 兜底）
	if err = s.elevationRepo.UpdateStatus(
		ctx, req.GetId(),
		permissionV1.PrivilegeElevation_APPROVED,
		approverID, req.GetComment(),
		&now, &startAt, &expiresAt,
	); err != nil {
		return nil, err
	}

	var userID, roleID, tenantID int64
	if entity.UserID != nil {
		userID = *entity.UserID
	}
	if entity.RoleID != nil {
		roleID = *entity.RoleID
	}
	if entity.TenantID != nil {
		tenantID = *entity.TenantID
	}
	if userID <= 0 || roleID <= 0 {
		return &emptypb.Empty{}, nil
	}

	if err = s.grantTemporaryRole(ctx, userID, tenantID, roleID, timestamppb.New(startAt), timestamppb.New(expiresAt), approverID); err != nil {
		s.log.Errorf("grant temporary role failed: %s", err.Error())
		return nil, err
	}

	s.emitHook(ctx, hook.EventElevationApproved, tenantID, approverID, req.GetId(), map[string]any{
		"elevation_id":     req.GetId(),
		"approved":         true,
		"user_id":          userID,
		"role_id":          roleID,
		"duration_minutes": minutes,
	})

	return &emptypb.Empty{}, nil
}

// Revoke 提前撤销：状态置 REVOKED 并回收临时角色绑定。
func (s *PrivilegeElevationService) Revoke(ctx context.Context, req *permissionV1.RevokePrivilegeElevationRequest) (*emptypb.Empty, error) {
	if req == nil || req.GetId() <= 0 {
		return nil, permissionV1.ErrorBadRequest("invalid parameter")
	}

	entity, err := s.elevationRepo.GetEntity(ctx, req.GetId())
	if err != nil {
		return nil, err
	}

	if err = s.elevationRepo.UpdateStatus(
		ctx, req.GetId(),
		permissionV1.PrivilegeElevation_REVOKED,
		0, req.GetComment(),
		nil, nil, nil,
	); err != nil {
		return nil, err
	}

	if entity.UserID != nil && entity.RoleID != nil {
		var entityTenantID int64
		if entity.TenantID != nil {
			entityTenantID = *entity.TenantID
		}
		if err = s.revokeTemporaryRole(ctx, *entity.UserID, entityTenantID, *entity.RoleID); err != nil {
			s.log.Errorf("revoke temporary role failed: %s", err.Error())
			return nil, err
		}
	}

	s.emitHook(ctx, hook.EventElevationRevoked, entityTenantID(entity), 0, req.GetId(), map[string]any{
		"elevation_id": req.GetId(),
		"comment":      req.GetComment(),
	})

	return &emptypb.Empty{}, nil
}

// ListActiveForUser 查询某用户当前生效中的特权激活。
func (s *PrivilegeElevationService) ListActiveForUser(ctx context.Context, req *permissionV1.ListActivePrivilegeElevationsRequest) (*permissionV1.ListPrivilegeElevationResponse, error) {
	if req == nil || req.GetUserId() <= 0 {
		return nil, permissionV1.ErrorBadRequest("invalid parameter")
	}

	items, err := s.elevationRepo.ListActiveForUser(ctx, req.GetUserId())
	if err != nil {
		return nil, err
	}

	return &permissionV1.ListPrivilegeElevationResponse{
		Items: items,
		Total: uint32(len(items)),
	}, nil
}

// Expire 扫描并回收已到期的激活：状态置 EXPIRED 并删除对应的临时角色绑定。
func (s *PrivilegeElevationService) Expire(ctx context.Context, req *permissionV1.ExpirePrivilegeElevationsRequest) (*permissionV1.ExpirePrivilegeElevationsResponse, error) {
	var userID int64
	if req != nil {
		userID = req.GetUserId()
	}

	expired, err := s.elevationRepo.ListExpired(ctx, userID)
	if err != nil {
		return nil, err
	}

	resp := &permissionV1.ExpirePrivilegeElevationsResponse{}
	for _, item := range expired {
		if err = s.elevationRepo.UpdateStatus(
			ctx, item.GetId(),
			permissionV1.PrivilegeElevation_EXPIRED,
			0, "",
			nil, nil, nil,
		); err != nil {
			s.log.Errorf("mark elevation %d expired failed: %s", item.GetId(), err.Error())
			continue
		}

		if item.GetUserId() > 0 && item.GetRoleId() > 0 {
			if rerr := s.revokeTemporaryRole(ctx, item.GetUserId(), item.GetTenantId(), item.GetRoleId()); rerr != nil {
				s.log.Errorf("revoke expired temporary role failed: %s", rerr.Error())
			}
		}

		resp.Expired++
		resp.ElevationIds = append(resp.ElevationIds, item.GetId())

		s.emitHook(ctx, hook.EventElevationExpired, item.GetTenantId(), 0, item.GetId(), map[string]any{
			"elevation_id": item.GetId(),
			"user_id":      item.GetUserId(),
			"role_id":      item.GetRoleId(),
		})
	}

	return resp, nil
}

// elevationReminderWindow 到期提醒提前量：激活将在该窗口内到期时提醒本人。
const elevationReminderWindow = 15 * time.Minute

// AsyncExpire JIT 特权激活到期回收的 asynq 周期任务 handler。
//
// 系统级常驻定时任务（每 2 分钟），不写入 sys_tasks 表（与通知台账清扫同构）。
// 用系统 viewer 上下文跨租户扫全部到期激活：状态置 EXPIRED 并回收临时角色绑定。
// 到期前先做一轮「即将到期」提醒（只发一次，靠 notified_at 把关）。
func (s *PrivilegeElevationService) AsyncExpire(taskType string, _ *task.PrivilegeElevationExpireTaskData) error {
	if !periodicTaskEnabled(s.periodicStore, s.log, "privilege_elevation_expire") {
		s.log.Infof("AsyncExpire(%s): disabled by config, skip", taskType)
		return nil
	}
	ctx := appViewer.NewSystemViewerContext(context.Background())

	s.remindExpiring(ctx)

	resp, err := s.Expire(ctx, &permissionV1.ExpirePrivilegeElevationsRequest{})
	if err != nil {
		s.log.Errorf("AsyncExpire: expire failed: %s", err.Error())
		return err
	}

	if resp.GetExpired() > 0 {
		s.log.Infof("AsyncExpire(%s): %d privilege elevation(s) expired", taskType, resp.GetExpired())
	}

	return nil
}

// remindExpiring 给即将到期的激活发提醒（fail-open：任何失败只记日志，不影响回收主流程）。
// 提醒只发一次：发送成功才落 notified_at；失败则下个周期重试（到期后自然不再命中）。
func (s *PrivilegeElevationService) remindExpiring(ctx context.Context) {
	if s.notifier == nil || s.userRepo == nil {
		return
	}

	items, err := s.elevationRepo.ListExpiringSoon(ctx, elevationReminderWindow)
	if err != nil {
		s.log.Warnf("remindExpiring: list expiring elevations failed: %s", err.Error())
		return
	}
	if len(items) == 0 {
		return
	}

	for _, item := range items {
		user, err := s.userRepo.Get(ctx, &identityV1.GetUserRequest{
			QueryBy: &identityV1.GetUserRequest_Id{Id: item.GetUserId()},
		})
		if err != nil || user == nil || user.GetEmail() == "" {
			// 没有邮箱可投（未绑定邮箱）：不打 notified_at，也不反复刷日志——
			// 这类行到期后会被 Expire 收掉，提醒自然消失。
			s.log.Debugf("remindExpiring: elevation %d has no reachable email", item.GetId())
			continue
		}

		minutes := int32(0)
		if item.GetExpiresAt() != nil {
			minutes = int32(time.Until(item.GetExpiresAt().AsTime()).Minutes())
			if minutes < 1 {
				minutes = 1
			}
		}

		if _, err = s.notifier.SendDirect(ctx, &notificationV1.SendDirectNotificationRequest{
			EventType:       notificationV1.EventType_PRIVILEGE_EXPIRING,
			Channel:         notificationV1.Channel_EMAIL.Enum(),
			Target:          user.GetEmail(),
			RecipientUserId: trans.Ptr(item.GetUserId()),
			RelatedId:       trans.Ptr(item.GetId()),
			Title:           "Privilege elevation expiring soon",
			Content: fmt.Sprintf("your temporary role activation #%d (role %d) expires in about %d minute(s)",
				item.GetId(), item.GetRoleId(), minutes),
		}); err != nil {
			s.log.Warnf("remindExpiring: send expiring notice for elevation %d failed: %s", item.GetId(), err.Error())
			continue
		}

		if err = s.elevationRepo.MarkNotified(ctx, item.GetId(), time.Now()); err != nil {
			s.log.Warnf("remindExpiring: mark notified for elevation %d failed: %s", item.GetId(), err.Error())
		}
	}
}

// SyncTemporaryRole 临时角色下发/回收（内部调用）。
func (s *PrivilegeElevationService) SyncTemporaryRole(ctx context.Context, req *permissionV1.SyncTemporaryRoleRequest) (*emptypb.Empty, error) {
	if req == nil || req.GetUserId() <= 0 || req.GetRoleId() <= 0 {
		return nil, permissionV1.ErrorBadRequest("invalid parameter")
	}

	if req.GetGrant() {
		if req.GetExpiresAt() == nil {
			return nil, permissionV1.ErrorBadRequest("expires_at is required when granting")
		}
		if err := s.grantTemporaryRole(ctx, req.GetUserId(), req.GetTenantId(), req.GetRoleId(),
			req.GetStartAt(), req.GetExpiresAt(), req.GetOperatorId()); err != nil {
			return nil, err
		}
		return &emptypb.Empty{}, nil
	}

	if err := s.revokeTemporaryRole(ctx, req.GetUserId(), req.GetTenantId(), req.GetRoleId()); err != nil {
		return nil, err
	}
	return &emptypb.Empty{}, nil
}

// entityTenantID 取激活记录的租户 ID（entity 可能为 nil）。
func entityTenantID(entity *ent.PrivilegeElevation) int64 {
	if entity == nil || entity.TenantID == nil {
		return 0
	}
	return *entity.TenantID
}

// grantTemporaryRole 写入一条 source=JIT、带有效期的角色绑定。
//
// 已存在同角色绑定（手工/动态/其他）时不覆盖，避免误改既有权限；
// 仅在不存在同角色绑定时新增。
func (s *PrivilegeElevationService) grantTemporaryRole(
	ctx context.Context,
	userID, tenantID, roleID int64,
	startAt, expiresAt *timestamppbTime,
	operatorID int64,
) error {
	if userID <= 0 || roleID <= 0 {
		return nil
	}

	exists, err := s.elevationRepo.EntClient().Client().UserRole.Query().
		Where(
			userrole.UserIDEQ(userID),
			userrole.RoleIDEQ(roleID),
		).
		Exist(ctx)
	if err != nil {
		s.log.Errorf("query user role failed: %s", err.Error())
		return permissionV1.ErrorInternalServerError("query user role failed")
	}
	if exists {
		// 已有同角色绑定：若其是 JIT 绑定则续期，否则保留原绑定
		if err = s.extendTemporaryBinding(ctx, userID, roleID, startAt, expiresAt); err != nil {
			return err
		}
		return nil
	}

	builder := s.elevationRepo.EntClient().Client().UserRole.
		Create().
		SetUserID(userID).
		SetRoleID(roleID).
		SetStatus(userrole.StatusActive).
		SetSource(userrole.SourceJit).
		SetIsPrimary(false).
		SetAssignedAt(time.Now())

	if tenantID > 0 {
		builder.SetTenantID(tenantID)
	}
	if operatorID > 0 {
		builder.SetAssignedBy(operatorID)
		builder.SetCreatedBy(operatorID)
	}
	if startAt != nil {
		builder.SetStartAt(startAt.AsTime())
	}
	if expiresAt != nil {
		builder.SetEndAt(expiresAt.AsTime())
	}

	if err = builder.Exec(ctx); err != nil {
		s.log.Errorf("grant temporary role failed: %s", err.Error())
		return permissionV1.ErrorInternalServerError("grant temporary role failed")
	}
	return nil
}

// extendTemporaryBinding 若已存在 JIT 绑定，则把有效期延长到新的窗口。
func (s *PrivilegeElevationService) extendTemporaryBinding(
	ctx context.Context,
	userID, roleID int64,
	startAt, expiresAt *timestamppbTime,
) error {
	builder := s.elevationRepo.EntClient().Client().UserRole.
		Update().
		Where(
			userrole.UserIDEQ(userID),
			userrole.RoleIDEQ(roleID),
			userrole.SourceEQ(userrole.SourceJit),
		)
	if startAt != nil {
		builder.SetStartAt(startAt.AsTime())
	}
	if expiresAt != nil {
		builder.SetEndAt(expiresAt.AsTime())
	}
	if _, err := builder.Save(ctx); err != nil {
		s.log.Errorf("extend temporary binding failed: %s", err.Error())
		return permissionV1.ErrorInternalServerError("extend temporary binding failed")
	}
	return nil
}

// revokeTemporaryRole 删除 source=JIT 的角色绑定（不影响手工/动态绑定）。
func (s *PrivilegeElevationService) revokeTemporaryRole(ctx context.Context, userID, tenantID, roleID int64) error {
	if userID <= 0 || roleID <= 0 {
		return nil
	}

	q := s.elevationRepo.EntClient().Client().UserRole.Delete().
		Where(
			userrole.UserIDEQ(userID),
			userrole.RoleIDEQ(roleID),
			userrole.SourceEQ(userrole.SourceJit),
		)
	if tenantID > 0 {
		q = q.Where(userrole.TenantIDEQ(tenantID))
	}

	if _, err := q.Exec(ctx); err != nil {
		s.log.Errorf("revoke temporary role failed: %s", err.Error())
		return permissionV1.ErrorInternalServerError("revoke temporary role failed")
	}
	return nil
}

// 确保 ent 包在未显式使用时也参与编译检查。
var _ = ent.UserRole{}

// timestamppbTime 本地别名，避免与 protobuf 包名冲突。
type timestamppbTime = timestamppb.Timestamp
