package service

import (
	"context"
	"go-wind-iam/pkg/hook"
	"strings"
	"time"

	"github.com/go-kratos/kratos/v2/log"
	paginationV1 "github.com/tx7do/go-crud/api/gen/go/pagination/v1"
	"github.com/tx7do/go-utils/trans"
	"github.com/tx7do/kratos-bootstrap/bootstrap"
	"google.golang.org/protobuf/types/known/emptypb"

	identityV1 "go-wind-iam/api/gen/go/identity/service/v1"
	permissionV1 "go-wind-iam/api/gen/go/permission/service/v1"

	"go-wind-iam/app/core/service/internal/data"
	"go-wind-iam/app/core/service/internal/data/ent"
	"go-wind-iam/app/core/service/internal/data/ent/userrole"

	appViewer "go-wind-iam/pkg/entgo/viewer"
	"go-wind-iam/pkg/task"
)

// DynamicGroupService 动态组服务：基于用户属性规则自动维护组成员。
//
// 成员身份以角色绑定（sys_user_roles.source = DYNAMIC）承载：
// 重算时把「规则命中的用户」写入该动态组对应的角色，并清理不再命中的动态绑定；
// 手工绑定（source = MANUAL）不受重算影响。
type DynamicGroupService struct {
	permissionV1.UnimplementedDynamicGroupServiceServer

	log *log.Helper

	dynamicGroupRepo *data.DynamicGroupRepo
	userRoleRepo     *data.UserRoleRepo

	// hooks 事件钩子（Hook/Action 扩展点）。为 nil 时跳过（兼容单测）。
	hooks *hook.Handler

	// periodicStore 周期任务配置（开关管理面可停）。为 nil 时视为启用（兼容单测）。
	periodicStore *task.PeriodicConfigStore
}

// SetPeriodicStore 注入周期任务配置存储（wiring 在构造完成后调用）。
func (s *DynamicGroupService) SetPeriodicStore(st *task.PeriodicConfigStore) {
	s.periodicStore = st
}

// SetHookHandler 注入事件钩子分发器（wiring 在构造完成后调用）。
func (s *DynamicGroupService) SetHookHandler(h *hook.Handler) {
	s.hooks = h
}

// emitHook 派发事件（fail-open：失败只记日志，不影响主流程）。
func (s *DynamicGroupService) emitHook(ctx context.Context, t hook.EventType, tenantID, actorID, subjectID int64, payload map[string]any) {
	if s.hooks == nil {
		return
	}
	for _, res := range s.hooks.DispatchType(ctx, t, tenantID, actorID, subjectID, payload) {
		if res.Err != nil {
			s.log.Errorf("hook [%s] action [%s] failed: %s", t, res.Action, res.ErrorMessage)
		}
	}
}

func NewDynamicGroupService(
	ctx *bootstrap.Context,
	dynamicGroupRepo *data.DynamicGroupRepo,
	userRoleRepo *data.UserRoleRepo,
) *DynamicGroupService {
	return &DynamicGroupService{
		log:              ctx.NewLoggerHelper("dynamic-group/service/core-service"),
		dynamicGroupRepo: dynamicGroupRepo,
		userRoleRepo:     userRoleRepo,
	}
}

func (s *DynamicGroupService) List(ctx context.Context, req *paginationV1.PagingRequest) (*permissionV1.ListDynamicGroupResponse, error) {
	return s.dynamicGroupRepo.List(ctx, req)
}

func (s *DynamicGroupService) Get(ctx context.Context, req *permissionV1.GetDynamicGroupRequest) (*permissionV1.DynamicGroup, error) {
	if req == nil {
		return nil, permissionV1.ErrorBadRequest("invalid parameter")
	}
	return s.dynamicGroupRepo.Get(ctx, req)
}

func (s *DynamicGroupService) Create(ctx context.Context, req *permissionV1.CreateDynamicGroupRequest) (*emptypb.Empty, error) {
	if req == nil || req.Data == nil {
		return nil, permissionV1.ErrorBadRequest("invalid parameter")
	}
	if strings.TrimSpace(req.Data.GetCode()) == "" {
		return nil, permissionV1.ErrorBadRequest("code is required")
	}
	if req.Data.GetRoleId() <= 0 {
		return nil, permissionV1.ErrorBadRequest("role_id is required")
	}
	if _, err := data.ParseDynamicGroupRule(req.Data.GetRule()); err != nil {
		return nil, permissionV1.ErrorBadRequest("invalid rule: %s", err.Error())
	}
	if err := s.dynamicGroupRepo.Create(ctx, req); err != nil {
		return nil, err
	}
	return &emptypb.Empty{}, nil
}

func (s *DynamicGroupService) Update(ctx context.Context, req *permissionV1.UpdateDynamicGroupRequest) (*emptypb.Empty, error) {
	if req == nil || req.Data == nil || req.Data.GetId() <= 0 {
		return nil, permissionV1.ErrorBadRequest("invalid parameter")
	}
	if req.Data.GetRule() != "" {
		if _, err := data.ParseDynamicGroupRule(req.Data.GetRule()); err != nil {
			return nil, permissionV1.ErrorBadRequest("invalid rule: %s", err.Error())
		}
	}
	if err := s.dynamicGroupRepo.Update(ctx, req); err != nil {
		return nil, err
	}
	return &emptypb.Empty{}, nil
}

func (s *DynamicGroupService) Delete(ctx context.Context, req *permissionV1.DeleteDynamicGroupRequest) (*emptypb.Empty, error) {
	if req == nil || req.GetId() <= 0 {
		return nil, permissionV1.ErrorBadRequest("invalid parameter")
	}
	if err := s.dynamicGroupRepo.Delete(ctx, req); err != nil {
		return nil, err
	}
	return &emptypb.Empty{}, nil
}

// Reconcile 重算单个动态组的成员。
func (s *DynamicGroupService) Reconcile(ctx context.Context, req *permissionV1.ReconcileDynamicGroupRequest) (*permissionV1.ReconcileDynamicGroupResponse, error) {
	if req == nil || req.GetId() <= 0 {
		return nil, permissionV1.ErrorBadRequest("invalid parameter")
	}

	group, err := s.dynamicGroupRepo.Get(ctx, &permissionV1.GetDynamicGroupRequest{
		QueryBy: &permissionV1.GetDynamicGroupRequest_Id{Id: req.GetId()},
	})
	if err != nil {
		return nil, err
	}

	return s.reconcileGroup(ctx, group, req.GetPrune())
}

// ReconcileAll 重算全部启用的动态组。
func (s *DynamicGroupService) ReconcileAll(ctx context.Context, req *permissionV1.ReconcileAllDynamicGroupsRequest) (*permissionV1.ReconcileAllDynamicGroupsResponse, error) {
	groups, err := s.dynamicGroupRepo.ListAllEnabled(ctx)
	if err != nil {
		return nil, err
	}

	results := make([]*permissionV1.ReconcileDynamicGroupResponse, 0, len(groups))
	for _, group := range groups {
		resp, err := s.reconcileGroup(ctx, group, req.GetPrune())
		if err != nil {
			s.log.Errorf("reconcile dynamic group %d failed: %s", group.GetId(), err.Error())
			continue
		}
		results = append(results, resp)
	}

	return &permissionV1.ReconcileAllDynamicGroupsResponse{Results: results}, nil
}

// AsyncReconcileAll 动态组全量重算的 asynq 周期任务 handler。
//
// 系统级常驻定时任务（每 10 分钟），不写入 sys_tasks 表（与通知台账清扫同构）。
// 用系统 viewer 上下文：周期任务没有登录用户，跨租户扫全部启用动态组。
func (s *DynamicGroupService) AsyncReconcileAll(taskType string, taskData *task.DynamicGroupReconcileTaskData) error {
	if !periodicTaskEnabled(s.periodicStore, s.log, "dynamic_group_reconcile") {
		s.log.Infof("AsyncReconcileAll(%s): disabled by config, skip", taskType)
		return nil
	}
	ctx := appViewer.NewSystemViewerContext(context.Background())

	resp, err := s.ReconcileAll(ctx, &permissionV1.ReconcileAllDynamicGroupsRequest{
		Prune: trans.Ptr(taskData != nil && taskData.Prune),
	})
	if err != nil {
		s.log.Errorf("AsyncReconcileAll: reconcile failed: %s", err.Error())
		return err
	}

	var total int32
	for _, r := range resp.GetResults() {
		total += r.GetMatched()
	}
	s.log.Debugf("AsyncReconcileAll(%s): %d dynamic group(s) reconciled, %d member(s) matched",
		taskType, len(resp.GetResults()), total)

	return nil
}

// Preview 预演规则：返回命中的用户ID（不落库）。
func (s *DynamicGroupService) Preview(ctx context.Context, req *permissionV1.PreviewDynamicGroupRequest) (*permissionV1.PreviewDynamicGroupResponse, error) {
	if req == nil || strings.TrimSpace(req.GetRule()) == "" {
		return nil, permissionV1.ErrorBadRequest("rule is required")
	}

	rule, err := data.ParseDynamicGroupRule(req.GetRule())
	if err != nil {
		return nil, permissionV1.ErrorBadRequest("invalid rule: %s", err.Error())
	}

	users, err := s.dynamicGroupRepo.ListUsersByTenant(ctx, req.GetTenantId())
	if err != nil {
		return nil, err
	}

	matched := make([]int64, 0, len(users))
	for _, u := range users {
		if rule.MatchesWithResolver(u, s.groupMembershipResolver(ctx)) {
			matched = append(matched, u.GetId())
		}
	}

	return &permissionV1.PreviewDynamicGroupResponse{
		UserIds: matched,
		Total:   uint32(len(matched)),
	}, nil
}

// ListGroupsForUser 查询某用户当前命中的动态组。
func (s *DynamicGroupService) ListGroupsForUser(ctx context.Context, req *permissionV1.ListDynamicGroupsForUserRequest) (*permissionV1.ListDynamicGroupsForUserResponse, error) {
	if req == nil || req.GetUserId() <= 0 {
		return nil, permissionV1.ErrorBadRequest("invalid parameter")
	}

	roleIDs, err := s.userRoleRepo.ListRoleIDs(ctx, req.GetUserId(), false)
	if err != nil {
		return nil, err
	}
	if len(roleIDs) == 0 {
		return &permissionV1.ListDynamicGroupsForUserResponse{}, nil
	}

	groups, err := s.dynamicGroupRepo.ListAllEnabled(ctx)
	if err != nil {
		return nil, err
	}

	want := make(map[int64]struct{}, len(roleIDs))
	for _, id := range roleIDs {
		want[id] = struct{}{}
	}

	items := make([]*permissionV1.DynamicGroup, 0)
	for _, g := range groups {
		if g.GetRoleId() == 0 {
			continue
		}
		if _, ok := want[g.GetRoleId()]; ok {
			items = append(items, g)
		}
	}

	return &permissionV1.ListDynamicGroupsForUserResponse{
		Items: items,
		Total: uint32(len(items)),
	}, nil
}

// ReconcileUser 按当前用户属性实时重算其动态绑定（用户属性变化后的增量入口）。
//
// 对每个启用的动态组：命中且未绑定 → 新增动态绑定；不命中但存在动态绑定 → 移除。
func (s *DynamicGroupService) ReconcileUser(ctx context.Context, req *permissionV1.ReconcileDynamicGroupUserRequest) (*permissionV1.ReconcileDynamicGroupUserResponse, error) {
	if req == nil || req.GetUserId() <= 0 {
		return nil, permissionV1.ErrorBadRequest("invalid parameter")
	}

	resp := &permissionV1.ReconcileDynamicGroupUserResponse{}

	user, err := s.dynamicGroupRepo.GetUser(ctx, req.GetUserId())
	if err != nil {
		return nil, err
	}
	if user == nil {
		return resp, nil
	}

	groups, err := s.dynamicGroupRepo.ListAllEnabled(ctx)
	if err != nil {
		return nil, err
	}

	// 当前该用户已有的动态绑定角色集合
	boundRoleIDs, err := s.dynamicBindingRoleIDs(ctx, req.GetUserId())
	if err != nil {
		return nil, err
	}

	for _, group := range groups {
		roleID := group.GetRoleId()
		if roleID <= 0 {
			continue
		}
		// 租户隔离：动态组与用户不属于同一租户时跳过（tenant=0 视为平台级）
		if group.GetTenantId() > 0 && group.GetTenantId() != user.GetTenantId() {
			continue
		}

		rule, rerr := data.ParseDynamicGroupRule(group.GetRule())
		if rerr != nil {
			s.log.Errorf("dynamic group %d has invalid rule: %s", group.GetId(), rerr.Error())
			continue
		}

		hit := rule.MatchesWithResolver(user, s.groupMembershipResolver(ctx))
		_, bound := boundRoleIDs[roleID]

		switch {
		case hit && !bound:
			if err := s.addDynamicBindings(ctx, roleID, group.GetTenantId(), []int64{user.GetId()}); err != nil {
				return nil, err
			}
			resp.AddedGroupIds = append(resp.AddedGroupIds, group.GetId())
		case !hit && bound:
			if err := s.removeDynamicBindings(ctx, roleID, group.GetTenantId(), []int64{user.GetId()}); err != nil {
				return nil, err
			}
			resp.RemovedGroupIds = append(resp.RemovedGroupIds, group.GetId())
		}
	}

	return resp, nil
}

// groupMembershipResolver 构造嵌套组条件的成员资格解析器（P20 动态组嵌套）。
// 以已物化的 DYNAMIC 角色绑定反查组编码；查询失败返回空（fail-closed）。
// 缓存None——单次重算里每用户最多查一次。
func (s *DynamicGroupService) groupMembershipResolver(ctx context.Context) data.GroupMembershipResolver {
	return func(userID, tenantID int64) []string {
		return s.userDynamicGroupCodes(ctx, userID)
	}
}

// userDynamicGroupCodes 用户当前命中的启用动态组编码列表。
func (s *DynamicGroupService) userDynamicGroupCodes(ctx context.Context, userID int64) []string {
	rows, err := s.dynamicGroupRepo.EntClient().Client().UserRole.Query().
		Where(
			userrole.UserIDEQ(userID),
			userrole.SourceEQ(userrole.SourceDynamic),
		).
		All(ctx)
	if err != nil {
		s.log.Warnf("query user dynamic bindings failed: %s", err.Error())
		return nil
	}
	roleIDs := make([]int64, 0, len(rows))
	for _, row := range rows {
		if row.RoleID != nil && *row.RoleID > 0 {
			roleIDs = append(roleIDs, *row.RoleID)
		}
	}
	if len(roleIDs) == 0 {
		return nil
	}
	return s.dynamicGroupRepo.ListEnabledCodesByRoleIDs(ctx, roleIDs)
}

// dynamicBindingRoleIDs 列出某用户当前「动态来源」的角色绑定。
func (s *DynamicGroupService) dynamicBindingRoleIDs(ctx context.Context, userID int64) (map[int64]struct{}, error) {
	rows, err := s.dynamicGroupRepo.EntClient().Client().UserRole.Query().
		Where(
			userrole.UserIDEQ(userID),
			userrole.SourceEQ(userrole.SourceDynamic),
		).
		All(ctx)
	if err != nil {
		s.log.Errorf("query dynamic bindings failed: %s", err.Error())
		return nil, permissionV1.ErrorInternalServerError("query dynamic bindings failed")
	}

	out := make(map[int64]struct{}, len(rows))
	for _, row := range rows {
		if row.RoleID != nil {
			out[*row.RoleID] = struct{}{}
		}
	}
	return out, nil
}

// reconcileGroup 把规则命中的用户写成该动态组的角色绑定，并清理失效绑定。
func (s *DynamicGroupService) reconcileGroup(ctx context.Context, group *permissionV1.DynamicGroup, prune bool) (*permissionV1.ReconcileDynamicGroupResponse, error) {
	if group == nil || group.GetId() <= 0 {
		return nil, permissionV1.ErrorBadRequest("invalid parameter")
	}

	resp := &permissionV1.ReconcileDynamicGroupResponse{
		GroupId: group.GetId(),
	}

	rule, err := data.ParseDynamicGroupRule(group.GetRule())
	if err != nil {
		return nil, permissionV1.ErrorBadRequest("invalid rule: %s", err.Error())
	}

	roleID := group.GetRoleId()
	if roleID <= 0 {
		// 未绑定角色时无法落库，仅返回命中结果。
		users, lerr := s.dynamicGroupRepo.ListUsersByTenant(ctx, group.GetTenantId())
		if lerr != nil {
			return nil, lerr
		}
		for _, u := range users {
			if rule.MatchesWithResolver(u, s.groupMembershipResolver(ctx)) {
				resp.UserIds = append(resp.UserIds, u.GetId())
			}
		}
		resp.Matched = int32(len(resp.UserIds))
		_ = s.dynamicGroupRepo.MarkReconciled(ctx, group.GetId(), resp.Matched)
		return resp, nil
	}

	users, err := s.dynamicGroupRepo.ListUsersByTenant(ctx, group.GetTenantId())
	if err != nil {
		return nil, err
	}

	matchedIDs := make([]int64, 0, len(users))
	for _, u := range users {
		if rule.MatchesWithResolver(u, s.groupMembershipResolver(ctx)) {
			matchedIDs = append(matchedIDs, u.GetId())
		}
	}
	resp.UserIds = matchedIDs
	resp.Matched = int32(len(matchedIDs))

	added, removed, err := s.syncDynamicBindings(ctx, roleID, group.GetTenantId(), matchedIDs, prune)
	if err != nil {
		return nil, err
	}
	resp.Added = added
	resp.Removed = removed

	if err := s.dynamicGroupRepo.MarkReconciled(ctx, group.GetId(), resp.Matched); err != nil {
		s.log.Errorf("mark reconciled failed: %s", err.Error())
	}

	s.emitHook(ctx, hook.EventDynamicGroupReconciled, group.GetTenantId(), 0, group.GetId(), map[string]any{
		"group_id": group.GetId(),
		"role_id":  group.GetRoleId(),
		"matched":  resp.Matched,
		"added":    resp.Added,
		"removed":  resp.Removed,
		"prune":    prune,
	})

	return resp, nil
}

// syncDynamicBindings 按命中用户列表增删「动态来源」的角色绑定。
//
// 只操作 source = DYNAMIC 的绑定，手工绑定不受影响。
func (s *DynamicGroupService) syncDynamicBindings(ctx context.Context, roleID, tenantID int64, matchedIDs []int64, prune bool) (added, removed int32, err error) {
	existing, err := s.listDynamicBindingUserIDs(ctx, roleID, tenantID)
	if err != nil {
		return 0, 0, err
	}

	want := make(map[int64]struct{}, len(matchedIDs))
	for _, id := range matchedIDs {
		want[id] = struct{}{}
	}

	// 需要新增的动态绑定
	toAdd := make([]int64, 0)
	for _, id := range matchedIDs {
		if _, ok := existing[id]; !ok {
			toAdd = append(toAdd, id)
		}
	}

	// 需要清理的失效动态绑定
	toRemove := make([]int64, 0)
	if prune {
		for id := range existing {
			if _, ok := want[id]; !ok {
				toRemove = append(toRemove, id)
			}
		}
	}

	if len(toAdd) > 0 {
		if err := s.addDynamicBindings(ctx, roleID, tenantID, toAdd); err != nil {
			return 0, 0, err
		}
		added = int32(len(toAdd))
	}
	if len(toRemove) > 0 {
		if err := s.removeDynamicBindings(ctx, roleID, tenantID, toRemove); err != nil {
			return 0, 0, err
		}
		removed = int32(len(toRemove))
	}

	return added, removed, nil
}

// listDynamicBindingUserIDs 列出某角色下「动态来源」的绑定用户。
func (s *DynamicGroupService) listDynamicBindingUserIDs(ctx context.Context, roleID, tenantID int64) (map[int64]struct{}, error) {
	rows, err := s.dynamicGroupRepo.EntClient().Client().UserRole.Query().
		Where(
			userrole.RoleIDEQ(roleID),
			userrole.SourceEQ(userrole.SourceDynamic),
		).
		All(ctx)
	if err != nil {
		s.log.Errorf("query dynamic bindings failed: %s", err.Error())
		return nil, permissionV1.ErrorInternalServerError("query dynamic bindings failed")
	}

	out := make(map[int64]struct{}, len(rows))
	for _, row := range rows {
		if row.UserID != nil {
			out[*row.UserID] = struct{}{}
		}
	}
	return out, nil
}

// addDynamicBindings 写入动态来源的角色绑定（已存在则跳过）。
func (s *DynamicGroupService) addDynamicBindings(ctx context.Context, roleID, tenantID int64, userIDs []int64) error {
	now := time.Now()

	creates := make([]*ent.UserRoleCreate, 0, len(userIDs))
	for _, userID := range userIDs {
		c := s.dynamicGroupRepo.EntClient().Client().UserRole.
			Create().
			SetUserID(userID).
			SetRoleID(roleID).
			SetStatus(userrole.StatusActive).
			SetSource(userrole.SourceDynamic).
			SetIsPrimary(false).
			SetAssignedAt(now).
			SetCreatedAt(now)
		if tenantID > 0 {
			c.SetTenantID(tenantID)
		}
		creates = append(creates, c)
	}

	if len(creates) == 0 {
		return nil
	}

	// 唯一索引 (tenant_id, user_id, role_id)：并发/重复重算时跳过已存在的绑定。
	if err := s.dynamicGroupRepo.EntClient().Client().UserRole.CreateBulk(creates...).
		OnConflict().
		DoNothing().
		Exec(ctx); err != nil {
		s.log.Errorf("insert dynamic bindings failed: %s", err.Error())
		return permissionV1.ErrorInternalServerError("insert dynamic bindings failed")
	}

	return nil
}

// removeDynamicBindings 删除动态来源的角色绑定。
func (s *DynamicGroupService) removeDynamicBindings(ctx context.Context, roleID, tenantID int64, userIDs []int64) error {
	q := s.dynamicGroupRepo.EntClient().Client().UserRole.Delete().
		Where(
			userrole.RoleIDEQ(roleID),
			userrole.SourceEQ(userrole.SourceDynamic),
			userrole.UserIDIn(userIDs...),
		)

	if _, err := q.Exec(ctx); err != nil {
		s.log.Errorf("delete dynamic bindings failed: %s", err.Error())
		return permissionV1.ErrorInternalServerError("delete dynamic bindings failed")
	}

	return nil
}

// 确保 appViewer 引用在系统上下文下被使用（避免未使用告警）。
var _ = appViewer.NewSystemViewerContext

var _ = trans.Ptr[int64]
var _ = identityV1.User{}
