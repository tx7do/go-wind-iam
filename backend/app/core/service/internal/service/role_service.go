package service

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/go-kratos/kratos/v2/log"

	paginationV1 "github.com/tx7do/go-crud/api/gen/go/pagination/v1"
	"github.com/tx7do/go-utils/aggregator"
	"github.com/tx7do/go-utils/trans"
	"github.com/tx7do/kratos-bootstrap/bootstrap"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"go-wind-iam/app/core/service/internal/data"

	identityV1 "go-wind-iam/api/gen/go/identity/service/v1"
	permissionV1 "go-wind-iam/api/gen/go/permission/service/v1"

	"go-wind-iam/pkg/constants"
	appViewer "go-wind-iam/pkg/entgo/viewer"
	"go-wind-iam/pkg/hook"
	"go-wind-iam/pkg/middleware/auth"
	"go-wind-iam/pkg/utils"
)

type RoleService struct {
	permissionV1.UnimplementedRoleServiceServer

	log *log.Helper

	roleRepo     *data.RoleRepo
	tenantRepo   *data.TenantRepo
	userRoleRepo *data.UserRoleRepo

	// permissionPolicyRepo 权限点动态策略（ABAC 条件收窄），为 nil 时无条件。
	permissionPolicyRepo *data.PermissionPolicyRepo
	// relationTupleRepo ReBAC 关系元组，为 nil 时不下发元组。
	relationTupleRepo *data.RelationTupleRepo

	// hooks 事件钩子（Hook/Action 扩展点）。为 nil 时跳过（兼容单测）。
	hooks *hook.Handler
}

// SetHookHandler 注入事件钩子分发器（wiring 在构造完成后调用）。
func (s *RoleService) SetHookHandler(h *hook.Handler) {
	s.hooks = h
}

// emitHook 派发事件（fail-open：失败只记日志，不影响主流程）。
func (s *RoleService) emitHook(ctx context.Context, t hook.EventType, tenantID, actorID, subjectID int64, payload map[string]any) {
	if s.hooks == nil {
		return
	}
	for _, res := range s.hooks.DispatchType(ctx, t, tenantID, actorID, subjectID, payload) {
		if res.Err != nil {
			s.log.Errorf("hook [%s] action [%s] failed: %s", t, res.Action, res.ErrorMessage)
		}
	}
}

func NewRoleService(
	ctx *bootstrap.Context,
	roleRepo *data.RoleRepo,
	tenantRepo *data.TenantRepo,
	userRoleRepo *data.UserRoleRepo,
	permissionPolicyRepo *data.PermissionPolicyRepo,
	relationTupleRepo *data.RelationTupleRepo,
) *RoleService {
	svc := &RoleService{
		log:                  ctx.NewLoggerHelper("role/service/core-service"),
		roleRepo:             roleRepo,
		tenantRepo:           tenantRepo,
		userRoleRepo:         userRoleRepo,
		permissionPolicyRepo: permissionPolicyRepo,
		relationTupleRepo:    relationTupleRepo,
	}

	svc.init()

	return svc
}

func (s *RoleService) init() {
	ctx := appViewer.NewSystemViewerContext(context.Background())
	if count, _ := s.roleRepo.Count(ctx, nil); count == 0 {
		_ = s.createDefaultRoles(ctx)
	}
}

func (s *RoleService) extractRelationIDs(
	roles []*permissionV1.Role,
	tenantSet aggregator.ResourceMap[int64, *identityV1.Tenant],
	roleSet aggregator.ResourceMap[int64, *permissionV1.Role],
) {
	for _, p := range roles {
		if p.GetTenantId() > 0 {
			tenantSet[p.GetTenantId()] = nil
		}
		if p.GetParentId() > 0 {
			roleSet[p.GetParentId()] = nil
		}
	}
}

func (s *RoleService) fetchRelationInfo(
	ctx context.Context,
	tenantSet aggregator.ResourceMap[int64, *identityV1.Tenant],
	roleSet aggregator.ResourceMap[int64, *permissionV1.Role],
) error {
	if len(tenantSet) > 0 {
		tenantIds := make([]int64, 0, len(tenantSet))
		for id := range tenantSet {
			tenantIds = append(tenantIds, id)
		}

		tenants, err := s.tenantRepo.ListTenantsByIds(ctx, tenantIds)
		if err != nil {
			s.log.Errorf("query tenants err: %v", err)
			return err
		}

		for _, tenant := range tenants {
			tenantSet[tenant.GetId()] = tenant
		}
	}

	if len(roleSet) > 0 {
		roleIds := make([]int64, 0, len(roleSet))
		for id := range roleSet {
			roleIds = append(roleIds, id)
		}

		parents, err := s.roleRepo.ListRolesByRoleIds(ctx, roleIds)
		if err != nil {
			s.log.Errorf("query parent roles err: %v", err)
			return err
		}

		for _, parent := range parents {
			roleSet[parent.GetId()] = parent
		}
	}

	return nil
}

func (s *RoleService) bindRelations(
	roles []*permissionV1.Role,
	tenantSet aggregator.ResourceMap[int64, *identityV1.Tenant],
	roleSet aggregator.ResourceMap[int64, *permissionV1.Role],
) {
	aggregator.Populate(
		roles,
		tenantSet,
		func(ou *permissionV1.Role) int64 { return ou.GetTenantId() },
		func(ou *permissionV1.Role, r *identityV1.Tenant) {
			ou.TenantName = r.Name
		},
	)
	aggregator.Populate(
		roles,
		roleSet,
		func(ou *permissionV1.Role) int64 { return ou.GetParentId() },
		func(ou *permissionV1.Role, r *permissionV1.Role) {
			ou.ParentName = trans.Ptr(r.GetName())
		},
	)
}

func (s *RoleService) enrichRelations(ctx context.Context, roles []*permissionV1.Role) error {
	var tenantSet = make(aggregator.ResourceMap[int64, *identityV1.Tenant])
	var roleSet = make(aggregator.ResourceMap[int64, *permissionV1.Role])
	s.extractRelationIDs(roles, tenantSet, roleSet)
	if err := s.fetchRelationInfo(ctx, tenantSet, roleSet); err != nil {
		return err
	}
	s.bindRelations(roles, tenantSet, roleSet)
	return nil
}

// hasMaskPath 探测 updateMask 是否声明了给定字段（proto 字段名与 json_name 双探测）。
// mask 为 nil 视为全字段写入（FilterByFieldMask 语义），返回 true。
func hasMaskPath(mask *fieldmaskpb.FieldMask, names ...string) bool {
	if mask == nil {
		return true
	}
	for _, p := range mask.GetPaths() {
		for _, n := range names {
			if p == n {
				return true
			}
		}
	}
	return false
}

// validateParentBinding 校验父子角色绑定的合法性（权限继承核心约束，编辑时校验语义）。
// parentID 为 0 表示根角色，直接放行。校验：
//  1. 父角色存在；
//  2. 父角色与本角色同租户（tenantID 为本角色归属租户，Create 侧以操作者上下文折算）；
//  3. wantPerms ⊆ 父角色已绑定权限集。
//
// roleID 为 0 表示 Create 场景（尚无自身 ID）。
func (s *RoleService) validateParentBinding(ctx context.Context, roleID, parentID, tenantID int64, wantPerms []int64) error {
	if parentID == 0 {
		return nil
	}

	parent, err := s.roleRepo.Get(ctx, &permissionV1.GetRoleRequest{
		QueryBy: &permissionV1.GetRoleRequest_Id{Id: parentID},
	})
	if err != nil {
		s.log.Errorf("get parent role failed: %v", err)
		return identityV1.ErrorBadRequest("parent role not found")
	}

	if parent.GetTenantId() != tenantID {
		return identityV1.ErrorForbidden("parent role must belong to the same tenant")
	}

	if len(wantPerms) == 0 {
		return nil
	}

	capSet := make(map[int64]struct{}, len(parent.GetPermissions()))
	for _, id := range parent.GetPermissions() {
		capSet[id] = struct{}{}
	}

	var exceeding int
	for _, id := range wantPerms {
		if _, ok := capSet[id]; !ok {
			exceeding++
		}
	}
	if exceeding > 0 {
		return identityV1.ErrorForbidden(
			"%d permission(s) exceed the parent role's granted permission set", exceeding)
	}
	return nil
}

// ensureNoRoleCycle 沿候选父角色上溯检测层级环（Update 改父时调用）：
// 若从候选父出发能回到自身，说明会成环，拒绝。上溯深度设上限防脏数据死循环。
func (s *RoleService) ensureNoRoleCycle(ctx context.Context, roleID, parentID int64) error {
	const maxDepth = 32

	current := parentID
	for depth := 0; current != 0 && depth < maxDepth; depth++ {
		if current == roleID {
			return identityV1.ErrorForbidden("circular role hierarchy detected")
		}
		parent, err := s.roleRepo.Get(ctx, &permissionV1.GetRoleRequest{
			QueryBy: &permissionV1.GetRoleRequest_Id{Id: current},
		})
		if err != nil {
			// 上溯链断裂（父角色不存在）不在此处报错，交给 validateParentBinding
			return nil
		}
		current = parent.GetParentId()
	}
	return nil
}

func (s *RoleService) List(ctx context.Context, req *paginationV1.PagingRequest) (*permissionV1.ListRoleResponse, error) {
	resp, err := s.roleRepo.List(ctx, req)
	if err != nil {
		return nil, err
	}

	_ = s.enrichRelations(ctx, resp.Items)

	return resp, nil
}

func (s *RoleService) Count(ctx context.Context, req *paginationV1.PagingRequest) (*permissionV1.CountRoleResponse, error) {
	count, err := s.roleRepo.Count(ctx, req)
	if err != nil {
		return nil, err
	}

	return &permissionV1.CountRoleResponse{
		Count: int64(count),
	}, nil
}

func (s *RoleService) Get(ctx context.Context, req *permissionV1.GetRoleRequest) (*permissionV1.Role, error) {
	resp, err := s.roleRepo.Get(ctx, req)
	if err != nil {
		return nil, err
	}

	fakeItems := []*permissionV1.Role{resp}
	_ = s.enrichRelations(ctx, fakeItems)

	return resp, nil
}

func (s *RoleService) Create(ctx context.Context, req *permissionV1.CreateRoleRequest) (*emptypb.Empty, error) {
	if req.Data == nil {
		return nil, identityV1.ErrorBadRequest("invalid parameter")
	}

	// 角色码保留字校验：内置身份码（platform:* / template:* / tenant:manager）在
	// 登录链路与鉴权引擎里按码值承载身份判定语义，用户自建角色不得占用，
	// 否则自建 platform:admin 再登录即可拿到平台管理员标志（越权）。
	if constants.IsReservedRoleCode(req.Data.GetCode()) {
		return nil, identityV1.ErrorBadRequest("role code is reserved")
	}

	// 父角色绑定校验（权限继承）。租户操作者的归属租户以操作者上下文为准，
	// 载荷里的 tenant_id 不可信。
	roleTenantID := req.Data.GetTenantId()
	if operator, opErr := auth.FromContext(ctx); opErr == nil && operator.GetTenantId() > 0 {
		roleTenantID = operator.GetTenantId()
	}
	if err := s.validateParentBinding(ctx, 0, req.Data.GetParentId(), roleTenantID, req.Data.GetPermissions()); err != nil {
		return nil, err
	}

	if err := s.roleRepo.Create(ctx, req); err != nil {
		return nil, err
	}

	return &emptypb.Empty{}, nil
}

func (s *RoleService) Update(ctx context.Context, req *permissionV1.UpdateRoleRequest) (*emptypb.Empty, error) {
	if req.Data == nil {
		return nil, identityV1.ErrorBadRequest("invalid parameter")
	}

	// 角色码保留字校验：与 Create 同口径——受保护角色的 code 会被下方黑名单剥离，
	// 但普通角色的 code 可改，必须拦住改成内置身份码的路径。
	if req.Data.Code != nil && constants.IsReservedRoleCode(req.Data.GetCode()) {
		return nil, identityV1.ErrorBadRequest("role code is reserved")
	}

	r, err := s.roleRepo.Get(ctx, &permissionV1.GetRoleRequest{
		QueryBy: &permissionV1.GetRoleRequest_Id{
			Id: req.Data.GetId(),
		},
	})
	if err != nil {
		return nil, err
	}

	// 父角色绑定校验（权限继承，编辑时校验语义）：本次请求生效的父角色与权限集
	// 分别按"mask 是否声明"取舍——声明了取载荷，未声明取库中现值（改权限不动父、
	// 或换父不动权限，都要重新对齐约束）。
	parentIDChanged := hasMaskPath(req.UpdateMask, "parent_id", "parentId")
	permsChanged := hasMaskPath(req.UpdateMask, "permissions")
	var effectiveParentID int64
	var effectivePerms []int64
	if parentIDChanged {
		effectiveParentID = req.Data.GetParentId()
	} else {
		effectiveParentID = r.GetParentId()
	}
	if permsChanged {
		effectivePerms = req.Data.GetPermissions()
	} else {
		effectivePerms = r.GetPermissions()
	}
	if effectiveParentID > 0 {
		if parentIDChanged {
			if err = s.ensureNoRoleCycle(ctx, req.Data.GetId(), effectiveParentID); err != nil {
				return nil, err
			}
		}
		if err = s.validateParentBinding(ctx, req.Data.GetId(), effectiveParentID, r.GetTenantId(), effectivePerms); err != nil {
			return nil, err
		}
	}

	// 保护角色字段不可修改
	if r.GetIsProtected() {
		if len(req.GetUpdateMask().Paths) > 0 {
			req.GetUpdateMask().Paths = utils.FilterBlacklist(req.GetUpdateMask().Paths, []string{
				"is_protected",
				"type",
				"status",
				"code",
			})
		} else {
			req.Data.IsProtected = nil
			req.Data.Type = nil
			req.Data.Status = nil
			req.Data.Code = nil
		}
	}

	if err = s.roleRepo.Update(ctx, req); err != nil {
		s.log.Errorf("update role error: %v", err)
		return nil, err
	}

	return &emptypb.Empty{}, nil
}

func (s *RoleService) Delete(ctx context.Context, req *permissionV1.DeleteRoleRequest) (*emptypb.Empty, error) {
	var err error

	if err = s.roleRepo.Delete(ctx, req); err != nil {
		return nil, err
	}

	return &emptypb.Empty{}, nil
}

func (s *RoleService) GetRoleCodesByRoleIds(ctx context.Context, req *permissionV1.GetRoleCodesByRoleIdsRequest) (*permissionV1.GetRoleCodesByRoleIdsResponse, error) {
	ids, err := s.roleRepo.ListRoleCodesByRoleIds(ctx, req.GetRoleIds())
	if err != nil {
		return nil, err
	}

	return &permissionV1.GetRoleCodesByRoleIdsResponse{
		RoleCodes: ids,
	}, nil
}

func (s *RoleService) GetRolesByRoleCodes(ctx context.Context, req *permissionV1.GetRolesByRoleCodesRequest) (*permissionV1.ListRoleResponse, error) {
	roles, err := s.roleRepo.ListRolesByRoleCodes(ctx, req.GetRoleCodes())
	if err != nil {
		return nil, err
	}

	return &permissionV1.ListRoleResponse{
		Items: roles,
		Total: int64(len(roles)),
	}, nil
}

func (s *RoleService) GetRolesByRoleIds(ctx context.Context, req *permissionV1.GetRolesByRoleIdsRequest) (*permissionV1.ListRoleResponse, error) {
	roles, err := s.roleRepo.ListRolesByRoleIds(ctx, req.GetRoleIds())
	if err != nil {
		return nil, err
	}

	return &permissionV1.ListRoleResponse{
		Items: roles,
		Total: int64(len(roles)),
	}, nil
}

// ListRoleApiEndpointPolicies 列出全部角色的 API 端点策略快照（授权引擎装载用）。
// 策略装载需要全量角色/权限数据，统一以 SystemContext 跑，忽略调用方 ctx 的 viewer。
// 模板角色（template:*）不参与装载；角色未绑定任何端点时跳过。
func (s *RoleService) ListRoleApiEndpointPolicies(ctx context.Context, req *permissionV1.ListRoleApiEndpointPoliciesRequest) (*permissionV1.ListRoleApiEndpointPoliciesResponse, error) {
	ctx = appViewer.NewSystemViewerContext(ctx)

	roles, err := s.roleRepo.List(ctx, &paginationV1.PagingRequest{NoPaging: trans.Ptr(true)})
	if err != nil {
		s.log.Errorf("failed to list roles: %v", err)
		return nil, err
	}

	items := make([]*permissionV1.RoleApiEndpointPolicy, 0, len(roles.GetItems()))
	for _, role := range roles.GetItems() {
		if role == nil || role.GetCode() == "" {
			continue
		}
		if constants.IsTemplateRoleCode(role.GetCode()) {
			continue
		}

		entries, err := s.roleRepo.GetRolePermissionApiEndpointEntries(ctx, role.GetId())
		if err != nil {
			s.log.Errorf("failed to get role [%d] permission api endpoints: %v", role.GetId(), err)
			continue
		}
		// 角色未绑定任何 API 时直接跳过，逐角色刷 ERROR 日志纯属误导。
		if len(entries) == 0 {
			continue
		}

		// ABAC 条件收窄：同一权限点下启用策略的 condition 合并后挂到端点上
		//（cache_ttl 取合并组里最小的非零值,任一策略禁缓存则整组为 0）。
		conditions := s.loadPolicyConditions(ctx)
		condTTLs := s.loadPolicyConditionTTLs(ctx)
		pbEndpoints := make([]*permissionV1.RoleApiEndpoint, 0, len(entries))
		for _, e := range entries {
			if e.Path == "" || e.Method == "" {
				continue
			}
			ep := &permissionV1.RoleApiEndpoint{
				Path:   e.Path,
				Method: e.Method,
			}
			if cond := conditions[e.PermissionID]; cond != "" {
				ep.Condition = trans.Ptr(cond)
				if ttl := condTTLs[e.PermissionID]; ttl > 0 {
					ep.CacheTtl = trans.Ptr(ttl)
				}
			}
			pbEndpoints = append(pbEndpoints, ep)
		}
		if len(pbEndpoints) == 0 {
			continue
		}

		items = append(items, &permissionV1.RoleApiEndpointPolicy{
			RoleCode:  role.GetCode(),
			TenantId:  trans.Ptr(role.GetTenantId()),
			Endpoints: pbEndpoints,
		})
	}

	// ReBAC 关系元组（Zanzibar 子集）：随策略快照一并下发，供 zanzibar 引擎装载。
	var relationTuples []string
	if s.relationTupleRepo != nil {
		if tuples, err := s.relationTupleRepo.ListAllEnabled(ctx); err == nil {
			for _, t := range tuples {
				if t == nil || t.GetObject() == "" || t.GetRelation() == "" || t.GetUser() == "" {
					continue
				}
				relationTuples = append(relationTuples, t.GetObject()+"#"+t.GetRelation()+"@"+t.GetUser())
			}
		} else {
			s.log.Warnf("failed to list relation tuples: %v", err)
		}
	}

	return &permissionV1.ListRoleApiEndpointPoliciesResponse{Items: items, RelationTuples: relationTuples}, nil
}

func (s *RoleService) ListPermissionIds(ctx context.Context, req *permissionV1.ListPermissionIdsRequest) (*permissionV1.ListPermissionIdsResponse, error) {
	var permissionIDs []int64
	var err error

	switch req.QueryBy.(type) {
	case *permissionV1.ListPermissionIdsRequest_RoleId:
		permissionIDs, err = s.roleRepo.ListPermissionIDsByRoleIDs(ctx, []int64{req.GetRoleId()})
		if err != nil {
			return nil, err
		}

	case *permissionV1.ListPermissionIdsRequest_RoleCode:
		permissionIDs, err = s.roleRepo.ListPermissionIDsByRoleCodes(ctx, []string{req.GetRoleCode()})
		if err != nil {
			return nil, err
		}

	case *permissionV1.ListPermissionIdsRequest_UserId:
		permissionIDs, err = s.roleRepo.ListPermissionIDsByUserID(ctx, req.GetUserId())
		if err != nil {
			return nil, err
		}

	default:
		if len(req.RoleIds) > 0 {
			permissionIDs, err = s.roleRepo.ListPermissionIDsByRoleIDs(ctx, req.GetRoleIds())
			if err != nil {
				return nil, err
			}
		}

		if len(req.RoleCodes) > 0 {
			permissionIDs, err = s.roleRepo.ListPermissionIDsByRoleCodes(ctx, req.GetRoleCodes())
			if err != nil {
				return nil, err
			}
		}
	}

	return &permissionV1.ListPermissionIdsResponse{
		PermissionIds: permissionIDs,
	}, nil
}

func (s *RoleService) ListUserRoleIDs(ctx context.Context, req *permissionV1.ListUserRoleIDsRequest) (*permissionV1.ListUserRoleIDsResponse, error) {
	roleIDs, err := s.userRoleRepo.ListRoleIDs(ctx, req.GetUserId(), false)
	if err != nil {
		return nil, err
	}

	return &permissionV1.ListUserRoleIDsResponse{
		RoleIds: roleIDs,
	}, nil
}

// GetUserRoles 查询用户的角色绑定详情（含有效期）。
func (s *RoleService) GetUserRoles(ctx context.Context, req *permissionV1.GetUserRolesRequest) (*permissionV1.GetUserRolesResponse, error) {
	if req == nil || req.GetUserId() == 0 {
		return nil, permissionV1.ErrorBadRequest("invalid parameter")
	}

	bindings, err := s.userRoleRepo.ListByUserID(ctx, req.GetUserId(), req.GetTenantId(), req.GetIncludeExpired())
	if err != nil {
		return nil, err
	}

	return &permissionV1.GetUserRolesResponse{
		Bindings: bindings,
	}, nil
}

// AssignRolesToUser 分配角色给用户：全量替换该用户（在 tenant_id 范围内）的角色绑定。
func (s *RoleService) AssignRolesToUser(ctx context.Context, req *permissionV1.AssignRolesToUserRequest) (*emptypb.Empty, error) {
	if req == nil || req.GetUserId() == 0 {
		return nil, permissionV1.ErrorBadRequest("invalid parameter")
	}

	operatorID := req.GetOperatorId()
	if operatorID == 0 {
		if operator, err := auth.FromContext(ctx); err == nil {
			operatorID = operator.GetUserId()
		}
	}

	now := timestamppb.Now()

	var tenantID *int64
	if req.GetTenantId() > 0 {
		tenantID = trans.Ptr(req.GetTenantId())
	}

	seen := make(map[int64]struct{}, len(req.GetRoleIds()))
	roles := make([]*permissionV1.UserRole, 0, len(req.GetRoleIds()))
	for _, roleID := range req.GetRoleIds() {
		if roleID == 0 {
			continue
		}
		if _, ok := seen[roleID]; ok {
			continue
		}
		seen[roleID] = struct{}{}

		roles = append(roles, &permissionV1.UserRole{
			UserId:     trans.Ptr(req.GetUserId()),
			TenantId:   tenantID,
			RoleId:     trans.Ptr(roleID),
			Status:     trans.Ptr(permissionV1.UserRole_ACTIVE),
			AssignedAt: now,
			AssignedBy: trans.Ptr(operatorID),
			CreatedBy:  trans.Ptr(operatorID),
		})
	}

	if err := s.userRoleRepo.ReplaceUserRoles(ctx, req.GetUserId(), req.GetTenantId(), roles); err != nil {
		return nil, err
	}

	s.emitHook(ctx, hook.EventRoleAssigned, req.GetTenantId(), operatorID, req.GetUserId(), map[string]any{
		"user_id":  req.GetUserId(),
		"role_ids": req.GetRoleIds(),
	})

	return &emptypb.Empty{}, nil
}

// UnassignRolesFromUser 撤销用户的角色绑定。
func (s *RoleService) UnassignRolesFromUser(ctx context.Context, req *permissionV1.UnassignRolesFromUserRequest) (*permissionV1.UnassignRolesFromUserResponse, error) {
	if req == nil || req.GetUserId() == 0 {
		return nil, permissionV1.ErrorBadRequest("invalid parameter")
	}

	removed, notFound, err := s.userRoleRepo.RemoveUserRoles(
		ctx, req.GetUserId(), req.GetTenantId(), req.GetRoleIds(), req.GetRemoveAll(),
	)
	if err != nil {
		return nil, err
	}

	if req.GetStrict() && len(notFound) > 0 {
		return nil, permissionV1.ErrorBadRequest("some role bindings not found")
	}

	s.emitHook(ctx, hook.EventRoleUnassigned, req.GetTenantId(), 0, req.GetUserId(), map[string]any{
		"user_id":          req.GetUserId(),
		"removed_role_ids": removed,
	})

	return &permissionV1.UnassignRolesFromUserResponse{
		RemovedRoleIds:  removed,
		NotFoundRoleIds: notFound,
	}, nil
}

// AssignUsersToRole 分配用户给角色：全量替换该角色（在 tenant_id 范围内）的成员。
func (s *RoleService) AssignUsersToRole(ctx context.Context, req *permissionV1.AssignUsersToRoleRequest) (*emptypb.Empty, error) {
	if req == nil || req.GetRoleId() == 0 {
		return nil, permissionV1.ErrorBadRequest("invalid parameter")
	}

	operatorID := req.GetOperatorId()
	if operatorID == 0 {
		if operator, err := auth.FromContext(ctx); err == nil {
			operatorID = operator.GetUserId()
		}
	}

	if err := s.userRoleRepo.ReplaceRoleUsers(ctx, req.GetRoleId(), req.GetTenantId(), req.GetUserIds(), operatorID); err != nil {
		return nil, err
	}

	s.emitHook(ctx, hook.EventRoleAssigned, req.GetTenantId(), operatorID, req.GetRoleId(), map[string]any{
		"role_id":  req.GetRoleId(),
		"user_ids": req.GetUserIds(),
	})

	return &emptypb.Empty{}, nil
}

// UnassignUsersFromRole 撤销角色下的用户绑定。
func (s *RoleService) UnassignUsersFromRole(ctx context.Context, req *permissionV1.UnassignUsersFromRoleRequest) (*permissionV1.UnassignUsersFromRoleResponse, error) {
	if req == nil || req.GetRoleId() == 0 {
		return nil, permissionV1.ErrorBadRequest("invalid parameter")
	}

	removed, notFound, err := s.userRoleRepo.RemoveUsersFromRole(
		ctx, req.GetRoleId(), req.GetTenantId(), req.GetUserIds(), req.GetRemoveAll(),
	)
	if err != nil {
		return nil, err
	}

	if req.GetStrict() && len(notFound) > 0 {
		return nil, permissionV1.ErrorBadRequest("some role bindings not found")
	}

	s.emitHook(ctx, hook.EventRoleUnassigned, req.GetTenantId(), 0, req.GetRoleId(), map[string]any{
		"role_id":          req.GetRoleId(),
		"removed_user_ids": removed,
	})

	return &permissionV1.UnassignUsersFromRoleResponse{
		RemovedUserIds:  removed,
		NotFoundUserIds: notFound,
	}, nil
}

// ListRoleCodesByIds 按角色ID批量查询角色码。
func (s *RoleService) ListRoleCodesByIds(ctx context.Context, req *permissionV1.ListRoleCodesByIdsRequest) (*permissionV1.ListRoleCodesByIdsResponse, error) {
	if req == nil || len(req.GetRoleIds()) == 0 {
		return &permissionV1.ListRoleCodesByIdsResponse{RoleCodes: []string{}}, nil
	}

	roleIDs := req.GetRoleIds()

	// 按用户过滤：只保留该用户当前生效中的角色（JIT 临时角色到期后不再出现）。
	if req.GetForUserId() > 0 {
		active, err := s.userRoleRepo.ListRoleIDs(ctx, req.GetForUserId(), true)
		if err != nil {
			return nil, err
		}
		activeSet := make(map[int64]struct{}, len(active))
		for _, id := range active {
			activeSet[id] = struct{}{}
		}
		filtered := make([]int64, 0, len(roleIDs))
		for _, id := range roleIDs {
			if _, ok := activeSet[id]; ok {
				filtered = append(filtered, id)
			}
		}
		roleIDs = filtered
		if len(roleIDs) == 0 {
			return &permissionV1.ListRoleCodesByIdsResponse{RoleCodes: []string{}}, nil
		}
	}

	codes, err := s.roleRepo.ListRoleCodesByIds(ctx, roleIDs)
	if err != nil {
		return nil, err
	}

	return &permissionV1.ListRoleCodesByIdsResponse{
		RoleCodes: codes,
	}, nil
}

// ListRoleIdsByCodes 按角色码批量查询角色ID。
func (s *RoleService) ListRoleIdsByCodes(ctx context.Context, req *permissionV1.ListRoleIdsByCodesRequest) (*permissionV1.ListRoleIdsByCodesResponse, error) {
	if req == nil || len(req.GetRoleCodes()) == 0 {
		return &permissionV1.ListRoleIdsByCodesResponse{RoleIds: []int64{}}, nil
	}

	ids, err := s.roleRepo.ListRoleIDsByRoleCodes(ctx, req.GetRoleCodes())
	if err != nil {
		return nil, err
	}

	return &permissionV1.ListRoleIdsByCodesResponse{
		RoleIds: ids,
	}, nil
}

// ListUserIDsByRoleIDs 查询多个角色关联的用户ID。
func (s *RoleService) ListUserIDsByRoleIDs(ctx context.Context, req *permissionV1.ListUserIDsByRoleIDsRequest) (*permissionV1.ListUserIDsResponse, error) {
	if req == nil || len(req.GetRoleIds()) == 0 {
		return &permissionV1.ListUserIDsResponse{UserIds: []int64{}}, nil
	}

	ids, err := s.userRoleRepo.ListUserIDsByRoleIDs(ctx, req.GetRoleIds(), req.GetExcludeExpired())
	if err != nil {
		return nil, err
	}

	return &permissionV1.ListUserIDsResponse{
		UserIds: ids,
	}, nil
}

// CreateTenantRoleFromTemplate 从模板创建租户管理员角色。
func (s *RoleService) CreateTenantRoleFromTemplate(ctx context.Context, req *permissionV1.CreateTenantRoleFromTemplateRequest) (*permissionV1.Role, error) {
	if req == nil || req.GetTenantId() == 0 {
		return nil, permissionV1.ErrorBadRequest("invalid parameter")
	}

	operatorID := req.GetOperatorId()
	if operatorID == 0 {
		if operator, err := auth.FromContext(ctx); err == nil {
			operatorID = operator.GetUserId()
		}
	}

	tx, cleanup, err := s.roleRepo.BeginTx(ctx)
	if err != nil {
		return nil, err
	}
	defer cleanup()

	role, err := s.roleRepo.CreateTenantRoleFromTemplate(ctx, tx, req.GetTenantId(), operatorID)
	if err != nil {
		return nil, err
	}

	return role, nil
}

// BatchCreate 批量创建角色
func (s *RoleService) BatchCreate(ctx context.Context, req *permissionV1.BatchCreateRolesRequest) (*permissionV1.BatchCreateRolesResponse, error) {
	if req == nil || len(req.GetItems()) == 0 {
		return nil, permissionV1.ErrorBadRequest("invalid parameter")
	}

	tx, cleanup, err := s.roleRepo.BeginTx(ctx)
	if err != nil {
		return nil, err
	}
	defer cleanup()

	createdIDs := make([]int64, 0, len(req.GetItems()))
	for _, item := range req.GetItems() {
		if item == nil {
			continue
		}

		dto, cerr := s.roleRepo.CreateWithTx(ctx, tx, item)
		if cerr != nil {
			err = cerr
			return nil, cerr
		}
		createdIDs = append(createdIDs, dto.GetId())
	}

	return &permissionV1.BatchCreateRolesResponse{
		CreatedIds: createdIDs,
	}, nil
}

// createDefaultRoles 创建默认角色(包括超级管理员)
func (s *RoleService) createDefaultRoles(ctx context.Context) error {
	var err error

	for _, d := range constants.DefaultRoles {
		err = s.roleRepo.Create(ctx, &permissionV1.CreateRoleRequest{
			Data: d,
		})
		if err != nil {
			return err
		}
	}

	return nil
}

// loadPolicyConditions 装载权限点 → ABAC 条件表达式映射。
// 同一权限点多条启用策略按 eval_order 升序以 && 连接（同时生效）；
// 任一策略 condition 为空则视为该权限点无条件。仓库缺失/出错时返回空映射（不阻断策略装载）。
func (s *RoleService) loadPolicyConditions(ctx context.Context) map[int64]string {
	result := make(map[int64]string)
	if s.permissionPolicyRepo == nil {
		return result
	}

	policies, err := s.permissionPolicyRepo.ListAllEnabled(ctx)
	if err != nil {
		s.log.Warnf("load permission policy conditions failed: %v", err)
		return result
	}

	byPerm := make(map[int64][]string)
	for _, p := range policies {
		if p == nil || p.GetPermissionId() <= 0 {
			continue
		}
		cond := extractPolicyCondition(p.Definition)
		byPerm[p.GetPermissionId()] = append(byPerm[p.GetPermissionId()], cond)
	}
	for permID, conds := range byPerm {
		var merged string
		for _, c := range conds {
			if c == "" {
				merged = ""
				break
			}
			if merged == "" {
				merged = c
			} else {
				merged = "(" + merged + ") && (" + c + ")"
			}
		}
		if merged != "" {
			result[permID] = merged
		}
	}
	return result
}

// loadPolicyConditionTTLs 各权限点合并条件的结果缓存 TTL：
// 取该权限点下启用策略的最小非零 cache_ttl；任一策略为 0（禁缓存）则整组为 0。
func (s *RoleService) loadPolicyConditionTTLs(ctx context.Context) map[int64]uint32 {
	result := make(map[int64]uint32)
	if s.permissionPolicyRepo == nil {
		return result
	}

	policies, err := s.permissionPolicyRepo.ListAllEnabled(ctx)
	if err != nil {
		s.log.Warnf("load permission policy cache ttl failed: %v", err)
		return result
	}

	for _, p := range policies {
		if p == nil || p.GetPermissionId() <= 0 {
			continue
		}
		ttl := p.GetCacheTtl()
		if cur, seen := result[p.GetPermissionId()]; !seen {
			result[p.GetPermissionId()] = ttl
		} else if ttl == 0 {
			result[p.GetPermissionId()] = 0
		} else if cur > 0 && ttl < cur {
			result[p.GetPermissionId()] = ttl
		}
	}
	return result
}

// extractPolicyCondition 从策略 definition JSON 取 condition 字段。
// 兼容两种写法：{"condition":"..."} 与裸字符串表达式。
func extractPolicyCondition(definition *string) string {
	if definition == nil || *definition == "" {
		return ""
	}
	var obj struct {
		Condition string `json:"condition"`
	}
	if err := json.Unmarshal([]byte(*definition), &obj); err == nil {
		return obj.Condition
	}
	return strings.TrimSpace(*definition)
}
