package service

import (
	"context"
	"github.com/go-kratos/kratos/v2/log"
	"sort"
	"strings"

	"google.golang.org/protobuf/types/known/emptypb"

	"github.com/tx7do/go-utils/aggregator"
	"github.com/tx7do/go-utils/sliceutil"
	"github.com/tx7do/go-utils/stringcase"
	"google.golang.org/protobuf/proto"

	"github.com/tx7do/go-utils/trans"

	paginationV1 "github.com/tx7do/go-crud/api/gen/go/pagination/v1"
	"github.com/tx7do/kratos-bootstrap/bootstrap"

	"go-wind-iam/app/core/service/internal/data"

	permissionV1 "go-wind-iam/api/gen/go/permission/service/v1"

	"go-wind-iam/pkg/constants"
	appViewer "go-wind-iam/pkg/entgo/viewer"
	"go-wind-iam/pkg/utils/converter"
)

type PermissionService struct {
	permissionV1.UnimplementedPermissionServiceServer

	log *log.Helper

	permissionRepo      *data.PermissionRepo
	permissionGroupRepo *data.PermissionGroupRepo

	menuRepo *data.MenuRepo
	apiRepo  *data.ApiRepo

	roleRepo *data.RoleRepo

	apiPermissionConverter *converter.ApiPermissionConverter
}

func NewPermissionService(
	ctx *bootstrap.Context,
	permissionRepo *data.PermissionRepo,
	permissionGroupRepo *data.PermissionGroupRepo,
	menuRepo *data.MenuRepo,
	apiRepo *data.ApiRepo,
	roleRepo *data.RoleRepo,
) *PermissionService {
	svc := &PermissionService{
		log:                    ctx.NewLoggerHelper("permission/service/core-service"),
		permissionRepo:         permissionRepo,
		permissionGroupRepo:    permissionGroupRepo,
		menuRepo:               menuRepo,
		apiRepo:                apiRepo,
		roleRepo:               roleRepo,
		apiPermissionConverter: converter.NewApiPermissionConverter(),
	}

	svc.init()

	return svc
}

func (s *PermissionService) init() {
	ctx := appViewer.NewSystemViewerContext(context.Background())
	if resp, _ := s.permissionRepo.Count(ctx, nil); resp != nil && resp.Count == 0 {
		_ = s.createDefaultPermissions(ctx)
	}
	// 每次启动都收敛系统权限的资源绑定：菜单/端点可能已由其他服务补种
	// （如 admin 的菜单同步、端点同步），这里保证 sys:platform_admin 与
	// sys:tenant_manager 的菜单/端点集合跟上最新全集。
	s.syncSystemPermissionBindings(ctx)
}

// syncSystemPermissionBindings 把系统权限的菜单/端点绑定收敛到最新全集：
//   - sys:platform_admin  = 全量菜单 + 全部端点；
//   - sys:tenant_manager  = 全量菜单 + 端点全集 − 平台专属黑名单；
//   - 其余 sys:* 权限     = 全量菜单 + 全部端点（兜底，避免被误判无权限）。
//
// 权限行缺失（极早期）时静默跳过；任何一步失败仅记日志。
func (s *PermissionService) syncSystemPermissionBindings(ctx context.Context) {
	menuIDs, err := s.menuRepo.ListAllIDs(ctx)
	if err != nil {
		s.log.Warnf("sync system permission bindings: list menu ids failed: %v", err)
		return
	}
	apis, err := s.apiRepo.ListAll(ctx)
	if err != nil {
		s.log.Warnf("sync system permission bindings: list apis failed: %v", err)
		return
	}
	allApiIDs := make([]int64, 0, len(apis))
	tenantApiIDs := make([]int64, 0, len(apis))
	for _, a := range apis {
		allApiIDs = append(allApiIDs, a.GetId())
		if !constants.IsTenantManagerDeniedApiPath(a.GetPath()) {
			tenantApiIDs = append(tenantApiIDs, a.GetId())
		}
	}

	perms, err := s.permissionRepo.List(ctx, &paginationV1.PagingRequest{NoPaging: trans.Ptr(true)}, nil)
	if err != nil || perms == nil {
		s.log.Warnf("sync system permission bindings: list permissions failed: %v", err)
		return
	}

	for _, perm := range perms.GetItems() {
		code := perm.GetCode()
		if !strings.HasPrefix(code, constants.SystemPermissionCodePrefix) {
			continue
		}
		apiIDs := allApiIDs
		if code == constants.SystemTenantManagerPermissionCode {
			apiIDs = tenantApiIDs
		}

		if err = s.permissionRepo.DeletePermissionApis(ctx, perm.GetId()); err != nil {
			s.log.Errorf("sync system permission [%s]: clean api bindings failed: %v", code, err)
			continue
		}
		if err = s.permissionRepo.AssignApis(ctx, perm.GetId(), apiIDs); err != nil {
			s.log.Errorf("sync system permission [%s]: assign apis failed: %v", code, err)
			continue
		}
		if err = s.permissionRepo.AssignMenus(ctx, perm.GetId(), menuIDs); err != nil {
			s.log.Errorf("sync system permission [%s]: assign menus failed: %v", code, err)
		}
	}
}

func (s *PermissionService) extractRelationIDs(
	permissions []*permissionV1.Permission,
	groupSet aggregator.ResourceMap[int64, *permissionV1.PermissionGroup],
) {
	for _, p := range permissions {
		if p.GetGroupId() > 0 {
			groupSet[p.GetGroupId()] = nil
		}
	}
}

func (s *PermissionService) fetchRelationInfo(
	ctx context.Context,
	groupSet aggregator.ResourceMap[int64, *permissionV1.PermissionGroup],
) error {
	if len(groupSet) > 0 {
		groupIds := make([]int64, 0, len(groupSet))
		for id := range groupSet {
			groupIds = append(groupIds, id)
		}

		groups, err := s.permissionGroupRepo.ListByIDs(ctx, groupIds)
		if err != nil {
			s.log.Errorf("query permission group err: %v", err)
			return err
		}

		for _, g := range groups {
			groupSet[g.GetId()] = g
		}
	}

	return nil
}

func (s *PermissionService) bindRelations(
	permissions []*permissionV1.Permission,
	groupSet aggregator.ResourceMap[int64, *permissionV1.PermissionGroup],
) {
	aggregator.Populate(
		permissions,
		groupSet,
		func(ou *permissionV1.Permission) int64 { return ou.GetGroupId() },
		func(ou *permissionV1.Permission, g *permissionV1.PermissionGroup) {
			ou.GroupName = g.Name
		},
	)
}

func (s *PermissionService) enrichRelations(ctx context.Context, permissions []*permissionV1.Permission) error {
	var groupSet = make(aggregator.ResourceMap[int64, *permissionV1.PermissionGroup])
	s.extractRelationIDs(permissions, groupSet)
	if err := s.fetchRelationInfo(ctx, groupSet); err != nil {
		return err
	}
	s.bindRelations(permissions, groupSet)
	return nil
}

func (s *PermissionService) List(ctx context.Context, req *paginationV1.PagingRequest) (*permissionV1.ListPermissionResponse, error) {
	resp, err := s.permissionRepo.List(ctx, req, nil)
	if err != nil {
		return nil, err
	}

	_ = s.enrichRelations(ctx, resp.Items)

	return resp, nil
}

func (s *PermissionService) Count(ctx context.Context, req *paginationV1.PagingRequest) (*permissionV1.CountPermissionResponse, error) {
	return s.permissionRepo.Count(ctx, req)
}

func (s *PermissionService) Get(ctx context.Context, req *permissionV1.GetPermissionRequest) (*permissionV1.Permission, error) {
	resp, err := s.permissionRepo.Get(ctx, req)
	if err != nil {
		return nil, err
	}

	fakeItems := []*permissionV1.Permission{resp}
	_ = s.enrichRelations(ctx, fakeItems)

	return resp, nil
}

func (s *PermissionService) Create(ctx context.Context, req *permissionV1.CreatePermissionRequest) (*emptypb.Empty, error) {
	if req.Data == nil {
		return nil, permissionV1.ErrorBadRequest("invalid parameter")
	}

	if err := s.permissionRepo.Create(ctx, req); err != nil {
		return nil, err
	}

	return &emptypb.Empty{}, nil
}

// BatchCreate 批量创建权限
func (s *PermissionService) BatchCreate(ctx context.Context, req *permissionV1.BatchCreatePermissionRequest) (*permissionV1.BatchCreatePermissionResponse, error) {
	if req == nil || len(req.GetData()) == 0 {
		return nil, permissionV1.ErrorBadRequest("invalid parameter")
	}

	created, err := s.permissionRepo.BatchCreate(ctx, req.GetData())
	if err != nil {
		return nil, err
	}

	return &permissionV1.BatchCreatePermissionResponse{
		Data: created,
	}, nil
}

func (s *PermissionService) Update(ctx context.Context, req *permissionV1.UpdatePermissionRequest) (*emptypb.Empty, error) {
	if req.Data == nil {
		return nil, permissionV1.ErrorBadRequest("invalid parameter")
	}

	if err := s.permissionRepo.Update(ctx, req); err != nil {
		return nil, err
	}

	return &emptypb.Empty{}, nil
}

func (s *PermissionService) Delete(ctx context.Context, req *permissionV1.DeletePermissionRequest) (*emptypb.Empty, error) {
	if err := s.permissionRepo.Delete(ctx, req); err != nil {
		return nil, err
	}

	return &emptypb.Empty{}, nil
}

// appendAPis 为权限追加对应的 API 资源 ID 列表
func (s *PermissionService) appendAPis(
	ctx context.Context,
	permissions *[]*permissionV1.Permission,
	mapPermissions *map[string][]*permissionV1.Permission,
	operatorUserId int64,
) error {
	// 查询所有启用的 API 资源
	apis, err := s.apiRepo.List(ctx, &paginationV1.PagingRequest{
		NoPaging: trans.Ptr(true),
		FilteringType: &paginationV1.PagingRequest_Query{
			Query: `{"status":"ON"}`,
		},
		OrderBy: trans.Ptr("operation"),
	})
	if err != nil {
		return err
	}

	sort.SliceStable(apis.Items, func(i, j int) bool {
		a, b := apis.Items[i], apis.Items[j]
		if a.GetModule() != b.GetModule() {
			return a.GetModule() < b.GetModule()
		}
		if a.GetPath() != b.GetPath() {
			return a.GetPath() > b.GetPath()
		}
		return a.GetOperation() > b.GetOperation()
	})

	type moduleApis struct {
		module string
		apis   []int64
	}

	codes := make(map[string]*moduleApis)
	for _, api := range apis.Items {
		//code := s.apiPermissionConverter.ConvertCodeByOperationID(api.GetOperation())
		code := s.apiPermissionConverter.ConvertCodeByPath(api.GetMethod(), api.GetPath())
		if code == "" {
			continue
		}

		s.log.Debugf("appendAPis: processing api [%s] [%s] with code [%s]", api.GetMethod(), api.GetPath(), code)

		if curCode, exist := codes[code]; !exist {
			var module string
			for k, perms := range *mapPermissions {
				if len(perms) == 0 {
					continue
				}

				for _, perm := range perms {
					code1Prefix := strings.Split(perm.GetCode(), ":")[0]
					code2Prefix := strings.Split(code, ":")[0]
					if strings.HasPrefix(code2Prefix, code1Prefix) {
						module = k
						break
					}
				}
			}

			if module == "" {
				module = constants.UncategorizedPermissionGroup
			}

			codes[code] = &moduleApis{
				module: module,
				apis:   []int64{api.GetId()},
			}
		} else {
			curCode.apis = append(curCode.apis, api.GetId())
		}
	}

	for _, perm := range *permissions {
		permIds, exist := codes[perm.GetCode()]
		if exist {
			perm.ApiIds = append(perm.ApiIds, permIds.apis...)
			delete(codes, perm.GetCode())
		}
	}

	//s.log.Debugf("appendAPis: unmatched permission codes: %v", codes)

	for code, apiIDs := range codes {
		name := strings.ReplaceAll(code, ":", "_")
		name = stringcase.ToPascalCase(name)

		perm := &permissionV1.Permission{
			Name:      trans.Ptr(name),
			Code:      trans.Ptr(code),
			Status:    trans.Ptr(permissionV1.Permission_ON),
			ApiIds:    apiIDs.apis,
			CreatedBy: trans.Ptr(operatorUserId),
			UpdatedBy: trans.Ptr(operatorUserId),
		}

		*permissions = append(*permissions, perm)

		(*mapPermissions)[apiIDs.module] = append((*mapPermissions)[apiIDs.module], perm)

		//s.log.Debugf("appendAPis: create permission for api code: [%s][%s]", apiIDs.module, code)
	}

	return nil
}

// SyncPermissions 同步权限点
//
// 增量补齐语义（不再是"全删重建"）：
//   - 权限组：已存在（按 module 匹配）则复用其 ID，不存在才新建；
//   - 权限点：已存在（按 code 匹配）则跳过，不存在才创建并绑定菜单/接口；
//   - 系统权限（sys: 前缀）本就由 TruncateBizPermissions 保护，不受影响。
//
// 之所以改增量：全删重建会让业务权限 ID 每次同步都变，role_permissions 里
// 引用旧 ID 的授权全部失效；而增量只补新增，既有 ID 与授权关系保持稳定。
func (s *PermissionService) SyncPermissions(ctx context.Context, req *permissionV1.SyncPermissionsRequest) (*emptypb.Empty, error) {

	// 为权限追加对应的 API 资源 ID 列表（只补缺，不改既有）
	var mapPermissions = make(map[string][]*permissionV1.Permission)
	_ = s.appendAPis(ctx, &req.Permissions, &mapPermissions, req.GetOperatorId())

	// 复用已存在的权限组（按 module），缺失的才新建
	groupByModule := make(map[string]*permissionV1.PermissionGroup, len(req.PermissionGroups))
	var newGroups []*permissionV1.PermissionGroup
	for _, pg := range req.PermissionGroups {
		if existing, err := s.permissionGroupRepo.GetByModule(ctx, pg.GetModule()); err == nil && existing != nil && existing.GetId() > 0 {
			groupByModule[pg.GetModule()] = existing
			continue
		}
		newGroups = append(newGroups, pg)
	}
	if len(newGroups) > 0 {
		createdGroups, err := s.permissionGroupRepo.BatchCreate(ctx, newGroups)
		if err != nil {
			s.log.Errorf("batch create permission groups failed: %s", err.Error())
			return nil, err
		}
		for _, pg := range createdGroups {
			groupByModule[pg.GetModule()] = pg
		}
	}

	// 为权限分配权限组 ID
	for _, pg := range groupByModule {
		curPers := mapPermissions[pg.GetModule()]
		for _, p := range curPers {
			p.GroupId = pg.Id
		}
	}

	// 只创建尚不存在的权限点（按 code 判重），既有权限保持原样
	existingCodes, err := s.permissionRepo.ListAllCodes(ctx)
	if err != nil {
		s.log.Errorf("list existing permission codes failed: %s", err.Error())
		return nil, err
	}
	existingSet := make(map[string]struct{}, len(existingCodes))
	for _, code := range existingCodes {
		existingSet[code] = struct{}{}
	}
	var toCreate []*permissionV1.Permission
	for _, p := range req.Permissions {
		if _, ok := existingSet[p.GetCode()]; ok {
			continue
		}
		toCreate = append(toCreate, p)
	}
	if len(toCreate) > 0 {
		if _, err = s.permissionRepo.BatchCreate(ctx, toCreate); err != nil {
			s.log.Errorf("batch create permissions failed: %s", err.Error())
			return nil, err
		}
	}

	return &emptypb.Empty{}, nil
}

func (s *PermissionService) ListPermissionResources(ctx context.Context, req *permissionV1.ListPermissionResourcesRequest) (*permissionV1.ListPermissionResourcesResponse, error) {
	if len(req.PermissionIds) == 0 && len(req.RoleIds) == 0 {
		return nil, permissionV1.ErrorBadRequest("permission_ids and role_ids cannot be both empty")
	}

	if len(req.RoleIds) > 0 {
		var limitPermissionIDs []int64
		limitPermissionIDs, err := s.roleRepo.ListPermissionIDsByRoleIDs(ctx, req.GetRoleIds())
		if err != nil {
			return nil, err
		}

		req.PermissionIds = append(req.PermissionIds, limitPermissionIDs...)
		req.PermissionIds = sliceutil.Unique(req.PermissionIds)
	}

	return s.permissionRepo.ListPermissionResources(ctx, req)
}

func (s *PermissionService) ListPermissionCodesByIds(ctx context.Context, req *permissionV1.ListPermissionCodesByIdsRequest) (*permissionV1.ListPermissionCodesByIdsResponse, error) {
	permissionCodes, err := s.permissionRepo.ListPermissionCodesByIds(ctx, req.GetPermissionIds())
	if err != nil {
		return nil, err
	}

	return &permissionV1.ListPermissionCodesByIdsResponse{
		PermissionCodes: permissionCodes,
	}, nil
}

func (s *PermissionService) createDefaultPermissions(ctx context.Context) error {
	var err error

	// 模板权限（平台管理员/租户管理员）的资源引用播种期动态解析，语义：
	//   - 平台管理员 = 当前全量菜单 + 当前全部端点（DefaultMenus/接口同步新增行自动跟上）；
	//   - 租户管理员 = 端点全集 − TenantManagerDeniedApiPrefixes（平台专属黑名单）。
	// DefaultPermissions 里的 MenuIds/ApiIds 硬编码段对这两个模板权限不生效。
	menuIDs, err := s.menuRepo.ListAllIDs(ctx)
	if err != nil {
		return err
	}
	menuIDSet := make(map[int64]struct{}, len(menuIDs))
	for _, id := range menuIDs {
		menuIDSet[id] = struct{}{}
	}

	apis, err := s.apiRepo.ListAll(ctx)
	if err != nil {
		return err
	}
	allApiIDs := make([]int64, 0, len(apis))
	tenantApiIDs := make([]int64, 0, len(apis))
	for _, a := range apis {
		allApiIDs = append(allApiIDs, a.GetId())
		if !constants.IsTenantManagerDeniedApiPath(a.GetPath()) {
			tenantApiIDs = append(tenantApiIDs, a.GetId())
		}
	}

	for _, d := range constants.DefaultPermissions {
		data := proto.Clone(d).(*permissionV1.Permission)

		switch data.GetCode() {
		case constants.SystemPlatformAdminPermissionCode:
			data.MenuIds = append(data.MenuIds[:0:0], menuIDs...)
			data.ApiIds = append(data.ApiIds[:0:0], allApiIDs...)
		case constants.SystemTenantManagerPermissionCode:
			kept := make([]int64, 0, len(data.GetMenuIds()))
			for _, id := range data.GetMenuIds() {
				if _, ok := menuIDSet[id]; ok {
					kept = append(kept, id)
				}
			}
			if dropped := len(data.GetMenuIds()) - len(kept); dropped > 0 {
				s.log.Warnf("default permission [%s] drops %d stale menu id refs (seed binds existing menus only)",
					d.GetCode(), dropped)
			}
			data.MenuIds = kept
			data.ApiIds = tenantApiIDs
		}

		if err = s.permissionRepo.Create(ctx, &permissionV1.CreatePermissionRequest{
			Data: data,
		}); err != nil {
			s.log.Errorf("create default permission %s failed: %v", d.GetCode(), err)
			return err
		}
	}

	return nil
}
