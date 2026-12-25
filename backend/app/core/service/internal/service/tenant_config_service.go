package service

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/go-kratos/kratos/v2/log"
	"github.com/tx7do/go-utils/trans"
	"github.com/tx7do/kratos-bootstrap/bootstrap"

	paginationV1 "github.com/tx7do/go-crud/api/gen/go/pagination/v1"
	"google.golang.org/protobuf/types/known/fieldmaskpb"

	appViewer "go-wind-iam/pkg/entgo/viewer"

	applicationV1 "go-wind-iam/api/gen/go/application/service/v1"
	identityV1 "go-wind-iam/api/gen/go/identity/service/v1"
	permissionV1 "go-wind-iam/api/gen/go/permission/service/v1"

	"go-wind-iam/app/core/service/internal/data"
)

// ═══════════════════════ 租户配置导出 / 导入（realm export/import 对标） ═══════════════════════
//
// 快照消息为自包含轻量字段集（tenant_config.proto），不引用各域 live DTO。
// 导入面：角色（按 code 幂等 upsert + 权限码重绑 + parent_code 回挂）、
// 接入应用（按 client_id）、身份源（按 name）。组织单元 / 职位仅导出。
//
// 全程系统 viewer（跨租户读），实体层面再按 tenant_id 内存过滤——双重保证
// 只导出目标租户的行。

const tenantConfigFormatVersion = 1

// maskableConfigKeys 身份源 config JSON 中的凭据键（导出脱敏 / 导入保留既有值）。
// 两族命名并存：federation 身份源用 camelCase（clientId/clientSecret），
// LDAP/AD 连接器配置用 snake_case（bind_password）——键匹配不区分大小写与分隔符。
var maskableConfigKeys = []string{
	"client_secret", "clientSecret",
	"bind_password", "bindPassword",
	"app_secret", "appSecret",
	"token",
}

type TenantConfigService struct {
	identityV1.UnimplementedTenantConfigServiceServer

	log *log.Helper

	tenantRepo           *data.TenantRepo
	orgUnitRepo          *data.OrgUnitRepo
	positionRepo         *data.PositionRepo
	roleRepo             *data.RoleRepo
	rolePermissionRepo   *data.RolePermissionRepo
	permissionRepo       *data.PermissionRepo
	applicationRepo      *data.ApplicationRepo
	identityProviderRepo *data.IdentityProviderRepo
}

func NewTenantConfigService(
	ctx *bootstrap.Context,
	tenantRepo *data.TenantRepo,
	orgUnitRepo *data.OrgUnitRepo,
	positionRepo *data.PositionRepo,
	roleRepo *data.RoleRepo,
	rolePermissionRepo *data.RolePermissionRepo,
	permissionRepo *data.PermissionRepo,
	applicationRepo *data.ApplicationRepo,
	identityProviderRepo *data.IdentityProviderRepo,
) *TenantConfigService {
	return &TenantConfigService{
		log:                  ctx.NewLoggerHelper("tenant-config/service"),
		tenantRepo:           tenantRepo,
		orgUnitRepo:          orgUnitRepo,
		positionRepo:         positionRepo,
		roleRepo:             roleRepo,
		rolePermissionRepo:   rolePermissionRepo,
		permissionRepo:       permissionRepo,
		applicationRepo:      applicationRepo,
		identityProviderRepo: identityProviderRepo,
	}
}

// ExportTenantConfig 导出租户配置快照。
func (s *TenantConfigService) ExportTenantConfig(ctx context.Context, req *identityV1.ExportTenantConfigRequest) (*identityV1.TenantConfigExport, error) {
	tenantID := req.GetTenantId()
	if tenantID <= 0 {
		return nil, identityV1.ErrorBadRequest("tenant_id is required")
	}

	// 系统 viewer：租户本体与跨域读取需要平台视角。
	ctx = appViewer.NewSystemViewerContext(ctx)

	out := &identityV1.TenantConfigExport{
		FormatVersion: tenantConfigFormatVersion,
		ExportedAt:    time.Now().Format(time.RFC3339),
		TenantId:      tenantID,
	}

	// ── 租户本体（含白标字段） ──
	tenant, err := s.tenantRepo.Get(ctx, &identityV1.GetTenantRequest{
		QueryBy: &identityV1.GetTenantRequest_Id{Id: tenantID},
	})
	if err != nil {
		return nil, err
	}
	out.Tenant = &identityV1.TenantSnapshot{
		Id:                tenant.GetId(),
		Code:              tenant.GetCode(),
		Name:              tenant.GetName(),
		Status:            tenant.GetStatus().String(),
		LogoUrl:           tenant.GetLogoUrl(),
		BrandDisplayName:  tenant.GetBrandDisplayName(),
		BrandPrimaryColor: tenant.GetBrandPrimaryColor(),
		BrandLoginDomain:  tenant.GetBrandLoginDomain(),
		Remark:            tenant.GetRemark(),
		AuthFlowJson:      tenant.GetAuthFlowJson(),
	}

	// ── 组织单元 / 职位（仅导出） ──
	if orgs, oerr := s.orgUnitRepo.List(ctx, &paginationV1.PagingRequest{NoPaging: trans.Ptr(true)}); oerr == nil {
		for _, o := range orgs.GetItems() {
			if o.GetTenantId() != tenantID {
				continue
			}
			out.OrgUnits = append(out.OrgUnits, &identityV1.OrgUnitSnapshot{
				Id:        o.GetId(),
				ParentId:  o.GetParentId(),
				Code:      o.GetCode(),
				Name:      o.GetName(),
				SortOrder: int32(o.GetSortOrder()),
				Status:    o.GetStatus().String(),
				Type:      string(o.GetType()),
			})
		}
	} else {
		s.log.Warnf("export org units failed (skipped): %v", oerr)
	}
	if positions, perr := s.positionRepo.List(ctx, &paginationV1.PagingRequest{NoPaging: trans.Ptr(true)}); perr == nil {
		for _, p := range positions.GetItems() {
			if p.GetTenantId() != tenantID {
				continue
			}
			out.Positions = append(out.Positions, &identityV1.PositionSnapshot{
				Id:        p.GetId(),
				Code:      p.GetCode(),
				Name:      p.GetName(),
				SortOrder: int32(p.GetSortOrder()),
				Status:    p.GetStatus().String(),
			})
		}
	} else {
		s.log.Warnf("export positions failed (skipped): %v", perr)
	}

	// ── 角色 + 权限码绑定（逐角色精确绑定，不展开继承） ──
	roles, rerr := s.roleRepo.List(ctx, &paginationV1.PagingRequest{NoPaging: trans.Ptr(true)})
	if rerr != nil {
		return nil, rerr
	}
	roleByCode := map[string]*permissionV1.Role{}
	roleByID := map[int64]*permissionV1.Role{}
	for _, r := range roles.GetItems() {
		roleByID[r.GetId()] = r
		if r.GetTenantId() == tenantID && r.GetCode() != "" {
			roleByCode[r.GetCode()] = r
		}
	}

	// 目标租户角色绑定：逐角色采集精确绑定，一次建 id→code 映射
	type roleBinding struct {
		item    *identityV1.RoleExport
		permIDs []int64
	}
	bindings := make([]roleBinding, 0, len(roleByCode))
	allPermIDs := make([]int64, 0)
	for _, r := range roleByCode {
		permIDs, perr := s.rolePermissionRepo.ListPermissionIDs(ctx, r.GetId())
		if perr != nil {
			s.log.Warnf("export role [%s] permission bindings failed (empty): %v", r.GetCode(), perr)
		}
		allPermIDs = append(allPermIDs, permIDs...)
		item := &identityV1.RoleExport{
			Id:          r.GetId(),
			Code:        r.GetCode(),
			Name:        r.GetName(),
			Description: r.GetDescription(),
			Type:        r.GetType().String(),
			Status:      r.GetStatus().String(),
		}
		// parent_code 解析（导入按 code 重挂 parent，不携带本地 ID）
		if pid := r.GetParentId(); pid > 0 {
			if parent, ok := roleByID[pid]; ok && parent.GetCode() != "" {
				item.ParentCode = parent.GetCode()
			}
		}
		bindings = append(bindings, roleBinding{item: item, permIDs: permIDs})
	}
	if len(allPermIDs) > 0 {
		perms, perr := s.permissionRepo.List(ctx, &paginationV1.PagingRequest{NoPaging: trans.Ptr(true)}, allPermIDs)
		if perr != nil {
			s.log.Warnf("export permission catalog failed (bindings empty): %v", perr)
		} else {
			codeByID := map[int64]string{}
			for _, p := range perms.GetItems() {
				codeByID[p.GetId()] = p.GetCode()
			}
			for i := range bindings {
				for _, pid := range bindings[i].permIDs {
					if code := codeByID[pid]; code != "" {
						bindings[i].item.PermissionCodes = append(bindings[i].item.PermissionCodes, code)
					}
				}
			}
		}
	}
	out.Roles = make([]*identityV1.RoleExport, 0, len(bindings))
	for i := range bindings {
		out.Roles = append(out.Roles, bindings[i].item)
	}

	// ── 接入应用（DTO 只带 HasClientSecret，密钥本身不出库） ──
	if apps, aerr := s.applicationRepo.List(ctx, &paginationV1.PagingRequest{NoPaging: trans.Ptr(true)}); aerr == nil {
		for _, a := range apps.GetItems() {
			if a.GetTenantId() != tenantID {
				continue
			}
			out.Applications = append(out.Applications, &identityV1.ApplicationExport{
				ClientId:              a.GetClientId(),
				Name:                  a.GetName(),
				RedirectUris:          a.GetRedirectUris(),
				GrantTypes:            a.GetGrantTypes(),
				Scopes:                a.GetScopes(),
				LogoUrl:               a.GetLogoUrl(),
				Description:           a.GetDescription(),
				Status:                a.GetStatus(),
				HasClientSecret:       a.GetHasClientSecret(),
				BackchannelLogoutUri:  a.GetBackchannelLogoutUri(),
				FrontchannelLogoutUri: a.GetFrontchannelLogoutUri(),
				Remark:                a.GetRemark(),
				CustomClaimsJson:      a.GetCustomClaimsJson(),
				SamlConfigJson:        a.GetSamlConfigJson(),
			})
		}
	} else {
		s.log.Warnf("export applications failed (skipped): %v", aerr)
	}

	// ── 身份源（config 默认脱敏） ──
	providers, ierr := s.identityProviderRepo.List(ctx, tenantID, false)
	if ierr != nil {
		s.log.Warnf("export identity providers failed (skipped): %v", ierr)
	} else {
		for _, p := range providers {
			config := p.Config
			masked := false
			if !req.GetIncludeSecrets() {
				config, masked = maskSensitiveConfig(config)
			}
			out.IdentityProviders = append(out.IdentityProviders, &identityV1.IdentityProviderExport{
				Name:         p.Name,
				Type:         p.Type,
				DisplayName:  p.DisplayName,
				IconUrl:      p.IconURL,
				Config:       config,
				ConfigMasked: masked,
				Enabled:      p.Enabled,
				SortOrder:    p.SortOrder,
				EmailDomains: p.EmailDomains,
			})
		}
	}

	return out, nil
}

// isMaskableConfigKey 键名规范化（去下划线转小写）后比对凭据键表——
// camelCase 与 snake_case 两族统一命中。
func isMaskableConfigKey(key string) bool {
	norm := strings.ReplaceAll(strings.ToLower(key), "_", "")
	for _, k := range maskableConfigKeys {
		if norm == strings.ReplaceAll(strings.ToLower(k), "_", "") {
			return true
		}
	}
	return false
}

// maskSensitiveConfig 身份源 config JSON 凭据键置空；非 JSON / 无凭据键原样返回。
func maskSensitiveConfig(config string) (string, bool) {
	if strings.TrimSpace(config) == "" {
		return config, false
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(config), &m); err != nil {
		return config, false
	}
	mutated := false
	for k, v := range m {
		if !isMaskableConfigKey(k) {
			continue
		}
		if str, isStr := v.(string); isStr && str != "" {
			m[k] = ""
			mutated = true
		}
	}
	if !mutated {
		return config, false
	}
	out, err := json.Marshal(m)
	if err != nil {
		return config, false
	}
	return string(out), true
}

// ImportTenantConfig 导入租户配置（幂等 upsert；dry_run 只返回摘要）。
func (s *TenantConfigService) ImportTenantConfig(ctx context.Context, req *identityV1.ImportTenantConfigRequest) (*identityV1.ImportTenantConfigResponse, error) {
	in := req.GetData()
	if in == nil {
		return nil, identityV1.ErrorBadRequest("data is required")
	}
	tenantID := in.GetTenantId()
	if tenantID <= 0 {
		return nil, identityV1.ErrorBadRequest("data.tenant_id is required")
	}

	ctx = appViewer.NewSystemViewerContext(ctx)

	resp := &identityV1.ImportTenantConfigResponse{DryRun: req.GetDryRun()}

	// ── 角色：按 code upsert（同租户维度） ──
	existingRoles, err := s.roleRepo.List(ctx, &paginationV1.PagingRequest{NoPaging: trans.Ptr(true)})
	if err != nil {
		return nil, err
	}
	roleByCode := map[string]*permissionV1.Role{}
	for _, r := range existingRoles.GetItems() {
		if r.GetTenantId() == tenantID && r.GetCode() != "" {
			roleByCode[r.GetCode()] = r
		}
	}
	for _, item := range in.GetRoles() {
		if item.GetCode() == "" {
			resp.Errors = append(resp.Errors, "role: missing code, skipped")
			continue
		}
		permIDs, perr := s.permissionRepo.ListPermissionIdsByCodes(ctx, item.GetPermissionCodes())
		if perr != nil {
			resp.Errors = append(resp.Errors, fmt.Sprintf("role [%s]: resolve permission codes failed: %v", item.GetCode(), perr))
			permIDs = nil
		}

		inRole := &permissionV1.Role{
			Code:        trans.Ptr(item.GetCode()),
			Name:        trans.Ptr(item.GetName()),
			Description: trans.Ptr(item.GetDescription()),
			Type:        trans.Ptr(permissionV1.Role_Type(permissionV1.Role_Type_value[item.GetType()])),
			Status:      trans.Ptr(permissionV1.Role_Status(permissionV1.Role_Status_value[item.GetStatus()])),
			Permissions: permIDs,
			TenantId:    trans.Ptr(tenantID),
		}

		if old, ok := roleByCode[item.GetCode()]; ok {
			inRole.Id = trans.Ptr(old.GetId())
			inRole.ParentId = old.ParentId // parent 第二阶段按 code 回挂
			if req.GetDryRun() {
				resp.RolesUpdated++
				continue
			}
			if uerr := s.roleRepo.Update(ctx, &permissionV1.UpdateRoleRequest{
				Id:   old.GetId(),
				Data: inRole,
			}); uerr != nil {
				resp.Errors = append(resp.Errors, fmt.Sprintf("role [%s]: update failed: %v", item.GetCode(), uerr))
				continue
			}
			resp.RolesUpdated++
		} else {
			if req.GetDryRun() {
				resp.RolesCreated++
				continue
			}
			if cerr := s.roleRepo.Create(ctx, &permissionV1.CreateRoleRequest{Data: inRole}); cerr != nil {
				resp.Errors = append(resp.Errors, fmt.Sprintf("role [%s]: create failed: %v", item.GetCode(), cerr))
				continue
			}
			resp.RolesCreated++
		}
	}
	// 导入后重取角色表（新建角色需要 ID）
	roleByCode = map[string]*permissionV1.Role{}
	refreshed, _ := s.roleRepo.List(ctx, &paginationV1.PagingRequest{NoPaging: trans.Ptr(true)})
	for _, r := range refreshed.GetItems() {
		if r.GetTenantId() == tenantID && r.GetCode() != "" {
			roleByCode[r.GetCode()] = r
		}
	}
	// parent 回挂：按 parent_code 找角色 ID（含本轮新建）
	if !req.GetDryRun() {
		for _, item := range in.GetRoles() {
			if item.GetCode() == "" || item.GetParentCode() == "" {
				continue
			}
			child, ok := roleByCode[item.GetCode()]
			if !ok {
				continue // 上一步失败的跳过
			}
			parent, ok := roleByCode[item.GetParentCode()]
			if !ok || parent.GetId() == child.GetId() {
				continue
			}
			updRole := &permissionV1.Role{
				Code:     child.Code,
				Name:     child.Name,
				ParentId: trans.Ptr(parent.GetId()),
				TenantId: trans.Ptr(tenantID),
			}
			mask, merr := fieldmaskpb.New(&permissionV1.Role{}, "parent_id")
			if merr != nil {
				resp.Errors = append(resp.Errors, fmt.Sprintf("role [%s]: build fieldmask failed: %v", child.GetCode(), merr))
				continue
			}
			if uerr := s.roleRepo.Update(ctx, &permissionV1.UpdateRoleRequest{
				Id:         child.GetId(),
				Data:       updRole,
				UpdateMask: mask,
			}); uerr != nil {
				resp.Errors = append(resp.Errors, fmt.Sprintf("role [%s]: re-parent failed: %v", child.GetCode(), uerr))
			}
		}
	}

	// ── 接入应用：按 client_id upsert（导入后需重置密钥——密钥不出库） ──
	for _, item := range in.GetApplications() {
		if item.GetClientId() == "" {
			resp.Errors = append(resp.Errors, "application: missing client_id, skipped")
			continue
		}
		app := &applicationV1.Application{
			ClientId:              trans.Ptr(item.GetClientId()),
			Name:                  trans.Ptr(item.GetName()),
			RedirectUris:          item.GetRedirectUris(),
			GrantTypes:            item.GetGrantTypes(),
			Scopes:                item.GetScopes(),
			LogoUrl:               trans.Ptr(item.GetLogoUrl()),
			Description:           trans.Ptr(item.GetDescription()),
			Status:                trans.Ptr(item.GetStatus()),
			BackchannelLogoutUri:  trans.Ptr(item.GetBackchannelLogoutUri()),
			FrontchannelLogoutUri: trans.Ptr(item.GetFrontchannelLogoutUri()),
			Remark:                trans.Ptr(item.GetRemark()),
			CustomClaimsJson:      trans.Ptr(item.GetCustomClaimsJson()),
			SamlConfigJson:        trans.Ptr(item.GetSamlConfigJson()),
			TenantId:              trans.Ptr(tenantID),
		}
		existing, gerr := s.applicationRepo.GetByClientID(ctx, item.GetClientId())
		if gerr == nil && existing != nil && existing.ID > 0 {
			existingTenantID := int64(0)
			if existing.TenantID != nil {
				existingTenantID = *existing.TenantID
			}
			if existingTenantID != tenantID {
				resp.Errors = append(resp.Errors, fmt.Sprintf("application [%s]: client_id belongs to another tenant, skipped", item.GetClientId()))
				continue
			}
			if req.GetDryRun() {
				resp.ApplicationsUpdated++
				continue
			}
			app.Id = trans.Ptr(existing.ID)
			if uerr := s.applicationRepo.Update(ctx, &applicationV1.UpdateApplicationRequest{
				Id:   existing.ID,
				Data: app,
			}); uerr != nil {
				resp.Errors = append(resp.Errors, fmt.Sprintf("application [%s]: update failed: %v", item.GetClientId(), uerr))
				continue
			}
			resp.ApplicationsUpdated++
		} else {
			if req.GetDryRun() {
				resp.ApplicationsCreated++
				continue
			}
			if _, cerr := s.applicationRepo.Create(ctx, app, ""); cerr != nil {
				resp.Errors = append(resp.Errors, fmt.Sprintf("application [%s]: create failed: %v", item.GetClientId(), cerr))
				continue
			}
			resp.ApplicationsCreated++
		}
	}

	// ── 身份源：按 name upsert（脱敏导入保留既有 config 凭据） ──
	existingProviders, _ := s.identityProviderRepo.List(ctx, tenantID, false)
	providerByName := map[string]*data.IdentityProvider{}
	for _, p := range existingProviders {
		providerByName[p.Name] = p
	}
	for _, item := range in.GetIdentityProviders() {
		if item.GetName() == "" {
			resp.Errors = append(resp.Errors, "identity_provider: missing name, skipped")
			continue
		}
		p := &data.IdentityProvider{
			Name:         item.GetName(),
			Type:         item.GetType(),
			DisplayName:  item.GetDisplayName(),
			IconURL:      item.GetIconUrl(),
			Config:       item.GetConfig(),
			EmailDomains: item.GetEmailDomains(),
			Enabled:      item.GetEnabled(),
			SortOrder:    item.GetSortOrder(),
		}
		p.TenantID = tenantID
		if existing, ok := providerByName[item.GetName()]; ok {
			if req.GetDryRun() {
				resp.IdentityProvidersUpdated++
				continue
			}
			if item.GetConfigMasked() && !req.GetIncludeSecrets() {
				p.Config = existing.Config // 脱敏快照：保留既有凭据原文
			}
			p.ID = existing.ID
			if uerr := s.identityProviderRepo.Update(ctx, p); uerr != nil {
				resp.Errors = append(resp.Errors, fmt.Sprintf("identity_provider [%s]: update failed: %v", item.GetName(), uerr))
				continue
			}
			resp.IdentityProvidersUpdated++
		} else {
			if req.GetDryRun() {
				resp.IdentityProvidersCreated++
				continue
			}
			if _, cerr := s.identityProviderRepo.Create(ctx, p); cerr != nil {
				resp.Errors = append(resp.Errors, fmt.Sprintf("identity_provider [%s]: create failed: %v", item.GetName(), cerr))
				continue
			}
			resp.IdentityProvidersCreated++
		}
	}

	return resp, nil
}
