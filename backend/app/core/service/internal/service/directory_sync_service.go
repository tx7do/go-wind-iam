package service

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"github.com/go-kratos/kratos/v2/log"
	"github.com/tx7do/go-utils/trans"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	auditV1 "go-wind-iam/api/gen/go/audit/service/v1"
	identityV1 "go-wind-iam/api/gen/go/identity/service/v1"
	"go-wind-iam/app/core/service/internal/data"
	"go-wind-iam/pkg/directory"
	appViewer "go-wind-iam/pkg/entgo/viewer"
	"go-wind-iam/pkg/task"
)

// DirectorySyncService 外部目录同步（LDAP / AD 惰性导入）。
//
// 接缝 pkg/directory 提供 Connector（企业版注入具体实现）；本服务在开源侧，
// 按身份源的 config 拉快照，对账落到平台既有模型：
//
//	RemoteOrgUnit -> sys_org_units（按 external_id 对账）
//	RemoteUser    -> sys_users + sys_user_identities（按 external_id 对账）
//
// 幂等：重复同步不会重复建号/建部门。
type DirectorySyncService struct {
	identityV1.UnimplementedDirectorySyncServiceServer

	identityProviderRepo *data.IdentityProviderRepo
	userIdentityRepo     *data.UserIdentityRepo
	userRepo             data.UserRepo
	orgUnitRepo          *data.OrgUnitRepo
	roleRepo             *data.RoleRepo

	log *log.Helper

	// periodicStore 周期任务配置（开关管理面可停）。为 nil 时视为启用（兼容单测）。
	periodicStore *task.PeriodicConfigStore

	// watermarkCache 增量水位（上次成功同步时间;nil 时恒全量,兼容单测）。
	watermarkCache *data.DirectoryWatermarkCache
	// auditRepo 同步结果落操作审计（nil 时跳过,兼容单测）。
	auditRepo *data.OperationAuditLogRepo
}

// SetWatermarkCache 注入增量水位缓存（wiring 在构造完成后调用）。
func (s *DirectorySyncService) SetWatermarkCache(c *data.DirectoryWatermarkCache) {
	s.watermarkCache = c
}

// SetAuditRepo 注入操作审计仓储（wiring 在构造完成后调用;同步结果落审计）。
func (s *DirectorySyncService) SetAuditRepo(r *data.OperationAuditLogRepo) {
	s.auditRepo = r
}

// SetPeriodicStore 注入周期任务配置存储（wiring 在构造完成后调用）。
func (s *DirectorySyncService) SetPeriodicStore(st *task.PeriodicConfigStore) {
	s.periodicStore = st
}

func NewDirectorySyncService(
	identityProviderRepo *data.IdentityProviderRepo,
	userIdentityRepo *data.UserIdentityRepo,
	userRepo data.UserRepo,
	orgUnitRepo *data.OrgUnitRepo,
	roleRepo *data.RoleRepo,
	logger log.Logger,
) *DirectorySyncService {
	return &DirectorySyncService{
		identityProviderRepo: identityProviderRepo,
		userIdentityRepo:     userIdentityRepo,
		userRepo:             userRepo,
		orgUnitRepo:          orgUnitRepo,
		roleRepo:             roleRepo,
		log:                  log.NewHelper(logger),
	}
}

// ListDirectoryConnectors 返回已注册的连接器名称（诊断用）。
func (s *DirectorySyncService) ListDirectoryConnectors(_ context.Context, _ *emptypb.Empty) (*identityV1.ListDirectoryConnectorsResponse, error) {
	return &identityV1.ListDirectoryConnectorsResponse{Names: directory.Names()}, nil
}

// SyncDirectory 触发一次目录同步。
//
// 连接器解析顺序：
//  1. provider.config 里显式声明的 `"connector"`（已注册的自定义连接器名，企业版）；
//  2. 否则按 provider.config 构造内置 LDAP 连接器（要求 url/base_dn 必填）。
func (s *DirectorySyncService) SyncDirectory(ctx context.Context, req *identityV1.SyncDirectoryRequest) (*identityV1.SyncDirectoryResponse, error) {
	tenantID := req.GetTenantId()
	providerID := req.GetProviderId()
	if providerID <= 0 {
		return nil, identityV1.ErrorBadRequest("provider_id is required")
	}

	provider, err := s.identityProviderRepo.Get(ctx, providerID)
	if err != nil || provider == nil || provider.TenantID != tenantID {
		return nil, identityV1.ErrorNotFound("identity provider not found")
	}

	conn, err := resolveDirectoryConnector(provider.Config)
	if err != nil {
		return nil, err
	}

	// 增量水位：上次成功同步时间作为 since 传给连接器（连接器可忽略 since
	// 返回全量,保证快照自洽;水位缺失时零值 = 全量）。
	var since time.Time
	if s.watermarkCache != nil {
		since = s.watermarkCache.Get(ctx, providerID)
	}

	snap, err := conn.Pull(ctx, since)
	if err != nil {
		s.log.Errorf("directory pull failed: %s", err.Error())
		s.recordSyncAudit(ctx, tenantID, providerID, false, nil, "pull failed: "+err.Error())
		return nil, identityV1.ErrorInternalServerError("directory pull failed")
	}

	resp := &identityV1.SyncDirectoryResponse{}
	if !since.IsZero() {
		resp.Since = timestamppb.New(since)
	} else {
		resp.FullSync = trans.Ptr(true)
	}

	// ── 组织单元 ──
	// externalID -> orgUnitID
	orgUnitIDByExternal := make(map[string]int64, len(snap.OrgUnits))
	for _, ou := range snap.OrgUnits {
		if ou.ExternalID == "" {
			continue
		}
		existing, _ := s.findOrgUnitByExternalID(ctx, tenantID, ou.ExternalID)
		if existing != nil {
			orgUnitIDByExternal[ou.ExternalID] = existing.GetId()
			// 名称变更则更新
			if ou.Name != "" && ou.Name != existing.GetName() {
				if uerr := s.orgUnitRepo.Update(ctx, &identityV1.UpdateOrgUnitRequest{
					Id: existing.GetId(),
					Data: &identityV1.OrgUnit{
						Id:   trans.Ptr(existing.GetId()),
						Name: trans.Ptr(ou.Name),
					},
				}); uerr == nil {
					resp.OrgUnitsUpdated++
				}
			}
			continue
		}

		if cerr := s.orgUnitRepo.Create(ctx, &identityV1.CreateOrgUnitRequest{
			Data: &identityV1.OrgUnit{
				TenantId:   trans.Ptr(tenantID),
				Name:       trans.Ptr(ou.Name),
				Code:       trans.Ptr(firstNonEmpty(ou.Code, ou.ExternalID)),
				ExternalId: trans.Ptr(ou.ExternalID),
				Type:       trans.Ptr(identityV1.OrgUnit_DEPARTMENT),
			},
		}); cerr != nil {
			resp.Errors = append(resp.Errors, "create org unit "+ou.ExternalID+": "+cerr.Error())
			continue
		}
		if created, _ := s.findOrgUnitByExternalID(ctx, tenantID, ou.ExternalID); created != nil {
			orgUnitIDByExternal[ou.ExternalID] = created.GetId()
		}
		resp.OrgUnitsCreated++
	}

	// ── 用户 ──
	for _, ru := range snap.Users {
		if ru.ExternalID == "" || ru.Username == "" {
			continue
		}

		link, _ := s.userIdentityRepo.GetByExternal(ctx, tenantID, providerID, ru.ExternalID)

		var userID int64
		if link != nil {
			userID = link.UserID
		}

		if userID == 0 {
			// 没有链接：按邮箱或用户名尝试认领既有账号
			if uid, ferr := s.findExistingUserID(ctx, ru.Email, ru.Username); ferr == nil && uid > 0 {
				userID = uid
			}
		}

		if userID == 0 {
			// 新建平台账号
			uid, cerr := s.createDirectoryUser(ctx, tenantID, ru)
			if cerr != nil {
				resp.Errors = append(resp.Errors, "create user "+ru.Username+": "+cerr.Error())
				continue
			}
			userID = uid
			resp.UsersCreated++
		} else {
			// 已存在：更新邮箱/显示名/停用状态
			if uerr := s.updateDirectoryUser(ctx, userID, ru); uerr == nil {
				resp.UsersUpdated++
				if ru.Disabled {
					resp.UsersDisabled++
				}
			}
		}

		// 绑定组织单元
		if len(ru.OrgUnitExternalIDs) > 0 && userID > 0 {
			orgUnitIDs := make([]int64, 0, len(ru.OrgUnitExternalIDs))
			for _, ext := range ru.OrgUnitExternalIDs {
				if oid, ok := orgUnitIDByExternal[ext]; ok && oid > 0 {
					orgUnitIDs = append(orgUnitIDs, oid)
				}
			}
			if len(orgUnitIDs) > 0 {
				s.assignOrgUnits(ctx, userID, orgUnitIDs)
			}
		}

		// 建立账号链接
		if link == nil && userID > 0 {
			if _, lerr := s.userIdentityRepo.Link(ctx, &data.UserIdentity{
				TenantID:    tenantID,
				UserID:      userID,
				ProviderID:  providerID,
				ExternalID:  ru.ExternalID,
				Email:       ru.Email,
				Username:    ru.Username,
				DisplayName: ru.DisplayName,
			}); lerr == nil {
				resp.LinksCreated++
			}
		}
	}

	// 成功收尾：推高增量水位 + 落操作审计（fail-open）。
	if s.watermarkCache != nil {
		s.watermarkCache.Set(ctx, providerID, time.Now())
	}
	s.recordSyncAudit(ctx, tenantID, providerID, true, resp, "")

	return resp, nil
}

// recordSyncAudit 目录同步结果落操作审计（P20 补强;fail-open:审计失败不影响同步）。
// before/after 用 resp 摘要 JSON,便于在操作审计页回溯每次同步的增量。
func (s *DirectorySyncService) recordSyncAudit(ctx context.Context, tenantID, providerID int64, success bool, resp *identityV1.SyncDirectoryResponse, failureReason string) {
	if s.auditRepo == nil {
		return
	}
	after := ""
	if resp != nil {
		if b, err := json.Marshal(map[string]any{
			"org_units_created": resp.GetOrgUnitsCreated(),
			"org_units_updated": resp.GetOrgUnitsUpdated(),
			"users_created":     resp.GetUsersCreated(),
			"users_updated":     resp.GetUsersUpdated(),
			"users_disabled":    resp.GetUsersDisabled(),
			"links_created":     resp.GetLinksCreated(),
			"errors":            len(resp.GetErrors()),
			"full_sync":         resp.GetFullSync(),
			"since":             resp.GetSince().AsTime().Format(time.RFC3339),
		}); err == nil {
			after = string(b)
		}
	}
	// 同步是系统动作,类型用 OTHER;成败/增量细节在 after_data 与 success 列。
	action := auditV1.OperationAuditLog_OTHER
	if err := s.auditRepo.Create(ctx, &auditV1.CreateOperationAuditLogRequest{
		Data: &auditV1.OperationAuditLog{
			TenantId:      trans.Ptr(tenantID),
			ResourceType:  trans.Ptr("directory_sync"),
			ResourceId:    trans.Ptr(strconv.FormatInt(providerID, 10)),
			Action:        trans.Ptr(action),
			AfterData:     trans.Ptr(after),
			Success:       trans.Ptr(success),
			FailureReason: trans.Ptr(failureReason),
		},
	}); err != nil {
		s.log.Warnf("record directory sync audit failed: %s", err.Error())
	}
}

// ────────────────────────── 内部工具 ──────────────────────────

// AsyncSyncAll LDAP / AD 目录周期同步的 asynq 周期任务 handler。
//
// 系统级常驻定时任务（每小时），不写入 sys_tasks 表（与通知台账清扫同构）。
// 扫全部租户下启用的身份源，逐个调 SyncDirectory；单个失败只记日志，不影响其他。
func (s *DirectorySyncService) AsyncSyncAll(taskType string, _ *task.DirectorySyncTaskData) error {
	if !periodicTaskEnabled(s.periodicStore, s.log, "directory_sync") {
		s.log.Infof("AsyncSyncAll(%s): disabled by config, skip", taskType)
		return nil
	}
	ctx := appViewer.NewSystemViewerContext(context.Background())

	providers, err := s.identityProviderRepo.ListAllEnabled(ctx)
	if err != nil {
		s.log.Errorf("AsyncSyncAll: list providers failed: %s", err.Error())
		return err
	}

	var okCount, failCount int
	for _, p := range providers {
		resp, serr := s.SyncDirectory(ctx, &identityV1.SyncDirectoryRequest{
			TenantId:   p.TenantID,
			ProviderId: p.ID,
		})
		if serr != nil {
			failCount++
			s.log.Errorf("AsyncSyncAll: sync provider %d (%s) failed: %s", p.ID, p.Name, serr.Error())
			continue
		}
		okCount++
		if len(resp.GetErrors()) > 0 {
			s.log.Warnf("AsyncSyncAll: provider %d (%s) synced with %d error(s)", p.ID, p.Name, len(resp.GetErrors()))
		}
	}

	s.log.Debugf("AsyncSyncAll(%s): %d provider(s) synced, %d failed", taskType, okCount, failCount)

	return nil
}

func (s *DirectorySyncService) findOrgUnitByExternalID(ctx context.Context, tenantID int64, externalID string) (*identityV1.OrgUnit, error) {
	resp, err := s.orgUnitRepo.List(ctx, buildScimPagingRequest(tenantID, 1, 500))
	if err != nil {
		return nil, err
	}
	for _, ou := range resp.GetItems() {
		if ou.GetExternalId() == externalID {
			return ou, nil
		}
	}
	return nil, nil
}

func (s *DirectorySyncService) findExistingUserID(ctx context.Context, email, username string) (int64, error) {
	if email != "" {
		if u, err := s.userRepo.Get(ctx, &identityV1.GetUserRequest{
			QueryBy: &identityV1.GetUserRequest_Email{Email: email},
		}); err == nil && u != nil {
			return u.GetId(), nil
		}
	}
	if username != "" {
		if u, err := s.userRepo.Get(ctx, &identityV1.GetUserRequest{
			QueryBy: &identityV1.GetUserRequest_Username{Username: username},
		}); err == nil && u != nil {
			return u.GetId(), nil
		}
	}
	return 0, nil
}

func (s *DirectorySyncService) createDirectoryUser(ctx context.Context, tenantID int64, ru directory.RemoteUser) (int64, error) {
	status := identityV1.User_NORMAL
	if ru.Disabled {
		status = identityV1.User_DISABLED
	}

	u, err := s.userRepo.Create(ctx, &identityV1.CreateUserRequest{
		Data: &identityV1.User{
			TenantId:    trans.Ptr(tenantID),
			Username:    trans.Ptr(ru.Username),
			Nickname:    trans.Ptr(firstNonEmpty(ru.DisplayName, ru.Username)),
			Realname:    trans.Ptr(ru.DisplayName),
			Email:       trans.Ptr(ru.Email),
			Mobile:      trans.Ptr(ru.Mobile),
			Status:      trans.Ptr(status),
			Description: trans.Ptr("synced from directory"),
		},
	})
	if err != nil {
		return 0, err
	}
	if u == nil {
		// Create 未回传：按用户名查回兜底
		u, err = s.userRepo.Get(ctx, &identityV1.GetUserRequest{
			QueryBy: &identityV1.GetUserRequest_Username{Username: ru.Username},
		})
		if err != nil || u == nil {
			return 0, err
		}
	}
	return u.GetId(), nil
}

func (s *DirectorySyncService) updateDirectoryUser(ctx context.Context, userID int64, ru directory.RemoteUser) error {
	status := identityV1.User_NORMAL
	if ru.Disabled {
		status = identityV1.User_DISABLED
	}

	// 只更新目录侧权威的字段（邮箱/显示名/状态）
	paths := []string{"status"}
	data := &identityV1.User{
		Id:     trans.Ptr(userID),
		Status: trans.Ptr(status),
	}
	if ru.Email != "" {
		paths = append(paths, "email")
		data.Email = trans.Ptr(ru.Email)
	}
	if ru.DisplayName != "" {
		paths = append(paths, "nickname")
		data.Nickname = trans.Ptr(ru.DisplayName)
	}

	return s.userRepo.Update(ctx, &identityV1.UpdateUserRequest{
		Id:         userID,
		Data:       data,
		UpdateMask: &fieldmaskpb.FieldMask{Paths: paths},
	})
}

func (s *DirectorySyncService) assignOrgUnits(ctx context.Context, userID int64, orgUnitIDs []int64) {
	items := make([]*identityV1.UserOrgUnit, 0, len(orgUnitIDs))
	for _, oid := range orgUnitIDs {
		items = append(items, &identityV1.UserOrgUnit{
			UserId:    trans.Ptr(userID),
			OrgUnitId: trans.Ptr(oid),
		})
	}
	if err := s.userRepo.AssignUserOrgUnits(ctx, userID, items); err != nil {
		s.log.Errorf("assign org units to directory user failed: %s", err.Error())
	}
}

// resolveDirectoryConnector 按身份源 config 解析出连接器实例。
//
//   - `{"connector":"ldap", ...}`：用已注册的同名连接器（企业版可注入自定义实现）；
//   - `{"connector":"feishu"/"dingtalk"/"wecom", ...}`：内置 SaaS 目录连接器，
//     其余字段为各家配置（base_url/app_id/app_secret/timeout_seconds 等）；
//   - 无 connector 字段：按 LDAP 配置字段构造内置连接器（url 必填，base_dn 缺省沿用 url 主机名）。
func resolveDirectoryConnector(rawConfig string) (directory.Connector, error) {
	switch name := directoryConnectorName(rawConfig); name {
	case "feishu":
		var cfg directory.FeishuConfig
		if err := json.Unmarshal([]byte(rawConfig), &cfg); err != nil {
			return nil, identityV1.ErrorBadRequest("invalid feishu directory config")
		}
		if cfg.AppID == "" || cfg.AppSecret == "" {
			return nil, identityV1.ErrorBadRequest("feishu directory config requires app_id and app_secret")
		}
		return directory.NewFeishuConnector(cfg), nil
	case "dingtalk":
		var cfg directory.DingtalkConfig
		if err := json.Unmarshal([]byte(rawConfig), &cfg); err != nil {
			return nil, identityV1.ErrorBadRequest("invalid dingtalk directory config")
		}
		if cfg.AppID == "" || cfg.AppSecret == "" {
			return nil, identityV1.ErrorBadRequest("dingtalk directory config requires app_id (appkey) and app_secret")
		}
		return directory.NewDingtalkConnector(cfg), nil
	case "wecom":
		var cfg directory.WeComConfig
		if err := json.Unmarshal([]byte(rawConfig), &cfg); err != nil {
			return nil, identityV1.ErrorBadRequest("invalid wecom directory config")
		}
		if cfg.AppID == "" || cfg.AppSecret == "" {
			return nil, identityV1.ErrorBadRequest("wecom directory config requires app_id (corpid) and app_secret")
		}
		return directory.NewWeComConnector(cfg), nil
	case "ldap":
		// 显式指定 ldap：优先用已注册实现（企业版可注入自定义实现）；
		// 未注册时回落到下方按字段构造的内置连接器。
		if c := directory.GetConnector("ldap"); c != nil {
			return c, nil
		}
	}
	var cfg directory.LDAPConfig
	if err := json.Unmarshal([]byte(rawConfig), &cfg); err != nil {
		return nil, identityV1.ErrorBadRequest("invalid directory config")
	}

	// 显式指定连接器名：优先用已注册实现（企业版注入）
	if name := directoryConnectorName(rawConfig); name != "" {
		if c := directory.GetConnector(name); c != nil {
			return c, nil
		}
		// 指定了未知连接器：回退内置 LDAP（配置里若无 url 则报错）
	}

	if cfg.URL == "" {
		return nil, identityV1.ErrorBadRequest("invalid ldap config")
	}
	if cfg.BaseDN == "" {
		// base_dn 缺省：从 url 主机名派生出 dc=... 形式（常见 LDAP URL 约定）
		cfg.BaseDN = deriveBaseDNFromURL(cfg.URL)
	}
	return directory.NewLDAPConnector(cfg), nil
}

// directoryConnectorName 取 config 中的 connector 字段（不存在返回空串）。
func directoryConnectorName(rawConfig string) string {
	var probe struct {
		Connector string `json:"connector"`
	}
	if err := json.Unmarshal([]byte(rawConfig), &probe); err != nil {
		return ""
	}
	return probe.Connector
}

// deriveBaseDNFromURL 从 LDAP URL 的主机名派生 base_dn（如 dc.example.com → dc=example,dc=com）。
func deriveBaseDNFromURL(rawURL string) string {
	host := rawURL
	if i := strings.Index(host, "://"); i >= 0 {
		host = host[i+3:]
	}
	if i := strings.Index(host, "/"); i >= 0 {
		host = host[:i]
	}
	if i := strings.Index(host, ":"); i >= 0 {
		host = host[:i]
	}
	parts := strings.Split(host, ".")
	if len(parts) < 2 {
		return ""
	}
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p != "" {
			out = append(out, "dc="+p)
		}
	}
	return strings.Join(out, ",")
}

// zeroTime 返回零值时间（首次全量同步语义）。
func zeroTime() (t time.Time) { return t }
