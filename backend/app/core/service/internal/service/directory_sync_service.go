package service

import (
	"context"
	"encoding/json"
	"time"

	"github.com/go-kratos/kratos/v2/log"
	"github.com/tx7do/go-utils/trans"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/fieldmaskpb"

	identityV1 "go-wind-iam/api/gen/go/identity/service/v1"
	"go-wind-iam/app/core/service/internal/data"
	"go-wind-iam/pkg/directory"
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
func (s *DirectorySyncService) SyncDirectory(ctx context.Context, req *identityV1.SyncDirectoryRequest) (*identityV1.SyncDirectoryResponse, error) {
	tenantID := req.GetTenantId()
	providerID := req.GetProviderId()
	if providerID <= 0 {
		return nil, identityV1.ErrorBadRequest("provider_id is required")
	}

	provider, err := s.identityProviderRepo.Get(ctx, providerID)
	if err != nil || provider == nil {
		return nil, identityV1.ErrorNotFound("identity provider not found")
	}

	// 按 provider.config 构造 LDAP 连接器
	var cfg directory.LDAPConfig
	if cerr := json.Unmarshal([]byte(provider.Config), &cfg); cerr != nil || cfg.URL == "" {
		return nil, identityV1.ErrorBadRequest("invalid ldap config")
	}
	conn := directory.NewLDAPConnector(cfg)

	snap, err := conn.Pull(ctx, zeroTime())
	if err != nil {
		s.log.Errorf("directory pull failed: %s", err.Error())
		return nil, identityV1.ErrorInternalServerError("directory pull failed")
	}

	resp := &identityV1.SyncDirectoryResponse{}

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

	return resp, nil
}

// ────────────────────────── 内部工具 ──────────────────────────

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
		Id:   userID,
		Data: data,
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

// zeroTime 返回零值时间（首次全量同步语义）。
func zeroTime() (t time.Time) { return t }
