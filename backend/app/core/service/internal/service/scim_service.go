package service

import (
	"context"
	"strconv"
	"strings"
	"time"

	"github.com/go-kratos/kratos/v2/log"
	"github.com/tx7do/go-utils/trans"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	paginationV1 "github.com/tx7do/go-crud/api/gen/go/pagination/v1"

	identityV1 "go-wind-iam/api/gen/go/identity/service/v1"
	"go-wind-iam/app/core/service/internal/data"
	"go-wind-iam/pkg/constants"
	"go-wind-iam/pkg/scim"
)

// ScimService SCIM 2.0 目录同步服务端。
//
// 把 SCIM 协议的 User/Group 资源映射到平台既有模型：
//   - SCIM User  -> sys_users（用户名/邮箱/显示名/启用状态）
//   - SCIM Group -> sys_org_units（组织单元）+ sys_user_org_units（成员关系）
//
// 外部标识（SCIM externalId）存在 sys_scim_external_ids，用于增量同步对账；
// 不污染 user 表。SCIM 写入的用户归属令牌所属租户。
type ScimService struct {
	identityV1.UnimplementedScimServiceServer

	tokenRepo       *data.ScimTokenRepo
	externalIDRepo  *data.ScimExternalIDRepo
	userRepo        data.UserRepo
	orgUnitRepo     *data.OrgUnitRepo
	userOrgUnitRepo *data.UserOrgUnitRepo

	// provisionTargetRepo 出向推送目标仓储（可为 nil：未装配则出向推送不可用）
	provisionTargetRepo *data.ScimProvisionTargetRepo

	log *log.Helper
}

func NewScimService(
	tokenRepo *data.ScimTokenRepo,
	externalIDRepo *data.ScimExternalIDRepo,
	userRepo data.UserRepo,
	orgUnitRepo *data.OrgUnitRepo,
	userOrgUnitRepo *data.UserOrgUnitRepo,
	provisionTargetRepo *data.ScimProvisionTargetRepo,
	logger log.Logger,
) *ScimService {
	return &ScimService{
		tokenRepo:           tokenRepo,
		externalIDRepo:      externalIDRepo,
		userRepo:            userRepo,
		orgUnitRepo:         orgUnitRepo,
		userOrgUnitRepo:     userOrgUnitRepo,
		provisionTargetRepo: provisionTargetRepo,
		log:                 log.NewHelper(logger),
	}
}

// ────────────────────────── 令牌管理 ──────────────────────────

// CreateScimToken 创建 SCIM 令牌，返回明文（仅此一次）。
func (s *ScimService) CreateScimToken(ctx context.Context, req *identityV1.CreateScimTokenRequest) (*identityV1.CreateScimTokenResponse, error) {
	if req == nil || strings.TrimSpace(req.GetName()) == "" {
		return nil, identityV1.ErrorBadRequest("name is required")
	}

	var expiresAt *time.Time
	if req.GetExpiresAt() != nil {
		t := req.GetExpiresAt().AsTime()
		expiresAt = &t
	}

	plain, token, err := s.tokenRepo.Create(ctx, req.GetTenantId(), req.GetName(), expiresAt)
	if err != nil {
		s.log.Errorf("create scim token failed: %s", err.Error())
		return nil, identityV1.ErrorInternalServerError("create scim token failed")
	}

	return &identityV1.CreateScimTokenResponse{
		Token:      toScimTokenProto(token),
		PlainToken: plain,
	}, nil
}

// ListScimTokens 列出某租户的 SCIM 令牌。
func (s *ScimService) ListScimTokens(ctx context.Context, _ *emptypb.Empty) (*identityV1.ListScimTokensResponse, error) {
	tenantID := tenantIDFromContext(ctx)
	tokens, err := s.tokenRepo.List(ctx, tenantID)
	if err != nil {
		return nil, identityV1.ErrorInternalServerError("list scim tokens failed")
	}

	items := make([]*identityV1.ScimToken, 0, len(tokens))
	for _, t := range tokens {
		items = append(items, toScimTokenProto(t))
	}
	return &identityV1.ListScimTokensResponse{Items: items}, nil
}

// DeleteScimToken 删除 SCIM 令牌。
func (s *ScimService) DeleteScimToken(ctx context.Context, req *identityV1.DeleteScimTokenRequest) (*emptypb.Empty, error) {
	if req == nil || req.GetId() <= 0 {
		return nil, identityV1.ErrorBadRequest("id is required")
	}
	if err := s.tokenRepo.Delete(ctx, req.GetTenantId(), req.GetId()); err != nil {
		return nil, identityV1.ErrorInternalServerError("delete scim token failed")
	}
	return &emptypb.Empty{}, nil
}

// SetScimTokenEnabled 启用/禁用 SCIM 令牌。
func (s *ScimService) SetScimTokenEnabled(ctx context.Context, req *identityV1.SetScimTokenEnabledRequest) (*emptypb.Empty, error) {
	if req == nil || req.GetId() <= 0 {
		return nil, identityV1.ErrorBadRequest("id is required")
	}
	if err := s.tokenRepo.SetEnabled(ctx, req.GetTenantId(), req.GetId(), req.GetEnabled()); err != nil {
		return nil, identityV1.ErrorInternalServerError("set scim token enabled failed")
	}
	return &emptypb.Empty{}, nil
}

// VerifyScimToken 校验令牌明文，返回令牌所属租户（admin BFF 鉴权用）。
func (s *ScimService) VerifyScimToken(ctx context.Context, req *identityV1.VerifyScimTokenRequest) (*identityV1.VerifyScimTokenResponse, error) {
	token, err := s.tokenRepo.GetByToken(ctx, req.GetToken())
	if err != nil {
		return nil, identityV1.ErrorInternalServerError("verify scim token failed")
	}
	if token == nil {
		return &identityV1.VerifyScimTokenResponse{Valid: false}, nil
	}

	s.tokenRepo.Touch(ctx, token.ID)

	return &identityV1.VerifyScimTokenResponse{
		Valid:    true,
		TenantId: token.TenantID,
		TokenId:  token.ID,
	}, nil
}

// ────────────────────────── Users ──────────────────────────

// ListScimUsers SCIM 用户列表（filter 仅支持 userName / externalId 等值匹配）。
func (s *ScimService) ListScimUsers(ctx context.Context, req *identityV1.ListScimUsersRequest) (*identityV1.ListScimUsersResponse, error) {
	tenantID := req.GetTenantId()
	startIndex := int(req.GetStartIndex())
	if startIndex < 1 {
		startIndex = 1
	}
	count := int(req.GetCount())
	if count <= 0 {
		count = 100
	}

	// 过滤：仅支持 userName / externalId 等值
	var (
		users []*identityV1.User
		total int
		err   error
	)
	attr, value, ok := scim.ParseFilter(req.GetFilter())
	if ok {
		switch strings.ToLower(attr) {
		case "username":
			u, getErr := s.userRepo.Get(ctx, &identityV1.GetUserRequest{
				QueryBy: &identityV1.GetUserRequest_Username{Username: value},
			})
			if getErr == nil && u != nil && tenantMatch(u, tenantID) {
				users = []*identityV1.User{u}
			}
			total = len(users)
		case "externalid":
			resourceID, getErr := s.externalIDRepo.GetByExternalID(ctx, tenantID, scimResourceTypeUser, value)
			if getErr == nil && resourceID > 0 {
				u, uErr := s.userRepo.Get(ctx, &identityV1.GetUserRequest{
					QueryBy: &identityV1.GetUserRequest_Id{Id: resourceID},
				})
				if uErr == nil && u != nil {
					users = []*identityV1.User{u}
				}
			}
			total = len(users)
		default:
			return &identityV1.ListScimUsersResponse{Total: 0, StartIndex: int32(startIndex)}, nil
		}
	} else {
		// 无过滤：按租户列全部用户
		resp, listErr := s.userRepo.List(ctx, buildScimPagingRequest(tenantID, startIndex, count))
		if listErr != nil {
			return nil, identityV1.ErrorInternalServerError("list users failed")
		}
		users = resp.GetItems()
		total = int(resp.GetTotal())
		err = nil
	}
	if err != nil {
		return nil, identityV1.ErrorInternalServerError("list scim users failed")
	}

	// 内存分页（filter 分支结果集小）
	if ok && len(users) > count {
		users = users[:count]
	}

	items := make([]*identityV1.ScimUser, 0, len(users))
	for _, u := range users {
		items = append(items, s.toScimUserProto(ctx, tenantID, u))
	}

	return &identityV1.ListScimUsersResponse{
		Items:      items,
		Total:      int32(total),
		StartIndex: int32(startIndex),
	}, nil
}

// GetScimUser 按平台用户 ID 取 SCIM 用户。
func (s *ScimService) GetScimUser(ctx context.Context, req *identityV1.GetScimUserRequest) (*identityV1.ScimUser, error) {
	userID, err := strconv.ParseInt(req.GetId(), 10, 64)
	if err != nil || userID <= 0 {
		return nil, identityV1.ErrorBadRequest("invalid id")
	}

	u, err := s.userRepo.Get(ctx, &identityV1.GetUserRequest{
		QueryBy: &identityV1.GetUserRequest_Id{Id: userID},
	})
	if err != nil || u == nil {
		return nil, identityV1.ErrorNotFound("user not found")
	}
	if !tenantMatch(u, req.GetTenantId()) {
		return nil, identityV1.ErrorNotFound("user not found")
	}

	return s.toScimUserProto(ctx, req.GetTenantId(), u), nil
}

// CreateScimUser 创建 SCIM 用户。
func (s *ScimService) CreateScimUser(ctx context.Context, req *identityV1.CreateScimUserRequest) (*identityV1.ScimUser, error) {
	in := req.GetUser()
	if in == nil || strings.TrimSpace(in.GetUserName()) == "" {
		return nil, identityV1.ErrorBadRequest("userName is required")
	}

	tenantID := req.GetTenantId()

	// 用户名冲突校验（租户内唯一）
	if existing, _ := s.userRepo.Get(ctx, &identityV1.GetUserRequest{
		QueryBy: &identityV1.GetUserRequest_Username{Username: in.GetUserName()},
	}); existing != nil && tenantMatch(existing, tenantID) {
		return nil, identityV1.ErrorConflict("userName already exists")
	}

	status := identityV1.User_DISABLED
	if in.GetActive() {
		status = identityV1.User_NORMAL
	}

	u, err := s.userRepo.Create(ctx, &identityV1.CreateUserRequest{
		Data: &identityV1.User{
			TenantId:    trans.Ptr(tenantID),
			Username:    trans.Ptr(in.GetUserName()),
			Nickname:    trans.Ptr(firstNonEmpty(in.GetDisplayName(), in.GetUserName())),
			Realname:    trans.Ptr(firstNonEmpty(joinName(in.GetFamilyName(), in.GetGivenName()), in.GetDisplayName())),
			Email:       trans.Ptr(in.GetEmail()),
			Mobile:      trans.Ptr(in.GetMobile()),
			Description: trans.Ptr(in.GetTitle()),
			Status:      trans.Ptr(status),
		},
	})
	if err != nil {
		s.log.Errorf("create scim user failed: %s", err.Error())
		return nil, err
	}

	// 写 externalId 映射
	if in.GetExternalId() != "" {
		if err = s.externalIDRepo.Upsert(ctx, tenantID, scimResourceTypeUser, u.GetId(), in.GetExternalId()); err != nil {
			s.log.Errorf("upsert scim external id failed: %s", err.Error())
		}
	}

	return s.toScimUserProto(ctx, tenantID, u), nil
}

// UpdateScimUser 全量替换 SCIM 用户（PUT）。
func (s *ScimService) UpdateScimUser(ctx context.Context, req *identityV1.UpdateScimUserRequest) (*identityV1.ScimUser, error) {
	userID, err := strconv.ParseInt(req.GetId(), 10, 64)
	if err != nil || userID <= 0 {
		return nil, identityV1.ErrorBadRequest("invalid id")
	}

	tenantID := req.GetTenantId()
	existing, err := s.userRepo.Get(ctx, &identityV1.GetUserRequest{
		QueryBy: &identityV1.GetUserRequest_Id{Id: userID},
	})
	if err != nil || existing == nil || !tenantMatch(existing, tenantID) {
		return nil, identityV1.ErrorNotFound("user not found")
	}

	in := req.GetUser()
	if in == nil {
		return nil, identityV1.ErrorBadRequest("user is required")
	}

	status := identityV1.User_DISABLED
	if in.GetActive() {
		status = identityV1.User_NORMAL
	}

	payload := &identityV1.User{
		Id:          trans.Ptr(userID),
		TenantId:    trans.Ptr(tenantID),
		Username:    trans.Ptr(firstNonEmpty(in.GetUserName(), existing.GetUsername())),
		Nickname:    trans.Ptr(firstNonEmpty(in.GetDisplayName(), in.GetUserName(), existing.GetNickname())),
		Realname:    trans.Ptr(firstNonEmpty(joinName(in.GetFamilyName(), in.GetGivenName()), in.GetDisplayName())),
		Email:       trans.Ptr(in.GetEmail()),
		Mobile:      trans.Ptr(in.GetMobile()),
		Description: trans.Ptr(in.GetTitle()),
		Status:      trans.Ptr(status),
	}

	// 用 FieldMask 精确更新，避免把未提供的列清空
	mask := []string{"nickname", "realname", "email", "mobile", "description", "status"}

	if err = s.userRepo.Update(ctx, &identityV1.UpdateUserRequest{
		Id:         userID,
		Data:       payload,
		UpdateMask: &fieldmaskpb.FieldMask{Paths: mask},
	}); err != nil {
		s.log.Errorf("update scim user failed: %s", err.Error())
		return nil, err
	}

	if in.GetExternalId() != "" {
		if err = s.externalIDRepo.Upsert(ctx, tenantID, scimResourceTypeUser, userID, in.GetExternalId()); err != nil {
			s.log.Errorf("upsert scim external id failed: %s", err.Error())
		}
	}

	updated, _ := s.userRepo.Get(ctx, &identityV1.GetUserRequest{
		QueryBy: &identityV1.GetUserRequest_Id{Id: userID},
	})
	if updated == nil {
		updated = payload
	}
	return s.toScimUserProto(ctx, tenantID, updated), nil
}

// DeleteScimUser 删除 SCIM 用户（软删除）。
func (s *ScimService) DeleteScimUser(ctx context.Context, req *identityV1.DeleteScimUserRequest) (*emptypb.Empty, error) {
	userID, err := strconv.ParseInt(req.GetId(), 10, 64)
	if err != nil || userID <= 0 {
		return nil, identityV1.ErrorBadRequest("invalid id")
	}

	existing, err := s.userRepo.Get(ctx, &identityV1.GetUserRequest{
		QueryBy: &identityV1.GetUserRequest_Id{Id: userID},
	})
	if err != nil || existing == nil || !tenantMatch(existing, req.GetTenantId()) {
		return nil, identityV1.ErrorNotFound("user not found")
	}

	if err = s.userRepo.Delete(ctx, &identityV1.DeleteUserRequest{
		QueryBy: &identityV1.DeleteUserRequest_Id{Id: userID},
	}); err != nil {
		return nil, identityV1.ErrorInternalServerError("delete scim user failed")
	}
	_ = s.externalIDRepo.DeleteByResource(ctx, req.GetTenantId(), scimResourceTypeUser, userID)

	return &emptypb.Empty{}, nil
}

// ────────────────────────── Groups ──────────────────────────

// ListScimGroups SCIM 组列表（Group 映射组织单元）。
func (s *ScimService) ListScimGroups(ctx context.Context, req *identityV1.ListScimGroupsRequest) (*identityV1.ListScimGroupsResponse, error) {
	tenantID := req.GetTenantId()
	startIndex := int(req.GetStartIndex())
	if startIndex < 1 {
		startIndex = 1
	}
	count := int(req.GetCount())
	if count <= 0 {
		count = 100
	}

	resp, err := s.orgUnitRepo.List(ctx, buildScimPagingRequest(tenantID, startIndex, count))
	if err != nil {
		return nil, identityV1.ErrorInternalServerError("list org units failed")
	}

	items := make([]*identityV1.ScimGroup, 0, len(resp.GetItems()))
	for _, ou := range resp.GetItems() {
		items = append(items, s.toScimGroupProto(ctx, tenantID, ou))
	}

	return &identityV1.ListScimGroupsResponse{
		Items:      items,
		Total:      int32(resp.GetTotal()),
		StartIndex: int32(startIndex),
	}, nil
}

// GetScimGroup 按组织单元 ID 取 SCIM 组。
func (s *ScimService) GetScimGroup(ctx context.Context, req *identityV1.GetScimGroupRequest) (*identityV1.ScimGroup, error) {
	groupID, err := strconv.ParseInt(req.GetId(), 10, 64)
	if err != nil || groupID <= 0 {
		return nil, identityV1.ErrorBadRequest("invalid id")
	}

	ou, err := s.orgUnitRepo.Get(ctx, &identityV1.GetOrgUnitRequest{
		QueryBy: &identityV1.GetOrgUnitRequest_Id{Id: groupID},
	})
	if err != nil || ou == nil || !orgUnitTenantMatch(ou, req.GetTenantId()) {
		return nil, identityV1.ErrorNotFound("group not found")
	}

	return s.toScimGroupProto(ctx, req.GetTenantId(), ou), nil
}

// CreateScimGroup 创建 SCIM 组（组织单元）。
func (s *ScimService) CreateScimGroup(ctx context.Context, req *identityV1.CreateScimGroupRequest) (*identityV1.ScimGroup, error) {
	in := req.GetGroup()
	if in == nil || strings.TrimSpace(in.GetDisplayName()) == "" {
		return nil, identityV1.ErrorBadRequest("displayName is required")
	}

	tenantID := req.GetTenantId()

	if err := s.orgUnitRepo.Create(ctx, &identityV1.CreateOrgUnitRequest{
		Data: &identityV1.OrgUnit{
			TenantId: trans.Ptr(tenantID),
			Name:     trans.Ptr(in.GetDisplayName()),
			Type:     trans.Ptr(identityV1.OrgUnit_DEPARTMENT),
		},
	}); err != nil {
		s.log.Errorf("create scim group failed: %s", err.Error())
		return nil, err
	}

	// 重新查回（Create 不回传 ID）
	ou := s.findOrgUnitByName(ctx, tenantID, in.GetDisplayName())
	if ou == nil {
		return nil, identityV1.ErrorInternalServerError("create scim group failed")
	}

	if in.GetExternalId() != "" {
		if err := s.externalIDRepo.Upsert(ctx, tenantID, scimResourceTypeGroup, ou.GetId(), in.GetExternalId()); err != nil {
			s.log.Errorf("upsert scim group external id failed: %s", err.Error())
		}
	}

	if len(in.GetMemberIds()) > 0 {
		s.syncGroupMembers(ctx, ou.GetId(), in.GetMemberIds())
	}

	return s.toScimGroupProto(ctx, tenantID, ou), nil
}

// UpdateScimGroup 更新 SCIM 组（全量替换）。
func (s *ScimService) UpdateScimGroup(ctx context.Context, req *identityV1.UpdateScimGroupRequest) (*identityV1.ScimGroup, error) {
	groupID, err := strconv.ParseInt(req.GetId(), 10, 64)
	if err != nil || groupID <= 0 {
		return nil, identityV1.ErrorBadRequest("invalid id")
	}

	tenantID := req.GetTenantId()
	existing, err := s.orgUnitRepo.Get(ctx, &identityV1.GetOrgUnitRequest{
		QueryBy: &identityV1.GetOrgUnitRequest_Id{Id: groupID},
	})
	if err != nil || existing == nil || !orgUnitTenantMatch(existing, tenantID) {
		return nil, identityV1.ErrorNotFound("group not found")
	}

	in := req.GetGroup()
	if in == nil {
		return nil, identityV1.ErrorBadRequest("group is required")
	}

	if err = s.orgUnitRepo.Update(ctx, &identityV1.UpdateOrgUnitRequest{
		Id: groupID,
		Data: &identityV1.OrgUnit{
			Id:   trans.Ptr(groupID),
			Name: trans.Ptr(firstNonEmpty(in.GetDisplayName(), existing.GetName())),
		},
	}); err != nil {
		s.log.Errorf("update scim group failed: %s", err.Error())
		return nil, err
	}

	if in.GetExternalId() != "" {
		_ = s.externalIDRepo.Upsert(ctx, tenantID, scimResourceTypeGroup, groupID, in.GetExternalId())
	}

	// 全量替换成员（SCIM PUT 语义）
	s.syncGroupMembers(ctx, groupID, in.GetMemberIds())

	updated, _ := s.orgUnitRepo.Get(ctx, &identityV1.GetOrgUnitRequest{
		QueryBy: &identityV1.GetOrgUnitRequest_Id{Id: groupID},
	})
	if updated == nil {
		updated = existing
	}
	return s.toScimGroupProto(ctx, tenantID, updated), nil
}

// DeleteScimGroup 删除 SCIM 组。
func (s *ScimService) DeleteScimGroup(ctx context.Context, req *identityV1.DeleteScimGroupRequest) (*emptypb.Empty, error) {
	groupID, err := strconv.ParseInt(req.GetId(), 10, 64)
	if err != nil || groupID <= 0 {
		return nil, identityV1.ErrorBadRequest("invalid id")
	}

	existing, err := s.orgUnitRepo.Get(ctx, &identityV1.GetOrgUnitRequest{
		QueryBy: &identityV1.GetOrgUnitRequest_Id{Id: groupID},
	})
	if err != nil || existing == nil || !orgUnitTenantMatch(existing, req.GetTenantId()) {
		return nil, identityV1.ErrorNotFound("group not found")
	}

	if err = s.orgUnitRepo.Delete(ctx, &identityV1.DeleteOrgUnitRequest{
		QueryBy: &identityV1.DeleteOrgUnitRequest_Id{Id: groupID},
	}); err != nil {
		return nil, identityV1.ErrorInternalServerError("delete scim group failed")
	}
	_ = s.externalIDRepo.DeleteByResource(ctx, req.GetTenantId(), scimResourceTypeGroup, groupID)

	return &emptypb.Empty{}, nil
}

// orgUnitTenantMatch 校验组织单元是否归属目标租户（防 SCIM Group 跨租户越权读写/删除）。
func orgUnitTenantMatch(ou *identityV1.OrgUnit, tenantID int64) bool {
	if ou == nil {
		return false
	}
	return ou.GetTenantId() == tenantID
}

// ────────────────────────── 内部工具 ──────────────────────────

func (s *ScimService) toScimUserProto(ctx context.Context, tenantID int64, u *identityV1.User) *identityV1.ScimUser {
	if u == nil {
		return nil
	}
	externalID, _ := s.externalIDRepo.GetExternalIDByResource(ctx, tenantID, scimResourceTypeUser, u.GetId())

	return &identityV1.ScimUser{
		Id:          strconv.FormatInt(u.GetId(), 10),
		ExternalId:  externalID,
		UserName:    u.GetUsername(),
		DisplayName: firstNonEmpty(u.GetNickname(), u.GetRealname()),
		Email:       u.GetEmail(),
		Mobile:      u.GetMobile(),
		Title:       u.GetDescription(),
		Active:      u.GetStatus() == identityV1.User_NORMAL,
		CreatedAt:   u.GetCreatedAt(),
		UpdatedAt:   u.GetUpdatedAt(),
	}
}

func (s *ScimService) toScimGroupProto(ctx context.Context, tenantID int64, ou *identityV1.OrgUnit) *identityV1.ScimGroup {
	if ou == nil {
		return nil
	}
	externalID, _ := s.externalIDRepo.GetExternalIDByResource(ctx, tenantID, scimResourceTypeGroup, ou.GetId())

	memberIDs := make([]string, 0)
	if s.userOrgUnitRepo != nil {
		if ids, err := s.userOrgUnitRepo.ListUserIDs(ctx, ou.GetId(), false); err == nil {
			for _, id := range ids {
				memberIDs = append(memberIDs, strconv.FormatInt(id, 10))
			}
		}
	}

	return &identityV1.ScimGroup{
		Id:          strconv.FormatInt(ou.GetId(), 10),
		ExternalId:  externalID,
		DisplayName: ou.GetName(),
		MemberIds:   memberIDs,
		CreatedAt:   ou.GetCreatedAt(),
		UpdatedAt:   ou.GetUpdatedAt(),
	}
}

// syncGroupMembers 把 SCIM Group 的 memberIds 全量同步到 sys_user_org_units。
func (s *ScimService) syncGroupMembers(ctx context.Context, groupID int64, memberIDs []string) {
	if s.userOrgUnitRepo == nil {
		return
	}

	tx, err := s.userOrgUnitRepo.Tx(ctx)
	if err != nil {
		s.log.Errorf("begin tx for scim group members failed: %s", err.Error())
		return
	}

	// 清掉旧的成员关系
	if err = s.userOrgUnitRepo.CleanRelationsByOrgUnitID(ctx, tx, groupID); err != nil {
		s.log.Errorf("clean scim group members failed: %s", err.Error())
		_ = tx.Rollback()
		return
	}

	for _, raw := range memberIDs {
		uid, perr := strconv.ParseInt(raw, 10, 64)
		if perr != nil || uid <= 0 {
			continue
		}
		if perr = s.userOrgUnitRepo.AssignUserOrgUnit(ctx, tx, &identityV1.UserOrgUnit{
			UserId:    trans.Ptr(uid),
			OrgUnitId: trans.Ptr(groupID),
		}); perr != nil {
			s.log.Errorf("assign scim group member failed: %s", perr.Error())
			_ = tx.Rollback()
			return
		}
	}

	if err = tx.Commit(); err != nil {
		s.log.Errorf("commit scim group members failed: %s", err.Error())
	}
}

// findOrgUnitByName 按名称查组织单元（Create 不回传 ID 的兜底）。
func (s *ScimService) findOrgUnitByName(ctx context.Context, tenantID int64, name string) *identityV1.OrgUnit {
	resp, err := s.orgUnitRepo.List(ctx, buildScimPagingRequest(tenantID, 1, 200))
	if err != nil {
		return nil
	}
	for _, ou := range resp.GetItems() {
		if ou.GetName() == name {
			return ou
		}
	}
	return nil
}

// tenantMatch 校验用户是否属于该租户（tenantID 为 0 时视为不校验）。
func tenantMatch(u *identityV1.User, tenantID int64) bool {
	if tenantID == 0 {
		return true
	}
	return u.GetTenantId() == tenantID
}

// firstNonEmpty 返回第一个非空字符串。
func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// joinName 拼接姓+名。
func joinName(family, given string) string {
	f := strings.TrimSpace(family)
	g := strings.TrimSpace(given)
	if f == "" && g == "" {
		return ""
	}
	if f == "" {
		return g
	}
	if g == "" {
		return f
	}
	return f + g
}

// buildScimPagingRequest 构造分页请求（SCIM 的 startIndex 从 1 开始）。
func buildScimPagingRequest(tenantID int64, startIndex, count int) *paginationV1.PagingRequest {
	page := uint64((startIndex - 1) / count)
	size := uint32(count)
	return &paginationV1.PagingRequest{
		Offset: &page,
		Limit:  &size,
	}
}

// SCIM 资源类型常量（与 data 包保持一致）
const (
	scimResourceTypeUser  = "user"
	scimResourceTypeGroup = "group"
)

// 确保 constants 被使用（保留以对齐项目习惯）
var _ = constants.FederationUserRoleCode

// toScimTokenProto 令牌视图转 proto。
func toScimTokenProto(t *data.ScimToken) *identityV1.ScimToken {
	if t == nil {
		return nil
	}
	out := &identityV1.ScimToken{
		Id:          t.ID,
		TenantId:    t.TenantID,
		Name:        t.Name,
		TokenPrefix: t.TokenPrefix,
		Enabled:     t.Enabled,
	}
	if t.LastUsedAt != nil {
		out.LastUsedAt = timestamppb.New(*t.LastUsedAt)
	}
	if t.ExpiresAt != nil {
		out.ExpiresAt = timestamppb.New(*t.ExpiresAt)
	}
	if t.CreatedAt != nil {
		out.CreatedAt = timestamppb.New(*t.CreatedAt)
	}
	return out
}
