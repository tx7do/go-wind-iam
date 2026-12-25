package service

import (
	"context"
	"strconv"
	"time"

	"github.com/tx7do/go-utils/trans"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/timestamppb"

	identityV1 "go-wind-iam/api/gen/go/identity/service/v1"
	"go-wind-iam/app/core/service/internal/data"
	"go-wind-iam/pkg/scim"
)

// ────────────────────────── 出向推送（Outbound Provisioning） ──────────────────────────

// CreateProvisionTarget 创建 SCIM 出向推送目标。
func (s *ScimService) CreateProvisionTarget(ctx context.Context, req *identityV1.CreateProvisionTargetRequest) (*identityV1.ProvisionTarget, error) {
	if s.provisionTargetRepo == nil {
		return nil, identityV1.ErrorInternalServerError("provision target repo not configured")
	}
	if req.GetName() == "" || req.GetBaseUrl() == "" {
		return nil, identityV1.ErrorBadRequest("name and base_url are required")
	}

	created, err := s.provisionTargetRepo.Create(ctx, &data.ScimProvisionTarget{
		TenantID:  req.GetTenantId(),
		Name:      req.GetName(),
		BaseURL:   req.GetBaseUrl(),
		Token:     req.GetToken(),
		Enabled:   req.GetEnabled(),
		OrgUnitID: req.GetOrgUnitId(),
	})
	if err != nil {
		return nil, identityV1.ErrorInternalServerError("create provision target failed")
	}
	return toProvisionTargetProto(created), nil
}

// ListProvisionTargets 列出推送目标。
func (s *ScimService) ListProvisionTargets(ctx context.Context, req *identityV1.ListProvisionTargetsRequest) (*identityV1.ListProvisionTargetsResponse, error) {
	if s.provisionTargetRepo == nil {
		return &identityV1.ListProvisionTargetsResponse{}, nil
	}
	rows, err := s.provisionTargetRepo.List(ctx, req.GetTenantId())
	if err != nil {
		return nil, identityV1.ErrorInternalServerError("list provision targets failed")
	}
	out := make([]*identityV1.ProvisionTarget, 0, len(rows))
	for _, row := range rows {
		out = append(out, toProvisionTargetProto(row))
	}
	return &identityV1.ListProvisionTargetsResponse{Items: out}, nil
}

// DeleteProvisionTarget 删除推送目标。
func (s *ScimService) DeleteProvisionTarget(ctx context.Context, req *identityV1.DeleteProvisionTargetRequest) (*emptypb.Empty, error) {
	if s.provisionTargetRepo == nil {
		return &emptypb.Empty{}, nil
	}
	if err := s.provisionTargetRepo.Delete(ctx, req.GetTenantId(), req.GetId()); err != nil {
		return nil, identityV1.ErrorInternalServerError("delete provision target failed")
	}
	return &emptypb.Empty{}, nil
}

// SetProvisionTargetEnabled 启用/禁用推送目标。
func (s *ScimService) SetProvisionTargetEnabled(ctx context.Context, req *identityV1.SetProvisionTargetEnabledRequest) (*emptypb.Empty, error) {
	if s.provisionTargetRepo == nil {
		return &emptypb.Empty{}, nil
	}
	t, err := s.provisionTargetRepo.Get(ctx, req.GetTenantId(), req.GetId())
	if err != nil {
		return nil, identityV1.ErrorInternalServerError("get provision target failed")
	}
	if t == nil {
		return nil, identityV1.ErrorNotFound("provision target not found")
	}
	t.Enabled = req.GetEnabled()
	if err := s.provisionTargetRepo.Update(ctx, t); err != nil {
		return nil, identityV1.ErrorInternalServerError("update provision target failed")
	}
	return &emptypb.Empty{}, nil
}

// PushUserToTargets 把某个用户推给指定目标（为空则推给全部启用的目标）。
func (s *ScimService) PushUserToTargets(ctx context.Context, req *identityV1.PushUserToTargetsRequest) (*identityV1.PushProvisionResponse, error) {
	if s.provisionTargetRepo == nil {
		return &identityV1.PushProvisionResponse{}, nil
	}
	u, err := s.userRepo.Get(ctx, &identityV1.GetUserRequest{
		QueryBy: &identityV1.GetUserRequest_Id{Id: req.GetUserId()},
	})
	if err != nil || u == nil || !tenantMatch(u, req.GetTenantId()) {
		return nil, identityV1.ErrorNotFound("user not found")
	}

	targets, err := s.resolveTargets(ctx, req.GetTenantId(), req.GetTargetIds())
	if err != nil {
		return nil, identityV1.ErrorInternalServerError("list provision targets failed")
	}

	scimUser := s.toScimUserProto(ctx, req.GetTenantId(), u)
	resp := &identityV1.PushProvisionResponse{}
	for _, t := range targets {
		if err := pushUserToTarget(ctx, t, scimUser); err != nil {
			resp.Failed++
			resp.Errors = append(resp.Errors, t.Name+": "+err.Error())
			s.provisionTargetRepo.MarkSynced(ctx, t.ID, err.Error())
		} else {
			resp.Pushed++
			s.provisionTargetRepo.MarkSynced(ctx, t.ID, "")
		}
	}
	return resp, nil
}

// PushGroupToTargets 把某个组织单元（SCIM Group）推给指定目标。
func (s *ScimService) PushGroupToTargets(ctx context.Context, req *identityV1.PushGroupToTargetsRequest) (*identityV1.PushProvisionResponse, error) {
	if s.provisionTargetRepo == nil {
		return &identityV1.PushProvisionResponse{}, nil
	}
	ou, err := s.orgUnitRepo.Get(ctx, &identityV1.GetOrgUnitRequest{
		QueryBy: &identityV1.GetOrgUnitRequest_Id{Id: req.GetOrgUnitId()},
	})
	if err != nil || ou == nil || !orgUnitTenantMatch(ou, req.GetTenantId()) {
		return nil, identityV1.ErrorNotFound("org unit not found")
	}

	targets, err := s.resolveTargets(ctx, req.GetTenantId(), req.GetTargetIds())
	if err != nil {
		return nil, identityV1.ErrorInternalServerError("list provision targets failed")
	}

	group := s.toScimGroupProto(ctx, req.GetTenantId(), ou)
	resp := &identityV1.PushProvisionResponse{}
	for _, t := range targets {
		if err := pushGroupToTarget(ctx, t, group); err != nil {
			resp.Failed++
			resp.Errors = append(resp.Errors, t.Name+": "+err.Error())
			s.provisionTargetRepo.MarkSynced(ctx, t.ID, err.Error())
		} else {
			resp.Pushed++
			s.provisionTargetRepo.MarkSynced(ctx, t.ID, "")
		}
	}
	return resp, nil
}

// PushAllToTarget 全量对账推送：把租户下全部用户与组织单元推给目标。
func (s *ScimService) PushAllToTarget(ctx context.Context, req *identityV1.PushAllToTargetRequest) (*identityV1.PushProvisionResponse, error) {
	if s.provisionTargetRepo == nil {
		return &identityV1.PushProvisionResponse{}, nil
	}
	t, err := s.provisionTargetRepo.Get(ctx, req.GetTenantId(), req.GetTargetId())
	if err != nil || t == nil {
		return nil, identityV1.ErrorNotFound("provision target not found")
	}

	resp := &identityV1.PushProvisionResponse{}

	// 组织单元
	ouResp, err := s.orgUnitRepo.List(ctx, buildScimPagingRequest(req.GetTenantId(), 1, 500))
	if err == nil {
		for _, ou := range ouResp.GetItems() {
			group := s.toScimGroupProto(ctx, req.GetTenantId(), ou)
			if err := pushGroupToTarget(ctx, t, group); err != nil {
				resp.Failed++
				resp.Errors = append(resp.Errors, "group "+ou.GetName()+": "+err.Error())
				continue
			}
			resp.Pushed++
		}
	}

	// 用户
	userResp, err := s.userRepo.List(ctx, buildScimPagingRequest(req.GetTenantId(), 1, 500))
	if err == nil {
		for _, u := range userResp.GetItems() {
			scimUser := s.toScimUserProto(ctx, req.GetTenantId(), u)
			if err := pushUserToTarget(ctx, t, scimUser); err != nil {
				resp.Failed++
				resp.Errors = append(resp.Errors, "user "+u.GetUsername()+": "+err.Error())
				continue
			}
			resp.Pushed++
		}
	}

	if resp.Failed > 0 {
		s.provisionTargetRepo.MarkSynced(ctx, t.ID, resp.Errors[0])
	} else {
		s.provisionTargetRepo.MarkSynced(ctx, t.ID, "")
	}
	return resp, nil
}

// ────────────────────────── 内部工具 ──────────────────────────

// resolveTargets 按 targetIDs 取目标；为空则取全部启用的目标。
func (s *ScimService) resolveTargets(ctx context.Context, tenantID int64, ids []int64) ([]*data.ScimProvisionTarget, error) {
	if len(ids) == 0 {
		return s.provisionTargetRepo.ListEnabled(ctx, tenantID)
	}
	out := make([]*data.ScimProvisionTarget, 0, len(ids))
	for _, id := range ids {
		t, err := s.provisionTargetRepo.Get(ctx, tenantID, id)
		if err != nil {
			return nil, err
		}
		if t != nil && t.Enabled {
			out = append(out, t)
		}
	}
	return out, nil
}

// pushUserToTarget 把 SCIM User 推到下游（按 userName 对账：存在则 PUT，否则 POST）。
func pushUserToTarget(ctx context.Context, t *data.ScimProvisionTarget, u *identityV1.ScimUser) error {
	cli := scim.NewClient(t.BaseURL, t.Token, 15*time.Second)
	remote := toRemoteUser(u)

	existing, err := cli.FindUserByUserName(ctx, remote.UserName)
	if err != nil {
		return err
	}
	if existing != nil {
		_, err = cli.UpdateUser(ctx, existing.ID, remote)
		return err
	}
	_, err = cli.CreateUser(ctx, remote)
	return err
}

// pushGroupToTarget 把 SCIM Group 推到下游（按 displayName 对账）。
func pushGroupToTarget(ctx context.Context, t *data.ScimProvisionTarget, g *identityV1.ScimGroup) error {
	cli := scim.NewClient(t.BaseURL, t.Token, 15*time.Second)
	remote := toRemoteGroup(g)

	existing, err := cli.FindGroupByDisplayName(ctx, remote.DisplayName)
	if err != nil {
		return err
	}
	if existing != nil {
		_, err = cli.UpdateGroup(ctx, existing.ID, remote)
		return err
	}
	_, err = cli.CreateGroup(ctx, remote)
	return err
}

func toRemoteUser(u *identityV1.ScimUser) *scim.User {
	ru := &scim.User{
		ExternalID:  u.GetExternalId(),
		UserName:    u.GetUserName(),
		DisplayName: u.GetDisplayName(),
		Active:      trans.Ptr(u.GetActive()),
	}
	if u.GetEmail() != "" {
		ru.Emails = []scim.Email{{Value: u.GetEmail(), Primary: true, Type: "work"}}
	}
	if u.GetMobile() != "" {
		ru.PhoneNumbers = []scim.PhoneNumber{{Value: u.GetMobile(), Primary: true, Type: "mobile"}}
	}
	ru.Name = &scim.Name{
		Formatted: u.GetDisplayName(),
	}
	return ru
}

func toRemoteGroup(g *identityV1.ScimGroup) *scim.Group {
	rg := &scim.Group{
		ExternalID:  g.GetExternalId(),
		DisplayName: g.GetDisplayName(),
	}
	for _, mid := range g.GetMemberIds() {
		if n, err := strconv.ParseInt(mid, 10, 64); err == nil && n > 0 {
			rg.Members = append(rg.Members, scim.GroupMember{Value: mid})
		}
	}
	return rg
}

func toProvisionTargetProto(t *data.ScimProvisionTarget) *identityV1.ProvisionTarget {
	if t == nil {
		return nil
	}
	out := &identityV1.ProvisionTarget{
		Id:        t.ID,
		TenantId:  t.TenantID,
		Name:      t.Name,
		BaseUrl:   t.BaseURL,
		Enabled:   t.Enabled,
		LastError: t.LastError,
		OrgUnitId: t.OrgUnitID,
	}
	if t.LastSyncedAt != nil {
		out.LastSyncedAt = timestamppb.New(*t.LastSyncedAt)
	}
	if t.CreatedAt != nil {
		out.CreatedAt = timestamppb.New(*t.CreatedAt)
	}
	return out
}
