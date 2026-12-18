package service

import (
	"context"

	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/timestamppb"

	adminV1 "go-wind-iam/api/gen/go/admin/service/v1"
	identityV1 "go-wind-iam/api/gen/go/identity/service/v1"
)

// ────────────────────────── 出向推送（Outbound Provisioning） ──────────────────────────

// CreateProvisionTarget 创建出向推送目标。
func (s *ScimService) CreateProvisionTarget(ctx context.Context, req *adminV1.CreateProvisionTargetRequest) (*adminV1.ProvisionTarget, error) {
	resp, err := s.scimClient.CreateProvisionTarget(ctx, &identityV1.CreateProvisionTargetRequest{
		TenantId:  tenantIDFromOperator(ctx),
		Name:      req.GetName(),
		BaseUrl:   req.GetBaseUrl(),
		Token:     req.GetToken(),
		Enabled:   req.GetEnabled(),
		OrgUnitId: req.GetOrgUnitId(),
	})
	if err != nil {
		return nil, err
	}
	return toAdminProvisionTarget(resp), nil
}

// ListProvisionTargets 列出出向推送目标。
func (s *ScimService) ListProvisionTargets(ctx context.Context, _ *emptypb.Empty) (*adminV1.ListProvisionTargetsResponse, error) {
	resp, err := s.scimClient.ListProvisionTargets(ctx, &identityV1.ListProvisionTargetsRequest{
		TenantId: tenantIDFromOperator(ctx),
	})
	if err != nil {
		return nil, err
	}
	items := make([]*adminV1.ProvisionTarget, 0, len(resp.GetItems()))
	for _, it := range resp.GetItems() {
		items = append(items, toAdminProvisionTarget(it))
	}
	return &adminV1.ListProvisionTargetsResponse{Items: items}, nil
}

// DeleteProvisionTarget 删除出向推送目标。
func (s *ScimService) DeleteProvisionTarget(ctx context.Context, req *adminV1.DeleteProvisionTargetRequest) (*emptypb.Empty, error) {
	return s.scimClient.DeleteProvisionTarget(ctx, &identityV1.DeleteProvisionTargetRequest{
		TenantId: tenantIDFromOperator(ctx),
		Id:       req.GetId(),
	})
}

// SetProvisionTargetEnabled 启用/禁用出向推送目标。
func (s *ScimService) SetProvisionTargetEnabled(ctx context.Context, req *adminV1.SetProvisionTargetEnabledRequest) (*emptypb.Empty, error) {
	return s.scimClient.SetProvisionTargetEnabled(ctx, &identityV1.SetProvisionTargetEnabledRequest{
		TenantId: tenantIDFromOperator(ctx),
		Id:       req.GetId(),
		Enabled:  req.GetEnabled(),
	})
}

// PushUserToTargets 立即推送某个用户。
func (s *ScimService) PushUserToTargets(ctx context.Context, req *adminV1.PushUserToTargetsRequest) (*adminV1.PushProvisionResponse, error) {
	resp, err := s.scimClient.PushUserToTargets(ctx, &identityV1.PushUserToTargetsRequest{
		TenantId:  tenantIDFromOperator(ctx),
		UserId:    req.GetUserId(),
		TargetIds: req.GetTargetIds(),
	})
	if err != nil {
		return nil, err
	}
	return toAdminPushResp(resp), nil
}

// PushGroupToTargets 立即推送某个组（组织单元）。
func (s *ScimService) PushGroupToTargets(ctx context.Context, req *adminV1.PushGroupToTargetsRequest) (*adminV1.PushProvisionResponse, error) {
	resp, err := s.scimClient.PushGroupToTargets(ctx, &identityV1.PushGroupToTargetsRequest{
		TenantId:  tenantIDFromOperator(ctx),
		OrgUnitId: req.GetOrgUnitId(),
		TargetIds: req.GetTargetIds(),
	})
	if err != nil {
		return nil, err
	}
	return toAdminPushResp(resp), nil
}

// PushAllToTarget 全量对账推送。
func (s *ScimService) PushAllToTarget(ctx context.Context, req *adminV1.PushAllToTargetRequest) (*adminV1.PushProvisionResponse, error) {
	resp, err := s.scimClient.PushAllToTarget(ctx, &identityV1.PushAllToTargetRequest{
		TenantId: tenantIDFromOperator(ctx),
		TargetId: req.GetId(),
	})
	if err != nil {
		return nil, err
	}
	return toAdminPushResp(resp), nil
}

func toAdminProvisionTarget(t *identityV1.ProvisionTarget) *adminV1.ProvisionTarget {
	if t == nil {
		return nil
	}
	out := &adminV1.ProvisionTarget{
		Id:        t.GetId(),
		Name:      t.GetName(),
		BaseUrl:   t.GetBaseUrl(),
		Enabled:   t.GetEnabled(),
		LastError: t.GetLastError(),
		OrgUnitId: t.GetOrgUnitId(),
	}
	if t.GetLastSyncedAt() != nil {
		out.LastSyncedAt = timestamppb.New(t.GetLastSyncedAt().AsTime())
	}
	if t.GetCreatedAt() != nil {
		out.CreatedAt = timestamppb.New(t.GetCreatedAt().AsTime())
	}
	return out
}

func toAdminPushResp(r *identityV1.PushProvisionResponse) *adminV1.PushProvisionResponse {
	if r == nil {
		return &adminV1.PushProvisionResponse{}
	}
	return &adminV1.PushProvisionResponse{
		Pushed: r.GetPushed(),
		Failed: r.GetFailed(),
		Errors: r.GetErrors(),
	}
}
