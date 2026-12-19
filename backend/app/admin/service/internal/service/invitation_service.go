package service

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/go-kratos/kratos/v2/log"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/tx7do/go-utils/trans"

	"github.com/tx7do/kratos-bootstrap/bootstrap"

	adminV1 "go-wind-iam/api/gen/go/admin/service/v1"
	authenticationV1 "go-wind-iam/api/gen/go/authentication/service/v1"
	identityV1 "go-wind-iam/api/gen/go/identity/service/v1"
	"go-wind-iam/app/admin/service/internal/data"
	"go-wind-iam/pkg/middleware/auth"
)

// 成员邀请（P17）：
//
//	CreateInvitation → 写 InvitationCache（Redis，7 天 TTL）+ 发邀请邮件（core AuthenticationService.SendInvitationMail）
//	GetInvitation    → 公开查看邀请事实（邀请落地页展示「谁邀请你加入哪个租户」）
//	AcceptInvitation → 公开接受邀请：校验令牌 → 建号（复用 UserService.Create）→ 分配角色/组织 → 消费令牌
//	RevokeInvitation → 删除令牌
//
// 邀请令牌是随机的 URL 安全字符串，不承载敏感信息；邮箱是受邀人身份的唯一约束（防链接转发）。
type InvitationService struct {
	adminV1.InvitationServiceHTTPServer

	log *log.Helper

	invitationCache *data.InvitationCache

	userServiceClient           identityV1.UserServiceClient
	tenantServiceClient         identityV1.TenantServiceClient
	authenticationServiceClient authenticationV1.AuthenticationServiceClient
}

func NewInvitationService(
	ctx *bootstrap.Context,
	invitationCache *data.InvitationCache,
	userServiceClient identityV1.UserServiceClient,
	tenantServiceClient identityV1.TenantServiceClient,
	authenticationServiceClient authenticationV1.AuthenticationServiceClient,
) *InvitationService {
	return &InvitationService{
		log:                         ctx.NewLoggerHelper("invitation/service/admin-service"),
		invitationCache:             invitationCache,
		userServiceClient:           userServiceClient,
		tenantServiceClient:         tenantServiceClient,
		authenticationServiceClient: authenticationServiceClient,
	}
}

// CreateInvitation 创建邀请并发送邀请邮件。
func (s *InvitationService) CreateInvitation(ctx context.Context, req *identityV1.CreateInvitationRequest) (*identityV1.CreateInvitationResponse, error) {
	if req == nil {
		return nil, adminV1.ErrorBadRequest("invalid request")
	}
	email := strings.TrimSpace(req.GetEmail())
	if email == "" {
		return nil, adminV1.ErrorBadRequest("email is required")
	}

	operator, err := auth.FromContext(ctx)
	if err != nil {
		return nil, err
	}

	tenantID := req.GetTenantId()
	if tenantID <= 0 {
		tenantID = operator.GetTenantId()
	}

	inviterName := operator.GetUsername()
	if inviterName == "" {
		inviterName = fmt.Sprintf("#%d", operator.GetUserId())
	}

	inv := &data.Invitation{
		TenantID:      tenantID,
		Email:         email,
		RoleIDs:       req.GetRoleIds(),
		OrgUnitIDs:    req.GetOrgUnitIds(),
		InviterUserID: operator.GetUserId(),
		InviterName:   inviterName,
		ExpiresAt:     time.Now().Add(data.InvitationTTL),
	}
	token, err := s.invitationCache.Issue(ctx, inv)
	if err != nil {
		s.log.Errorf("issue invitation failed: %s", err.Error())
		return nil, adminV1.ErrorInternalServerError("create invitation failed")
	}

	inviteURL := buildInviteURL(req.GetInviteBaseUrl(), token)

	// 发邮件：失败不回滚邀请（邀请链接仍可通过响应返回给管理员手工转发）
	if req.GetSendEmail() {
		if _, err = s.authenticationServiceClient.SendInvitationMail(ctx, &authenticationV1.SendInvitationMailRequest{
			Email:       email,
			InviterName: inviterName,
			InviteUrl:   inviteURL,
		}); err != nil {
			s.log.Warnf("send invitation mail to [%s] failed: %v", email, err)
		}
	}

	return &identityV1.CreateInvitationResponse{
		Token:     token,
		InviteUrl: inviteURL,
		ExpiresAt: timestamppb.New(inv.ExpiresAt),
	}, nil
}

// GetInvitation 查看邀请详情（公开）。
func (s *InvitationService) GetInvitation(ctx context.Context, req *identityV1.GetInvitationRequest) (*identityV1.Invitation, error) {
	if req == nil || req.GetToken() == "" {
		return nil, adminV1.ErrorBadRequest("token is required")
	}
	inv, err := s.invitationCache.Get(ctx, req.GetToken())
	if err != nil {
		return nil, adminV1.ErrorInternalServerError("get invitation failed")
	}
	if inv == nil {
		return nil, adminV1.ErrorNotFound("invitation not found or expired")
	}

	tenantName := ""
	if inv.TenantID > 0 {
		if t, tErr := s.tenantServiceClient.Get(ctx, &identityV1.GetTenantRequest{
			QueryBy: &identityV1.GetTenantRequest_Id{Id: inv.TenantID},
		}); tErr == nil && t != nil {
			tenantName = t.GetName()
		}
	}

	return &identityV1.Invitation{
		Token:       inv.Token,
		TenantId:    inv.TenantID,
		TenantName:  tenantName,
		Email:       inv.Email,
		InviterName: inv.InviterName,
		ExpiresAt:   timestamppb.New(inv.ExpiresAt),
	}, nil
}

// AcceptInvitation 接受邀请（公开）：校验令牌 → 建号 → 消费令牌。
func (s *InvitationService) AcceptInvitation(ctx context.Context, req *identityV1.AcceptInvitationRequest) (*identityV1.AcceptInvitationResponse, error) {
	if req == nil || req.GetToken() == "" {
		return nil, adminV1.ErrorBadRequest("token is required")
	}
	if req.GetPassword() == "" {
		return nil, adminV1.ErrorBadRequest("password is required")
	}

	inv, err := s.invitationCache.Get(ctx, req.GetToken())
	if err != nil {
		return nil, adminV1.ErrorInternalServerError("get invitation failed")
	}
	if inv == nil {
		return nil, adminV1.ErrorNotFound("invitation not found or expired")
	}

	nickname := strings.TrimSpace(req.GetNickname())
	if nickname == "" {
		nickname = strings.SplitN(inv.Email, "@", 2)[0]
	}

	user, err := s.userServiceClient.Create(ctx, &identityV1.CreateUserRequest{
		Data: &identityV1.User{
			TenantId: trans.Ptr(inv.TenantID),
			Username: trans.Ptr(inv.Email),
			Nickname: trans.Ptr(nickname),
			Realname: trans.Ptr(req.GetRealname()),
			Email:    trans.Ptr(inv.Email),
			RoleIds:  inv.RoleIDs,
		},
		Password: trans.Ptr(req.GetPassword()),
	})
	if err != nil {
		s.log.Errorf("create invited user [%s] failed: %v", inv.Email, err)
		return nil, err
	}

	// 消费令牌（失败只记日志：用户已建号，令牌自然过期）
	if _, cErr := s.invitationCache.Consume(ctx, req.GetToken()); cErr != nil {
		s.log.Warnf("consume invitation [%s] failed: %v", req.GetToken(), cErr)
	}

	return &identityV1.AcceptInvitationResponse{
		UserId:   user.GetId(),
		TenantId: inv.TenantID,
	}, nil
}

// RevokeInvitation 撤销邀请。
func (s *InvitationService) RevokeInvitation(ctx context.Context, req *identityV1.RevokeInvitationRequest) (*emptypb.Empty, error) {
	if req == nil || req.GetToken() == "" {
		return nil, adminV1.ErrorBadRequest("token is required")
	}
	if err := s.invitationCache.Revoke(ctx, req.GetToken()); err != nil {
		s.log.Errorf("revoke invitation failed: %s", err.Error())
		return nil, adminV1.ErrorInternalServerError("revoke invitation failed")
	}
	return &emptypb.Empty{}, nil
}

// buildInviteURL 拼出邀请落地页链接。
//
// 未显式给出 base 时退化为站内相对路径 —— 调用方（管理端）可把该路径拼到自己
// 的域名上；生产环境建议在请求里带 invite_base_url（如 https://admin.example.com）。
func buildInviteURL(base, token string) string {
	base = strings.TrimRight(strings.TrimSpace(base), "/")
	if base == "" {
		return "/auth/invite/" + token
	}
	return base + "/auth/invite/" + token
}
