package service

import (
	"context"

	"github.com/tx7do/go-crud/viewer"
	grpcMetadata "google.golang.org/grpc/metadata"

	authenticationV1 "go-wind-iam/api/gen/go/authentication/service/v1"
	identityV1 "go-wind-iam/api/gen/go/identity/service/v1"
	"go-wind-iam/app/core/service/internal/data/ent/privacy"
	"go-wind-iam/pkg/middleware/auth"
)

// ═══════════════ 用户模拟登录（管理员排障；Impersonation） ═══════════════
//
// 管理员以目标用户身份获得会话/令牌，用于复现「只有该用户能看到」的问题。
// 安全边界：
//   - 调用方权限由 OPA 端点策略约束（impersonate 端点默认仅平台管理员可配）；
//   - 模拟会话打 ImpersonatedBy 标记（会话列表可见、退出即清）；
//   - 操作本身落操作审计（端点访问审计自动记录 operator/target/reason）。
//
// 直接构造令牌而不走 loginFlow.finalize——模拟是管理动作，不触发目标用户
// 的风控评分与 MFA 闸门（排障语义）；resolveUserAuthority 仍会校验目标
// 用户的后台访问权限，无权用户得到的令牌无法登入后台。

// ImpersonateUser 管理员模拟目标用户登录（proto 契约端点）。
func (s *AuthenticationService) ImpersonateUser(ctx context.Context, req *authenticationV1.ImpersonateUserRequest) (*authenticationV1.LoginResponse, error) {
	// 只读场景带隐私豁免（读取目标用户行）
	ctx = viewer.WithContext(ctx, viewer.NewNoopContext())
	ctx = privacy.DecisionContext(ctx, privacy.Allow)

	operator, err := auth.FromContext(ctx)
	if err != nil {
		return nil, identityV1.ErrorForbidden("operator context required")
	}
	operatorID := operator.GetUserId()
	targetID := req.GetUserId()

	// ── 守卫 ──
	if targetID <= 0 {
		return nil, identityV1.ErrorBadRequest("user_id is required")
	}
	if targetID == operatorID {
		return nil, identityV1.ErrorBadRequest("cannot impersonate yourself")
	}
	// 默认平台管理员（id=1）只允许同为 id=1 的操作者模拟
	if targetID == 1 && operatorID != 1 {
		return nil, identityV1.ErrorForbidden("default admin cannot be impersonated")
	}

	target, err := s.userRepo.Get(ctx, &identityV1.GetUserRequest{
		QueryBy: &identityV1.GetUserRequest_Id{Id: targetID},
	})
	if err != nil || target == nil {
		return nil, identityV1.ErrorNotFound("target user not found")
	}
	if target.GetStatus() != identityV1.User_NORMAL {
		return nil, identityV1.ErrorForbidden("target user is not active")
	}
	// 租户隔离兜底：非平台操作者禁止跨租户模拟用户
	if operator.GetTenantId() > 0 && operator.GetTenantId() != target.GetTenantId() {
		return nil, identityV1.ErrorForbidden("cannot impersonate user from another tenant")
	}

	// ── 会话（打模拟标记）──
	sid, err := s.oidcService.CreateSession(ctx, target.GetId(), target.GetTenantId(), target.GetUsername(), SessionMeta{
		UserAgent:      clientUserAgentFromContext(ctx),
		IP:             clientIPFromContext(ctx),
		AuthMethod:     "impersonated",
		ImpersonatedBy: operatorID,
	})
	if err != nil {
		return nil, authenticationV1.ErrorInternalServerError("create impersonation session failed")
	}

	// ── 令牌签发（不经 finalize：跳过风控/MFA；resolveUserAuthority 仍校验
	// 目标用户后台访问权，无权目标得到的令牌无法登入后台）──
	clientType := authenticationV1.ClientType_admin
	resp, err := s.issueTokensForUserWithDevice(ctx, target, clientType, nil, nil, "", false, true)
	if err != nil {
		// 签发失败回收刚建的会话，避免留下无主会话
		s.oidcService.DeleteSession(ctx, sid)
		return nil, err
	}

	s.log.Warnf("IMPERSONATION: operator [%d] impersonated user [%d] (session %.12s, reason=%q)",
		operatorID, targetID, sid, req.GetReason())
	return resp, nil
}

var (
	_ = grpcMetadata.FromIncomingContext
	_ = auth.FromContext
)
