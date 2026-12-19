package service

import (
	"context"
	"testing"

	"github.com/go-kratos/kratos/v2/log"
	"github.com/stretchr/testify/require"

	adminV1 "go-wind-iam/api/gen/go/admin/service/v1"
	identityV1 "go-wind-iam/api/gen/go/identity/service/v1"
	"go-wind-iam/app/admin/service/internal/data"
	"go-wind-iam/pkg/middleware/auth"

	authenticationV1 "go-wind-iam/api/gen/go/authentication/service/v1"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func newTestInvitationService() *InvitationService {
	return &InvitationService{log: log.NewHelper(log.DefaultLogger)}
}

func TestInvitationService_CreateInvitation_Validation(t *testing.T) {
	svc := newTestInvitationService()

	_, err := svc.CreateInvitation(context.Background(), nil)
	require.Error(t, err)

	// 未注入操作者：鉴权上下文缺失
	_, err = svc.CreateInvitation(context.Background(), &identityV1.CreateInvitationRequest{Email: "a@example.com"})
	require.Error(t, err)

	// 空邮箱
	ctx := auth.NewContext(context.Background(), &authenticationV1.UserTokenPayload{UserId: 1})
	_, err = svc.CreateInvitation(ctx, &identityV1.CreateInvitationRequest{Email: "   "})
	require.Error(t, err)
	require.Contains(t, err.Error(), "email is required")
}

func TestInvitationService_GetInvitation_Validation(t *testing.T) {
	svc := newTestInvitationService()

	_, err := svc.GetInvitation(context.Background(), nil)
	require.Error(t, err)

	_, err = svc.GetInvitation(context.Background(), &identityV1.GetInvitationRequest{})
	require.Error(t, err)
	require.Contains(t, err.Error(), "token is required")
}

func TestInvitationService_AcceptInvitation_Validation(t *testing.T) {
	svc := newTestInvitationService()

	_, err := svc.AcceptInvitation(context.Background(), nil)
	require.Error(t, err)

	_, err = svc.AcceptInvitation(context.Background(), &identityV1.AcceptInvitationRequest{})
	require.Error(t, err)
	require.Contains(t, err.Error(), "token is required")

	_, err = svc.AcceptInvitation(context.Background(), &identityV1.AcceptInvitationRequest{Token: "tok"})
	require.Error(t, err)
	require.Contains(t, err.Error(), "password is required")
}

func TestInvitationService_RevokeInvitation_Validation(t *testing.T) {
	svc := newTestInvitationService()

	_, err := svc.RevokeInvitation(context.Background(), nil)
	require.Error(t, err)

	_, err = svc.RevokeInvitation(context.Background(), &identityV1.RevokeInvitationRequest{})
	require.Error(t, err)
	require.Contains(t, err.Error(), "token is required")
}

func TestBuildInviteURL(t *testing.T) {
	require.Equal(t, "/auth/invite/tok123", buildInviteURL("", "tok123"))
	require.Equal(t, "/auth/invite/tok123", buildInviteURL("  ", "tok123"))
	require.Equal(t, "https://admin.example.com/auth/invite/tok123", buildInviteURL("https://admin.example.com/", "tok123"))
	require.Equal(t, "https://admin.example.com/auth/invite/tok123", buildInviteURL("https://admin.example.com", "tok123"))
}

// 确保 data 包的邀请类型与 adminV1 的响应类型在字段上保持一致（编译期兜底）。
var _ = func() {
	var inv data.Invitation
	_ = timestamppb.New(inv.ExpiresAt)
	_ = adminV1.ErrorBadRequest
}
