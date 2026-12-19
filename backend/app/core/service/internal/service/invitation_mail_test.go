package service

import (
	"context"
	"testing"

	"github.com/go-kratos/kratos/v2/log"
	"github.com/stretchr/testify/require"

	authenticationV1 "go-wind-iam/api/gen/go/authentication/service/v1"
)

func newTestAuthServiceForInvitation() *AuthenticationService {
	return &AuthenticationService{log: log.NewHelper(log.DefaultLogger)}
}

func TestAuthenticationService_SendInvitationMail_Validation(t *testing.T) {
	svc := newTestAuthServiceForInvitation()
	ctx := context.Background()

	// 邮箱必填
	_, err := svc.SendInvitationMail(ctx, &authenticationV1.SendInvitationMailRequest{InviteUrl: "https://x/invite/t"})
	require.Error(t, err)
	require.Contains(t, err.Error(), "email is required")

	// 邀请链接必填
	_, err = svc.SendInvitationMail(ctx, &authenticationV1.SendInvitationMailRequest{Email: "a@example.com"})
	require.Error(t, err)
	require.Contains(t, err.Error(), "invite_url is required")
}
