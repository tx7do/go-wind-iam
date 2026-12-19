package service

import (
	"testing"

	"github.com/stretchr/testify/require"

	authenticationV1 "go-wind-iam/api/gen/go/authentication/service/v1"
)

// TestSendRegisterCode_Validation 参数校验路径（nil/空邮箱 → 400,不触下游）。
func TestSendRegisterCode_Validation(t *testing.T) {
	svc := &AuthenticationService{} // verificationCodeCache 为 nil:合法参数才会触达下游,校验路径安全

	_, err := svc.SendRegisterCode(t.Context(), nil)
	requireBadRequest(t, err)

	_, err = svc.SendRegisterCode(t.Context(), &authenticationV1.SendVerificationCodeRequest{})
	requireBadRequest(t, err)

	_, err = svc.SendRegisterCode(t.Context(), &authenticationV1.SendVerificationCodeRequest{Email: "  "})
	requireBadRequest(t, err)
}

// TestSendPasswordResetCode_Validation 同上。
func TestSendPasswordResetCode_Validation(t *testing.T) {
	svc := &AuthenticationService{}

	_, err := svc.SendPasswordResetCode(t.Context(), nil)
	requireBadRequest(t, err)

	_, err = svc.SendPasswordResetCode(t.Context(), &authenticationV1.SendVerificationCodeRequest{})
	requireBadRequest(t, err)
}

// TestRegisterByCode_Validation 注册校验路径:邮箱/验证码/密码必填。
func TestRegisterByCode_Validation(t *testing.T) {
	svc := &AuthenticationService{}

	_, err := svc.RegisterByCode(t.Context(), nil)
	requireBadRequest(t, err)

	_, err = svc.RegisterByCode(t.Context(), &authenticationV1.RegisterByCodeRequest{})
	requireBadRequest(t, err)

	_, err = svc.RegisterByCode(t.Context(), &authenticationV1.RegisterByCodeRequest{
		Email: "a@x.com",
	})
	requireBadRequest(t, err, "缺验证码")
}

// TestResetPasswordByCode_Validation 找回校验路径:三要素必填。
func TestResetPasswordByCode_Validation(t *testing.T) {
	svc := &AuthenticationService{}

	_, err := svc.ResetPasswordByCode(t.Context(), nil)
	requireBadRequest(t, err)

	_, err = svc.ResetPasswordByCode(t.Context(), &authenticationV1.ResetPasswordByCodeRequest{})
	requireBadRequest(t, err)
}

func requireBadRequest(t *testing.T, err error, msgAndArgs ...interface{}) {
	t.Helper()
	require.Error(t, err)
	require.Contains(t, err.Error(), "400")
	if len(msgAndArgs) > 0 {
		t.Log(msgAndArgs...)
	}
}
