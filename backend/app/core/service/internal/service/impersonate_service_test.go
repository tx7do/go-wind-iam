package service

import (
	"context"
	"testing"

	"github.com/go-kratos/kratos/v2/log"
	"github.com/stretchr/testify/require"

	authenticationV1 "go-wind-iam/api/gen/go/authentication/service/v1"
	"go-wind-iam/pkg/middleware/auth"
)

func TestImpersonateUser_Guards(t *testing.T) {
	svc := &AuthenticationService{log: log.NewHelper(log.DefaultLogger)}

	// 无操作者上下文 → 拒绝
	_, err := svc.ImpersonateUser(context.Background(), &authenticationV1.ImpersonateUserRequest{UserId: 2})
	require.Error(t, err)

	op2 := auth.NewContext(context.Background(), &authenticationV1.UserTokenPayload{
		UserId: 2,
	})

	// user_id <= 0 → 参数错误
	_, err = svc.ImpersonateUser(op2, &authenticationV1.ImpersonateUserRequest{UserId: 0})
	require.Error(t, err)

	// 禁止模拟自己
	_, err = svc.ImpersonateUser(op2, &authenticationV1.ImpersonateUserRequest{UserId: 2})
	require.Error(t, err)

	// 默认平台管理员（id=1）禁止被其他管理员模拟
	_, err = svc.ImpersonateUser(op2, &authenticationV1.ImpersonateUserRequest{UserId: 1})
	require.Error(t, err)
}
