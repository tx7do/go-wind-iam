package authcfg

import (
	"testing"

	"github.com/go-kratos/kratos/v2/log"
	"github.com/stretchr/testify/require"
	conf "github.com/tx7do/kratos-bootstrap/api/gen/go/conf/v1"
	"github.com/tx7do/kratos-bootstrap/bootstrap"

	authenticationV1 "go-wind-iam/api/gen/go/authentication/service/v1"
)

// TestFromContext_Registered 注册了 Authenticator 包装配置后读回生效。
func TestFromContext_Registered(t *testing.T) {
	ctx := bootstrap.NewContextWithParam(nil, nil, &conf.Bootstrap{}, log.DefaultLogger)

	// 未注册：返回 nil
	require.Nil(t, FromContext(ctx))

	// 注册包装配置（Register 只写一次,装载流程在 app.go 完成后这里读回）
	wrapper := &authenticationV1.AuthenticatorOptionWrapper{
		Authenticator: &authenticationV1.AuthenticatorOption{},
	}
	ctx.RegisterCustomConfig(CustomConfigKey, wrapper)
	require.NotNil(t, FromContext(ctx), "注册后应读回配置")
}

// TestFromContext_WrongType 注册了其它类型的自定义配置时安全返回 nil。
func TestFromContext_WrongType(t *testing.T) {
	ctx := bootstrap.NewContextWithParam(nil, nil, &conf.Bootstrap{}, log.DefaultLogger)
	ctx.RegisterCustomConfig(CustomConfigKey, &conf.Bootstrap{})
	require.Nil(t, FromContext(ctx), "类型不符不 panic、返回 nil")
}
