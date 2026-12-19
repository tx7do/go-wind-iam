// Package authcfg 提供「从 bootstrap 自定义配置读取 AuthenticatorOption」的
// 统一入口，供 core / admin 两个进程的装配代码与 service 层读取
// configs/authenticator.yaml 中的各项配置（加密密钥、OIDC、Cookie、联邦、通知…）。
//
// 约定：配置一律优先从 yaml 的 authenticator 段读取；环境变量只作兜底，
// 不再作为主配置来源。
package authcfg

import (
	"github.com/tx7do/kratos-bootstrap/bootstrap"

	authenticationV1 "go-wind-iam/api/gen/go/authentication/service/v1"
)

// CustomConfigKey bootstrap 自定义配置键名（与 app.go 的 RegisterCustomConfig 一致）。
const CustomConfigKey = "Authenticator"

// FromContext 返回当前进程的 AuthenticatorOption。
// 未注册或类型不符时返回空配置（各 GetXxx() 均安全返回零值）。
func FromContext(ctx *bootstrap.Context) *authenticationV1.AuthenticatorOption {
	if ctx == nil {
		return nil
	}
	rawCfg, ok := ctx.GetCustomConfig(CustomConfigKey)
	if !ok || rawCfg == nil {
		return nil
	}
	wrapper, ok := rawCfg.(*authenticationV1.AuthenticatorOptionWrapper)
	if !ok || wrapper == nil {
		return nil
	}
	return wrapper.GetAuthenticator()
}
