// Package protocol 是认证协议插件的接缝(seam)。
//
// 开源社区版内置 OIDC/OAuth2(见 pkg/oidc 与 core-service 的 protocol 端点);
// 本包不承载 OIDC 本身,只为企业版附加协议(SAML 2.0 / CAS 等)提供注册位。
// 企业版构建(go-wind-iam-enterprise 私有仓库)在进程装配时通过 SetProvider
// 注入具体协议实现;社区编译产物不含任何企业协议代码。
//
// 约定:协议以小写名称注册("saml"/"cas"),登录页按 /capabilities 暴露的
// 协议清单渲染入口;本包不感知具体协议细节,避免企业特性反向牵引开源代码。
package protocol

import (
	"context"
	"sort"
	"sync"
)

// Identity 经协议回调换来的已验证身份。
type Identity struct {
	// Provider 协议名称(与注册名一致,如 "saml")。
	Provider string
	// IdentityType 标识类型(如 "email"/"name_id"/"uid")。
	IdentityType string
	// Identifier 标识值。
	Identifier string
}

// Provider 单个附加认证协议的实现。实现必须保证并发安全。
type Provider interface {
	// Name 协议名称(小写,如 "saml"),全局唯一。
	Name() string
	// AuthorizeURL 生成该协议的登录发起地址。
	// state 由调用方生成并透传,实现必须自行防伪(签名+时效),
	// 回调时原样带回供 Verify 校验。
	AuthorizeURL(ctx context.Context, state string) (redirectURL string, err error)
	// Verify 校验协议回调:验证 state 与断言/票据,返回已验证身份。
	// callbackParams 为回调端点收到的表单/查询参数(如 SAML Response、CAS ticket)。
	Verify(ctx context.Context, state string, callbackParams map[string]string) (Identity, error)
}

var (
	mu        sync.RWMutex
	providers = map[string]Provider{}
)

// SetProvider 注册/替换一个协议实现;传 nil 按 Name 注销。
// 企业版入口进程在启动装配时调用。
func SetProvider(p Provider) {
	mu.Lock()
	defer mu.Unlock()
	if p == nil || p.Name() == "" {
		return
	}
	providers[p.Name()] = p
}

// GetProvider 按名称取协议实现;社区构建恒返回 nil(未注册即"不可用")。
func GetProvider(name string) Provider {
	mu.RLock()
	defer mu.RUnlock()
	return providers[name]
}

// Names 返回已注册协议名清单(给 /capabilities 用),已排序保证稳定输出。
func Names() []string {
	mu.RLock()
	defer mu.RUnlock()
	names := make([]string, 0, len(providers))
	for name := range providers {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}
