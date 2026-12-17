// Package branding 是租户登录页白标化的接缝(seam)。
//
// 开源社区版登录页仅呈现租户表自带的名称与 Logo(逻辑多租户共用域名);
// 企业版构建(go-wind-iam-enterprise 私有仓库)在进程装配时通过 SetProvider
// 注入真实实现(独立域名级多租户、自定义主题/品牌资源)。
//
// 约定:登录前按租户编号解析品牌(未认证态调用,实现只允许返回展示类字段);
// 本包不感知主题资源存储与域名路由细节,避免企业特性反向牵引开源代码。
package branding

import (
	"context"
	"sync"
)

// Theme 租户登录页品牌。字段均为展示类,不得携带任何敏感配置。
type Theme struct {
	// DisplayName 登录页展示名(空 = 回退租户名称)。
	DisplayName string
	// LogoURL Logo 地址(空 = 回退租户表 logo_url)。
	LogoURL string
	// PrimaryColor 主色(空 = 使用默认主题)。
	PrimaryColor string
	// LoginDomain 企业版独立登录域名(空 = 共用部署域名)。
	LoginDomain string
}

// Provider 品牌解析器。实现必须保证并发安全。
type Provider interface {
	// Resolve 按租户编号解析品牌;租户不存在时返回零值 Theme 与 nil error
	// (由调用方回退默认主题),不要用 error 表达"未找到"以外的失败。
	Resolve(ctx context.Context, tenantCode string) (Theme, error)
}

// NoopProvider 社区构建的默认实现:恒返回空主题(全部回退租户自带字段)。
type NoopProvider struct{}

func (NoopProvider) Resolve(context.Context, string) (Theme, error) {
	return Theme{}, nil
}

var (
	mu      sync.RWMutex
	current Provider = NoopProvider{}
)

// SetProvider 注入品牌解析器;企业版入口进程在启动装配时调用一次。
// 传 nil 重置回社区默认。
func SetProvider(p Provider) {
	mu.Lock()
	defer mu.Unlock()
	if p == nil {
		current = NoopProvider{}
		return
	}
	current = p
}

// Current 返回当前品牌解析器。
func Current() Provider {
	mu.RLock()
	defer mu.RUnlock()
	return current
}

// Resolve 快捷解析。
func Resolve(ctx context.Context, tenantCode string) (Theme, error) {
	return Current().Resolve(ctx, tenantCode)
}

// IsConfigured 是否已装配真实解析器(企业构建)。
func IsConfigured() bool {
	_, isNoop := Current().(NoopProvider)
	return !isNoop
}
