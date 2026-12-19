package authorizer

import "context"

// PermissionData 权限数据
type PermissionData struct {
	Path   string
	Method string
	Domain string
	// Condition ABAC 条件收窄表达式（空 = 无附加条件）。
	Condition string
	// CacheTTL 该条件的结果缓存秒数（0 = 禁缓存;来自策略的 cache_ttl）。
	CacheTTL uint32
}

type PermissionDataArray []PermissionData

// PermissionDataMap 权限数据映射
type PermissionDataMap map[string]PermissionDataArray

// ModelDataMap 模型数据映射
type ModelDataMap map[string][]byte

// Provider 权限数据提供者接口
type Provider interface {
	// ProvideModels 提供模型数据
	ProvideModels(engineName string) ModelDataMap

	// ProvidePolicies 提供策略数据
	ProvidePolicies(ctx context.Context) (PermissionDataMap, error)
}

// ZanzibarTuplesKey 保留键：PermissionDataMap 中以该键挂 ReBAC 关系元组，
// 由 zanzibar 引擎装载路径提取（元组编码在 PermissionData.Path，形如
// `object#relation@user`），不占角色编码空间。
const ZanzibarTuplesKey = "zanzibar-tuples"
