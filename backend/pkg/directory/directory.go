// Package directory 是外部身份源同步的接缝(seam)。
//
// 开源社区版用户与组织为手动维护(内置 Manual 源);企业版构建
// (go-wind-iam-enterprise 私有仓库)在进程装配时注入具体 Connector 实现
// (LDAP/Active Directory、飞书、钉钉、企业微信等),按 Okta profile sourcing
// 语义:用户记录在 IAM,字段权威源可由外部系统主控。
//
// 约定:连接器以小写名称注册("ldap"/"feishu"/"dingtalk"/"wecom");
// 同步引擎(任务调度/增量水位/冲突策略)在开源侧,本包只定义"拉取快照"的
// 数据契约,不感知任何具体远端系统,避免企业特性反向牵引开源代码。
package directory

import (
	"context"
	"sort"
	"sync"
	"time"
)

// RemoteUser 远端身份源中的一条用户快照。
type RemoteUser struct {
	// ExternalID 远端系统内的稳定唯一标识(LDAP entryUUID / 飞书 open_id 等)。
	ExternalID  string
	Username    string
	DisplayName string
	Email       string
	Mobile      string
	// Disabled 远端已停用(离职/禁用);同步引擎据此执行停用/回收会话。
	Disabled bool
	// OrgUnitExternalIDs 用户归属的组织(部门)外部 ID 列表。
	OrgUnitExternalIDs []string
}

// RemoteOrgUnit 远端身份源中的一条组织(部门)快照。
type RemoteOrgUnit struct {
	ExternalID string
	// ParentExternalID 父级组织外部 ID(根为空串)。
	ParentExternalID string
	Name             string
	Code             string
}

// Snapshot 一次拉取得到的远端全量快照。
type Snapshot struct {
	Users    []RemoteUser
	OrgUnits []RemoteOrgUnit
}

// Connector 外部身份源连接器。实现必须保证并发安全。
type Connector interface {
	// Name 连接器名称(小写,如 "ldap"),全局唯一。
	Name() string
	// Pull 拉取远端快照。since 为上次成功同步水位(首次同步为零值,返回全量);
	// 实现可忽略 since 返回全量,但必须保证快照内部自洽。
	Pull(ctx context.Context, since time.Time) (Snapshot, error)
}

var (
	mu         sync.RWMutex
	connectors = map[string]Connector{}
)

// SetConnector 注册/替换一个身份源连接器;传 nil 按 Name 注销。
// 企业版入口进程在启动装配时调用。
func SetConnector(c Connector) {
	mu.Lock()
	defer mu.Unlock()
	if c == nil || c.Name() == "" {
		return
	}
	connectors[c.Name()] = c
}

// GetConnector 按名称取连接器;社区构建恒返回 nil(仅手动维护)。
func GetConnector(name string) Connector {
	mu.RLock()
	defer mu.RUnlock()
	return connectors[name]
}

// Register 显式注册一个连接器实例（等价 SetConnector；连接器自带 Name()）。
// 开源构建在进程启动时注册内置的 LDAP 连接器，企业版可追加自有连接器。
func Register(c Connector) { SetConnector(c) }

// Registered 报告指定名称的连接器是否已注册。
func Registered(name string) bool { return GetConnector(name) != nil }

// Names 返回已注册连接器名清单,已排序保证稳定输出。
func Names() []string {
	mu.RLock()
	defer mu.RUnlock()
	names := make([]string, 0, len(connectors))
	for name := range connectors {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}
