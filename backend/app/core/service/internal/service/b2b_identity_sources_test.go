package service

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// TestIdpFilterAllows 组织身份源过滤纯函数：空/坏 JSON/空名单放行，名单语义按命中。
func TestIdpFilterAllows(t *testing.T) {
	require.True(t, idpFilterAllows("", "github"), "无配置=不过滤")
	require.True(t, idpFilterAllows("not-json", "github"), "坏 JSON fail-open")
	require.True(t, idpFilterAllows("[]", "github"), "空名单=不过滤")
	require.True(t, idpFilterAllows(`["github","wecom"]`, "github"))
	require.True(t, idpFilterAllows(`["GitHub"]`, "github"), "命中不区分大小写")
	require.False(t, idpFilterAllows(`["wecom"]`, "github"), "名单外拒绝")
	require.False(t, idpFilterAllows(`["wecom"]`, ""), "名单模式下空 provider 名同样不在名单内")
}
