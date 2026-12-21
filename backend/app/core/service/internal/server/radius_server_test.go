package server

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestSanitizeRadiusUser 用户名归一化（RADIUS 属性填充剔除）。
func TestSanitizeRadiusUser(t *testing.T) {
	require.Equal(t, "alice", sanitizeRadiusUser(" alice "))
	require.Equal(t, "", sanitizeRadiusUser("   "))
}

// TestRadiusServer_BootGuards 未配置（nil/缺 listen/secret/verifier）不启动、不报错。
func TestRadiusServer_BootGuards(t *testing.T) {
	var nilSrv *RadiusServer
	require.NoError(t, nilSrv.Start(t.Context()))

	require.NoError(t, NewRadiusServer(nil, "", ":0", nil).Start(t.Context()))
	require.NoError(t, NewRadiusServer(nil, "secret", ":0", nil).Start(t.Context()))

	// verifier 装配 + 立即关闭路径（listen :0 随机端口；Start 阻塞至 ctx 取消）
	srv := NewRadiusServer(nil, "secret", ":0", func(_ context.Context, _, _ string) error { return errors.New("no") })
	require.NotPanics(t, func() {
		// 以取消中的 context 驱动：立即走 Shutdown 分支
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		_ = srv.Start(ctx)
	})
}
