package server

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
	"layeh.com/radius"
	"layeh.com/radius/rfc2865"

	"go-wind-iam/pkg/metrics"
)

type captureRadiusWriter struct {
	pkt *radius.Packet
}

func (w *captureRadiusWriter) Write(packet *radius.Packet) error {
	w.pkt = packet
	return nil
}

// TestRadiusServer_Handler 覆盖 Access-Accept / Access-Reject / 空凭据 / 非 Access-Request。
func TestRadiusServer_Handler(t *testing.T) {
	secret := []byte("testing123")
	srv := NewRadiusServer(nil, string(secret), ":0", func(_ context.Context, u, p string) error {
		if u == "alice" && p == "goodpass" {
			return nil
		}
		return errors.New("bad cred")
	})
	h := srv.handler()

	makeReq := func(code radius.Code, user, pass string) *radius.Request {
		pkt := radius.New(code, secret)
		if user != "" {
			_ = rfc2865.UserName_SetString(pkt, user)
		}
		if pass != "" {
			_ = rfc2865.UserPassword_SetString(pkt, pass)
		}
		return &radius.Request{Packet: pkt}
	}

	// 正确凭据 → Accept
	w := &captureRadiusWriter{}
	h.ServeRADIUS(w, makeReq(radius.CodeAccessRequest, " alice ", "goodpass"))
	require.NotNil(t, w.pkt)
	require.Equal(t, radius.CodeAccessAccept, w.pkt.Code)

	// 错误凭据 → Reject
	w = &captureRadiusWriter{}
	h.ServeRADIUS(w, makeReq(radius.CodeAccessRequest, "alice", "wrong"))
	require.NotNil(t, w.pkt)
	require.Equal(t, radius.CodeAccessReject, w.pkt.Code)

	// 空密码 → Reject
	w = &captureRadiusWriter{}
	h.ServeRADIUS(w, makeReq(radius.CodeAccessRequest, "alice", ""))
	require.NotNil(t, w.pkt)
	require.Equal(t, radius.CodeAccessReject, w.pkt.Code)

	// 非 Access-Request → 静默丢弃
	w = &captureRadiusWriter{}
	h.ServeRADIUS(w, makeReq(radius.CodeAccountingRequest, "alice", "goodpass"))
	require.Nil(t, w.pkt)

	rendered := metrics.RenderText()
	require.Contains(t, rendered, `method="radius",result="accept"`)
	require.Contains(t, rendered, `method="radius",result="reject"`)
}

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
