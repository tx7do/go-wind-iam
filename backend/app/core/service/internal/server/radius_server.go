package server

import (
	"context"
	"strings"
	"time"

	"github.com/go-kratos/kratos/v2/log"
	"layeh.com/radius"
	"layeh.com/radius/rfc2865"

	"go-wind-iam/pkg/metrics"
)

// ═══════════════════════ RADIUS 服务端（VPN / NAS / 网络设备接入） ═══════════════════════
//
// 只做 Access-Request + PAP（User-Password 属性）→ 本地用户凭据校验 →
// Access-Accept / Access-Reject。老设备只会 RADIUS bind 的存量系统由此接入
// （对位 authentik/ZITADEL 的 RADIUS outpost）。
//
//   - 共享密钥：config（radius.secret）；错误/缺失密钥的包静默丢弃（协议要求）。
//   - 用户名 = 平台登录名（user_credential USERNAME 标识）；认证走与控制台同一
//     凭据仓储（含锁定策略？MVP 不接入锁定——RADIUS 面由网络层隔离 + 失败计数
//     记 metrics，锁定联动后续批）。
//   - 指标：metrics.LoginAttempts{method="radius", result=accept|reject}。
//   - 失败 fail-open 启动：监听失败只记日志不阻断主服务。

// RadiusVerifier 凭据校验接缝（wiring 注入 userCredentialRepo 校验；单测可换桩）。
type RadiusVerifier func(ctx context.Context, username, password string) error

// RadiusServer 轻量 RADIUS 监听器。
type RadiusServer struct {
	log      *log.Helper
	secret   string
	listen   string
	verifier RadiusVerifier
}

func NewRadiusServer(log *log.Helper, secret, listen string, verifier RadiusVerifier) *RadiusServer {
	return &RadiusServer{log: log, secret: secret, listen: listen, verifier: verifier}
}

// Start 阻塞监听（wiring 用 goroutine 拉起；ctx 取消时优雅关闭）。
func (s *RadiusServer) Start(ctx context.Context) error {
	if s == nil || s.listen == "" || s.secret == "" || s.verifier == nil {
		return nil
	}
	ps := &radius.PacketServer{
		Addr:         s.listen,
		SecretSource: radius.StaticSecretSource([]byte(s.secret)),
		Handler:      s.handler(),
	}
	if s.log != nil {
		s.log.Infof("radius server listening on %s (udp)", s.listen)
	}
	errCh := make(chan error, 1)
	go func() { errCh <- ps.ListenAndServe() }()
	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return ps.Shutdown(shutdownCtx)
	}
}

func (s *RadiusServer) handler() radius.Handler {
	return radius.HandlerFunc(func(w radius.ResponseWriter, r *radius.Request) {
		// 只处理 Access-Request；其余码静默丢弃
		if r.Code != radius.CodeAccessRequest {
			return
		}
		username := sanitizeRadiusUser(rfc2865.UserName_GetString(r.Packet))
		password := rfc2865.UserPassword_GetString(r.Packet)
		if username == "" || password == "" {
			_ = w.Write(r.Response(radius.CodeAccessReject))
			metrics.LoginAttempts.Inc("radius", "reject")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()

		code := radius.CodeAccessAccept
		result := "accept"
		if verr := s.verifier(ctx, username, password); verr != nil {
			code = radius.CodeAccessReject
			result = "reject"
			if s.log != nil {
				s.log.Warnf("radius auth reject: user=%s from=%s err=%v", username, r.RemoteAddr, verr)
			}
		}
		_ = w.Write(r.Response(code))
		metrics.LoginAttempts.Inc("radius", result)
	})
}

// sanitizeRadiusUser 用户名归一化（去前后空白；RADIUS 属性常带填充）。
func sanitizeRadiusUser(u string) string {
	return strings.TrimSpace(u)
}
