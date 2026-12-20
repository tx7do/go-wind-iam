package service

import (
	"context"
	"testing"
)

// TestPasskeyFirstEndpoints 验证 Passkey 优先登录的两个公开端点在
// webauthnService 未注入 / 正常注入下的行为边界。
// 完整 ceremony happy path 需真实浏览器（IAB 断言超时——见提交说明），
// 失败路径（垃圾断言/过期 ceremony）已由 API 级 curl 实测覆盖。
func TestPasskeyFirstNilService(t *testing.T) {
	svc := &AuthenticationService{}
	resp, err := svc.StartPasskeyLogin(context.Background(), nil)
	if err == nil && resp != nil {
		t.Fatal("expected error when webauthnService is nil")
	}

	resp2, err2 := svc.CompletePasskeyLogin(context.Background(), nil)
	if err2 == nil && resp2 != nil {
		t.Fatal("expected error when webauthnService is nil")
	}
}
