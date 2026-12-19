package service

import (
	"context"
	"testing"
	"time"

	"github.com/go-kratos/kratos/v2/log"
	"github.com/stretchr/testify/require"

	"go-wind-iam/pkg/hook"
)

// TestHookEmit_FailOpen 验证：未注入钩子分发器时 emitHook 不 panic；
// 注入后按事件类型派发，且 action 失败不影响调用方。
func TestHookEmit_FailOpen(t *testing.T) {
	svc := &UserService{log: log.NewHelper(log.DefaultLogger)}
	// 未注入：不 panic
	svc.emitHook(context.Background(), hook.EventUserCreated, 1, 2, 3, map[string]any{"username": "alice"})

	var got hook.Event
	registry := hook.NewRegistry()
	require.NoError(t, registry.RegisterFor([]hook.EventType{hook.EventUserCreated}, &hook.ActionFunc{
		ActionName: "capture",
		Fn: func(ctx context.Context, e hook.Event) error {
			got = e
			return nil
		},
	}))
	require.NoError(t, registry.Register(&hook.ActionFunc{
		ActionName: "boom",
		Fn:         func(ctx context.Context, e hook.Event) error { return context.DeadlineExceeded },
	}, nil))

	svc.SetHookHandler(hook.NewHandler(registry, time.Second))
	svc.emitHook(context.Background(), hook.EventUserCreated, 7, 8, 9, map[string]any{"username": "bob"})

	require.Equal(t, hook.EventUserCreated, got.Type)
	require.Equal(t, int64(7), got.TenantID)
	require.Equal(t, int64(8), got.ActorID)
	require.Equal(t, int64(9), got.SubjectID)
	require.Equal(t, "bob", got.Payload["username"])
	require.False(t, got.OccurredAt.IsZero())
}

// TestHookEmit_Authentication 验证认证服务的事件派发（登录成功/失败/登出）。
func TestHookEmit_Authentication(t *testing.T) {
	svc := &AuthenticationService{log: log.NewHelper(log.DefaultLogger)}

	var types []hook.EventType
	registry := hook.NewRegistry()
	require.NoError(t, registry.Register(&hook.ActionFunc{
		ActionName: "capture",
		Fn: func(ctx context.Context, e hook.Event) error {
			types = append(types, e.Type)
			return nil
		},
	}, nil))
	svc.SetHookHandler(hook.NewHandler(registry, time.Second))

	svc.emitHook(context.Background(), hook.EventLoginSucceeded, 1, 2, 2, nil)
	svc.emitHook(context.Background(), hook.EventLoginFailed, 0, 0, 0, nil)
	svc.emitHook(context.Background(), hook.EventLogout, 0, 2, 2, nil)

	require.Equal(t, []hook.EventType{
		hook.EventLoginSucceeded, hook.EventLoginFailed, hook.EventLogout,
	}, types)
}

// TestHookEmit_RoleService 验证角色服务的角色分配/撤销事件。
func TestHookEmit_RoleService(t *testing.T) {
	svc := &RoleService{log: log.NewHelper(log.DefaultLogger)}

	var got []hook.EventType
	registry := hook.NewRegistry()
	require.NoError(t, registry.Register(&hook.ActionFunc{
		ActionName: "capture",
		Fn: func(ctx context.Context, e hook.Event) error {
			got = append(got, e.Type)
			return nil
		},
	}, nil))
	svc.SetHookHandler(hook.NewHandler(registry, time.Second))

	svc.emitHook(context.Background(), hook.EventRoleAssigned, 1, 2, 3, map[string]any{"role_ids": []int64{4}})
	svc.emitHook(context.Background(), hook.EventRoleUnassigned, 1, 2, 3, nil)

	require.Equal(t, []hook.EventType{hook.EventRoleAssigned, hook.EventRoleUnassigned}, got)
}

// TestHookEmit_Elevation 验证 JIT 特权激活的四个事件。
func TestHookEmit_Elevation(t *testing.T) {
	svc := &PrivilegeElevationService{log: log.NewHelper(log.DefaultLogger)}

	var got []hook.EventType
	registry := hook.NewRegistry()
	require.NoError(t, registry.Register(&hook.ActionFunc{
		ActionName: "capture",
		Fn: func(ctx context.Context, e hook.Event) error {
			got = append(got, e.Type)
			return nil
		},
	}, nil))
	svc.SetHookHandler(hook.NewHandler(registry, time.Second))

	svc.emitHook(context.Background(), hook.EventElevationRequested, 1, 2, 3, nil)
	svc.emitHook(context.Background(), hook.EventElevationApproved, 1, 2, 3, nil)
	svc.emitHook(context.Background(), hook.EventElevationRevoked, 1, 2, 3, nil)
	svc.emitHook(context.Background(), hook.EventElevationExpired, 1, 2, 3, nil)

	require.Equal(t, []hook.EventType{
		hook.EventElevationRequested, hook.EventElevationApproved,
		hook.EventElevationRevoked, hook.EventElevationExpired,
	}, got)
}

// TestHookEmit_DynamicGroup 验证动态组重算事件。
func TestHookEmit_DynamicGroup(t *testing.T) {
	svc := &DynamicGroupService{log: log.NewHelper(log.DefaultLogger)}

	var got hook.Event
	registry := hook.NewRegistry()
	require.NoError(t, registry.RegisterFor([]hook.EventType{hook.EventDynamicGroupReconciled}, &hook.ActionFunc{
		ActionName: "capture",
		Fn: func(ctx context.Context, e hook.Event) error {
			got = e
			return nil
		},
	}))
	svc.SetHookHandler(hook.NewHandler(registry, time.Second))

	svc.emitHook(context.Background(), hook.EventDynamicGroupReconciled, 1, 0, 42, map[string]any{
		"group_id": int64(42), "matched": 3, "added": 2, "removed": 1,
	})

	require.Equal(t, hook.EventDynamicGroupReconciled, got.Type)
	require.Equal(t, int64(42), got.SubjectID)
	require.Equal(t, int64(42), got.Payload["group_id"])
}
