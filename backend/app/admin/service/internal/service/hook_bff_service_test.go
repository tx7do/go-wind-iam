package service

import (
	"context"
	"testing"

	"github.com/go-kratos/kratos/v2/log"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/emptypb"

	adminV1 "go-wind-iam/api/gen/go/admin/service/v1"
	"go-wind-iam/pkg/hook"
	"go-wind-iam/pkg/risk"
	"go-wind-iam/pkg/task"
)

// ── HookService ──

func newHookServiceForTest() *HookService {
	source := &HookSource{
		Metrics: func() hook.Metrics { return hook.Metrics{Actions: 2, Dispatched: 10, Succeeded: 8, Failed: 2} },
		Actions: func() []string { return []string{"a1", "a2"} },
		Stats: func() []hook.ActionStats {
			return []hook.ActionStats{{Action: "a1", Succeeded: 8, Failed: 2, LastError: "boom"}}
		},
		History: func(limit int) []hook.DeliveryRecord { return nil },
		Enabled: func() bool { return true },
		Configs: func() []hook.HookConfig {
			return []hook.HookConfig{{Name: "a1", URL: "http://x", TimeoutMS: 3000}}
		},
		CreateConfig: func(hook.HookConfig) error { return nil },
		UpdateConfig: func(string, hook.HookConfig) error { return nil },
		DeleteConfig: func(string) error { return nil },
		SetEnabled:   func(bool) {},
	}
	svc := &HookService{hooks: source, log: log.NewHelper(log.DefaultLogger)}
	return svc
}

// TestHookService_Overview 总览与统计的契约字段映射。
func TestHookService_Overview(t *testing.T) {
	svc := newHookServiceForTest()

	ov, err := svc.List(context.Background(), &emptypb.Empty{})
	require.NoError(t, err)
	require.True(t, ov.GetEnabled())
	require.EqualValues(t, 10, ov.GetDispatched())
	require.EqualValues(t, 8, ov.GetSucceeded())
	require.EqualValues(t, 2, ov.GetFailed())
	require.Equal(t, []string{"a1", "a2"}, ov.GetActions())
	require.EqualValues(t, 1, ov.GetConfigCount())
	require.True(t, ov.GetConfigEditable())

	stats, err := svc.Stats(context.Background(), &emptypb.Empty{})
	require.NoError(t, err)
	require.Len(t, stats.GetItems(), 1)
	require.Equal(t, "a1", stats.GetItems()[0].GetAction())
	require.Equal(t, "boom", stats.GetItems()[0].GetLastError())
}

// TestHookService_Configs_ReadOnly 只读实例（未注入写回调）写操作报错。
func TestHookService_Configs_ReadOnly(t *testing.T) {
	svc := &HookService{hooks: &HookSource{Configs: func() []hook.HookConfig { return nil }}, log: log.NewHelper(log.DefaultLogger)}

	_, err := svc.CreateConfig(context.Background(), &adminV1.CreateHookConfigRequest{
		Config: &adminV1.HookConfig{Name: "x", Url: "http://x"},
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "HOOK_READONLY")

	_, err = svc.Toggle(context.Background(), &adminV1.ToggleHooksRequest{Enabled: false})
	require.Error(t, err)
}

// TestHookService_Configs_CRUD 可写实例的配置增删改与全局开关。
func TestHookService_Configs_CRUD(t *testing.T) {
	svc := newHookServiceForTest()

	_, err := svc.CreateConfig(context.Background(), &adminV1.CreateHookConfigRequest{
		Config: &adminV1.HookConfig{Name: "a3", Url: "http://y", TimeoutMs: 1000},
	})
	require.NoError(t, err)

	_, err = svc.UpdateConfig(context.Background(), &adminV1.UpdateHookConfigRequest{
		Name:   "a3",
		Config: &adminV1.HookConfig{Name: "a3", Url: "http://z"},
	})
	require.NoError(t, err)

	_, err = svc.DeleteConfig(context.Background(), &adminV1.DeleteHookConfigRequest{Name: "a3"})
	require.NoError(t, err)

	_, err = svc.Toggle(context.Background(), &adminV1.ToggleHooksRequest{Enabled: false})
	require.NoError(t, err)

	_, err = svc.UpdateConfig(context.Background(), &adminV1.UpdateHookConfigRequest{Config: &adminV1.HookConfig{}})
	require.Error(t, err, "缺动作名应报参数错误")
}

// TestHookService_Deliveries 持久化派发记录透传与 nil 接缝安全。
func TestHookService_Deliveries(t *testing.T) {
	svc := newHookServiceForTest()
	seen := ""
	svc.hooks.Deliveries = func(_ context.Context, eventType string, page, pageSize int32) (int64, []*adminV1.HookDeliveryItem, error) {
		seen = eventType
		return 1, []*adminV1.HookDeliveryItem{{Id: 1, EventType: "user.created", Action: "a1", Success: true}}, nil
	}

	resp, err := svc.ListDeliveries(context.Background(), &adminV1.ListHookDeliveriesRequest{
		EventType: "user.created", Page: 2, PageSize: 50,
	})
	require.NoError(t, err)
	require.EqualValues(t, 1, resp.GetTotal())
	require.Len(t, resp.GetItems(), 1)
	require.Equal(t, "user.created", seen)

	// nil 接缝返回空列表
	empty := &HookService{log: log.NewHelper(log.DefaultLogger)}
	resp, err = empty.ListDeliveries(context.Background(), &adminV1.ListHookDeliveriesRequest{})
	require.NoError(t, err)
	require.Empty(t, resp.GetItems())
}

// ── RiskPolicyService ──

// TestRiskPolicyService_GetUpdate 策略读写回环（含观察模式与租户例外）。
func TestRiskPolicyService_GetUpdate(t *testing.T) {
	var saved risk.ScoringPolicy
	svc := &RiskPolicyService{
		log: log.NewHelper(log.DefaultLogger),
		source: &RiskPolicySource{
			Get: func() risk.ScoringPolicy { return saved },
			Update: func(p risk.ScoringPolicy) error {
				saved = p
				return nil
			},
		},
	}

	observeOnly := true
	enabled := false
	policy := &adminV1.RiskPolicy{
		Enabled:       true,
		ThresholdMfa:  40,
		ThresholdDeny: 80,
		ObserveOnly:   true,
		TenantOverrides: map[string]*adminV1.RiskTenantOverride{
			"1": {Enabled: &enabled, ObserveOnly: &observeOnly},
		},
	}
	resp, err := svc.Update(context.Background(), &adminV1.UpdateRiskPolicyRequest{Policy: policy})
	require.NoError(t, err)
	require.True(t, resp.GetPolicy().GetObserveOnly())
	require.True(t, resp.GetEditable())

	require.Equal(t, 40, saved.ThresholdMFA)
	require.NotNil(t, saved.TenantOverrides["1"].Enabled)
	require.False(t, *saved.TenantOverrides["1"].Enabled)
	require.True(t, *saved.TenantOverrides["1"].ObserveOnly)

	// 只读实例
	ro := &RiskPolicyService{log: log.NewHelper(log.DefaultLogger), source: &RiskPolicySource{}}
	_, err = ro.Update(context.Background(), &adminV1.UpdateRiskPolicyRequest{Policy: policy})
	require.Error(t, err)
	require.Contains(t, err.Error(), "RISK_READONLY")
}

// ── PeriodicTaskService ──

// TestPeriodicTaskService_ListSetEnabled 清单与停起（只动目标任务）。
func TestPeriodicTaskService_ListSetEnabled(t *testing.T) {
	var saved task.PeriodicConfig
	svc := &PeriodicTaskService{
		log: log.NewHelper(log.DefaultLogger),
		source: &PeriodicTaskSource{
			Load: func() (task.PeriodicConfig, error) { return task.DefaultPeriodicConfig(), nil },
			Save: func(c task.PeriodicConfig) error { saved = c; return nil },
		},
	}

	resp, err := svc.List(context.Background(), &emptypb.Empty{})
	require.NoError(t, err)
	require.Len(t, resp.GetItems(), len(task.PeriodicTaskDefs))
	require.True(t, resp.GetEditable())
	for _, it := range resp.GetItems() {
		require.False(t, it.GetCronEditable(), "cron 是注册期读死的,恒只读")
	}

	resp, err = svc.SetEnabled(context.Background(), &adminV1.SetPeriodicTaskEnabledRequest{
		Name: "directory_sync", Enabled: false,
	})
	require.NoError(t, err)
	require.False(t, saved.DirectorySyncEnabled)
	require.True(t, saved.DynamicGroupEnabled, "只动目标任务")

	// 未知任务 → 404
	_, err = svc.SetEnabled(context.Background(), &adminV1.SetPeriodicTaskEnabledRequest{
		Name: "no_such", Enabled: false,
	})
	require.Error(t, err)

	// 只读实例
	ro := &PeriodicTaskService{log: log.NewHelper(log.DefaultLogger), source: &PeriodicTaskSource{}}
	_, err = ro.SetEnabled(context.Background(), &adminV1.SetPeriodicTaskEnabledRequest{Name: "directory_sync"})
	require.Error(t, err)
	require.Contains(t, err.Error(), "PERIODIC_READONLY")
}
