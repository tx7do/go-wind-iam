package risk

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestConfigStore_LoadAndSave(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "authenticator.yaml")
	initial := "authenticator:\n  admin:\n    method: HS256\n  risk:\n    enabled: true\n    threshold_mfa: 50\n"
	require.NoError(t, os.WriteFile(path, []byte(initial), 0o644))

	store := NewConfigStore(path)

	p, err := store.Load()
	require.NoError(t, err)
	require.True(t, p.Enabled)
	require.Equal(t, 50, p.ThresholdMFA)

	// 保存后其它配置项仍在
	in := ScoringPolicy{
		Enabled: true, ThresholdMFA: 30, ThresholdDeny: 70,
		FailWeight: 5, FailCap: 2, DistinctIPWeight: 10,
		NewDeviceWeight: 20, NewIPWeight: 5,
	}
	require.NoError(t, store.Save(in))

	got, err := store.Load()
	require.NoError(t, err)
	require.Equal(t, in, got)

	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Contains(t, string(raw), "HS256")
	require.Contains(t, string(raw), "threshold_deny: 70")
}

func TestConfigStore_MissingFile(t *testing.T) {
	store := NewConfigStore(filepath.Join(t.TempDir(), "nope.yaml"))

	p, err := store.Load()
	require.NoError(t, err)
	require.False(t, p.Enabled)

	require.NoError(t, store.Save(ScoringPolicy{Enabled: true, ThresholdMFA: 40, ThresholdDeny: 80}))
	p, err = store.Load()
	require.NoError(t, err)
	require.True(t, p.Enabled)
}

func TestConfigManager_UpdateApplies(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "authenticator.yaml")
	require.NoError(t, os.WriteFile(path, []byte("authenticator:\n  admin:\n    method: HS256\n"), 0o644))

	store := NewConfigStore(path)
	var applied []ScoringPolicy
	mgr := NewConfigManager(ScoringPolicy{}, store, func(p ScoringPolicy) {
		applied = append(applied, p)
	})

	p := ScoringPolicy{Enabled: true, ThresholdMFA: 30, ThresholdDeny: 70}
	require.NoError(t, mgr.Update(p))
	require.Equal(t, p, mgr.Get())
	require.Len(t, applied, 1)
	require.Equal(t, p, applied[0])

	// 落盘可读回
	fromFile, err := store.Load()
	require.NoError(t, err)
	require.Equal(t, p, fromFile)

	// 非法策略被拒
	require.Error(t, mgr.Update(ScoringPolicy{ThresholdMFA: 90, ThresholdDeny: 50}))
	require.Error(t, mgr.Update(ScoringPolicy{FailWeight: -1}))
	require.Equal(t, p, mgr.Get())
}

func TestValidatePolicy(t *testing.T) {
	require.NoError(t, ValidatePolicy(ScoringPolicy{}))
	require.NoError(t, ValidatePolicy(ScoringPolicy{ThresholdMFA: 40, ThresholdDeny: 80}))
	require.Error(t, ValidatePolicy(ScoringPolicy{ThresholdMFA: 90, ThresholdDeny: 80}))
	require.Error(t, ValidatePolicy(ScoringPolicy{FailCap: -1}))
}

// TestReloadScoringPolicy 热更新当前评分型评估器。
func TestReloadScoringPolicy(t *testing.T) {
	t.Cleanup(func() { SetEvaluator(nil) })

	SetEvaluator(NewScoringEvaluator(ScoringPolicy{Enabled: true, ThresholdMFA: 100, ThresholdDeny: 200}, nil))

	// 策略 1：两次失败不得升级
	ctx := WithSignals(context.Background(), Signals{FailedAttempts: 2})
	d, err := Evaluate(ctx, Attempt{})
	require.NoError(t, err)
	require.Equal(t, LevelLow, d.Level)

	// 热更新为更严格的策略：单次失败即要求 MFA
	require.True(t, ReloadScoringPolicy(ScoringPolicy{Enabled: true, ThresholdMFA: 10, ThresholdDeny: 100}))
	d, err = Evaluate(ctx, Attempt{})
	require.NoError(t, err)
	require.Equal(t, LevelMedium, d.Level)
	require.True(t, d.RequireMFA)

	// 非评分型评估器：不生效
	SetEvaluator(AllowAllEvaluator{})
	require.False(t, ReloadScoringPolicy(ScoringPolicy{Enabled: true}))
}

// TestConfigStore_TenantOverridesAndObserveOnly 观察模式与租户例外读写回环。
func TestConfigStore_TenantOverridesAndObserveOnly(t *testing.T) {
	path := filepath.Join(t.TempDir(), "authenticator.yaml")
	initial := "authenticator:\n  risk:\n    enabled: true\n    threshold_mfa: 50\n"
	require.NoError(t, os.WriteFile(path, []byte(initial), 0o644))
	store := NewConfigStore(path)

	policy := DefaultScoringPolicy()
	policy.ObserveOnly = true
	off := false
	policy.TenantOverrides = map[string]TenantRiskOverride{
		"1": {Enabled: &off},
		"2": {ObserveOnly: &policy.ObserveOnly},
	}
	require.NoError(t, ValidatePolicy(policy))
	require.NoError(t, store.Save(policy))

	got, err := store.Load()
	require.NoError(t, err)
	require.True(t, got.ObserveOnly)
	require.Len(t, got.TenantOverrides, 2)
	require.NotNil(t, got.TenantOverrides["1"].Enabled)
	require.False(t, *got.TenantOverrides["1"].Enabled)
	require.True(t, got.EffectiveFor(2).ObserveOnly)
	require.False(t, got.EffectiveFor(1).Enabled)
}
