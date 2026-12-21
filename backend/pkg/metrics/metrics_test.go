package metrics

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestCounterVec_IncAndRender 计数器累加、label 补齐、渲染格式与幂等注册。
func TestCounterVec_IncAndRender(t *testing.T) {
	ResetRegistry()
	c := NewCounterVec("test_attempts_total", "Test attempts.", "method", "result")
	c.Inc("password", "success")
	c.Inc("password", "success")
	c.Inc("password", "failed")
	c.Inc("sso") // label 不足：以空串补齐

	out := RenderText()
	require.Contains(t, out, "# HELP test_attempts_total Test attempts.")
	require.Contains(t, out, "# TYPE test_attempts_total counter")
	require.Contains(t, out, `test_attempts_total{method="password",result="success"} 2`)
	require.Contains(t, out, `test_attempts_total{method="password",result="failed"} 1`)
	require.Contains(t, out, `test_attempts_total{method="sso",result=""} 1`)

	// 按名幂等：重复注册不产生重复输出
	NewCounterVec("test_attempts_total", "Test attempts.", "method", "result")
	require.Equal(t, 1, strings.Count(RenderText(), "# TYPE test_attempts_total counter"))

	// nil / n<=0 安全
	var nilC *CounterVec
	nilC.Inc("x")
	c.Add(0, "x")
	c.Add(-5, "x")
}

// TestHistogram_ObserveAndRender 直方图：桶累计、le 排序、+Inf/sum/count 输出。
func TestHistogram_ObserveAndRender(t *testing.T) {
	ResetRegistry()
	h := NewHistogram("test_duration_seconds", "Test duration.", .1, .5, 1)

	h.Observe(.05) // ≤0.1 桶
	h.Observe(.4)  // ≤0.5 桶
	h.Observe(2)   // 仅 +Inf

	out := RenderText()
	require.Contains(t, out, `test_duration_seconds_bucket{le="0.1"} 1`)
	require.Contains(t, out, `test_duration_seconds_bucket{le="0.5"} 2`)
	require.Contains(t, out, `test_duration_seconds_bucket{le="1"} 2`)
	require.Contains(t, out, `test_duration_seconds_bucket{le="+Inf"} 3`)
	require.Contains(t, out, "test_duration_seconds_sum 2.45")
	require.Contains(t, out, "test_duration_seconds_count 3")

	// 空桶回退默认桶
	ResetRegistry()
	h2 := NewHistogram("test_default", "Default buckets.")
	require.NotEmpty(t, h2.buckets)
	h2.Observe(.001)
	require.Contains(t, RenderText(), `test_default_bucket{le="0.005"} 1`)
}

// TestNilSafety 全部公开方法 nil 接收器安全（指标旁路，绝不 panic）。
func TestNilSafety(t *testing.T) {
	var c *CounterVec
	c.Inc("x")
	c.Add(1, "x")
	var h *Histogram
	h.Observe(1)
	TimeIt(nil, func() {})
	require.NotPanics(t, func() { TimeIt(h, func() {}) })
}

// TestTimeIt TimeIt 记录耗时且不影响 fn 执行。
func TestTimeIt(t *testing.T) {
	ResetRegistry()
	h := NewHistogram("test_timedit", "Timed.")
	ran := false
	TimeIt(h, func() { ran = true })
	require.True(t, ran)
	require.Contains(t, RenderText(), "test_timedit_count 1")
}
