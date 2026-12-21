// Package metrics 轻量进程内指标（不引 prometheus 客户端库）：
// counter / histogram 两种收集器 + 全局注册表，/metrics 端点直接渲染
// Prometheus 文本格式（health_http.go 拼接 RenderText() 输出）。
//
// 设计约定：
//   - 进程内计数（重启归零）——多副本部署各副本暴露各自的 /metrics，
//     由 Prometheus 抓取侧聚合，这是标准的抓取模型，不需要共享存储；
//   - 所有方法 nil 安全、永不 panic——指标是旁路观测，任何失败不得影响业务；
//   - 渲染文本与 prometheus 文本格式 v0.0.4 兼容（label 转义/le 排序）。
package metrics

import (
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// collector 可渲染为 Prometheus 文本格式的指标收集器。
type collector interface {
	render() string
	name() string
}

var (
	regMu    sync.Mutex
	registry []collector
)

// Register 注册收集器（按名幂等；并发安全）。未注册的收集器不会出现在输出里。
func Register(c collector) {
	if c == nil {
		return
	}
	regMu.Lock()
	defer regMu.Unlock()
	for _, existing := range registry {
		if existing.name() == c.name() {
			return
		}
	}
	registry = append(registry, c)
}

// RenderText 渲染全部已注册收集器为 Prometheus 文本格式。
func RenderText() string {
	regMu.Lock()
	list := make([]collector, len(registry))
	copy(list, registry)
	regMu.Unlock()

	var b strings.Builder
	for _, c := range list {
		b.WriteString(c.render())
	}
	return b.String()
}

// ResetRegistry 清空注册表（仅测试用）。
func ResetRegistry() {
	regMu.Lock()
	defer regMu.Unlock()
	registry = nil
}

// ────────────────────────── CounterVec ──────────────────────────

// CounterVec 带标签的计数器。
type CounterVec struct {
	mu     sync.Mutex
	vname  string
	help   string
	labels []string
	vals   map[string]*int64
}

// NewCounterVec 构造并注册计数器。
func NewCounterVec(name, help string, labels ...string) *CounterVec {
	c := &CounterVec{vname: name, help: help, labels: labels, vals: map[string]*int64{}}
	Register(c)
	return c
}

func (c *CounterVec) name() string { return c.vname }

// Inc 计数 +1（label 值数量不足时以空串补齐）。
func (c *CounterVec) Inc(labelValues ...string) { c.Add(1, labelValues...) }

// Add 计数 +n（n<=0 忽略；nil 接收器安全）。
func (c *CounterVec) Add(n int64, labelValues ...string) {
	if c == nil || n <= 0 {
		return
	}
	key := labelKey(c.labels, labelValues)
	c.mu.Lock()
	defer c.mu.Unlock()
	p, ok := c.vals[key]
	if !ok {
		v := int64(0)
		p = &v
		c.vals[key] = p
	}
	*p += n
}

func labelKey(labels, values []string) string {
	parts := make([]string, len(labels))
	for i := range labels {
		if i < len(values) {
			parts[i] = values[i]
		}
	}
	return strings.Join(parts, "\x1f")
}

func (c *CounterVec) render() string {
	c.mu.Lock()
	keys := make([]string, 0, len(c.vals))
	for k := range c.vals {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s counter\n", c.vname, c.help, c.vname)
	for _, k := range keys {
		parts := strings.Split(k, "\x1f")
		var b2 strings.Builder
		for i, l := range c.labels {
			if i < len(parts) {
				fmt.Fprintf(&b2, `%s="%s",`, l, escapeLabel(parts[i]))
			}
		}
		labelText := strings.TrimSuffix(b2.String(), ",")
		if labelText == "" {
			fmt.Fprintf(&b, "%s %d\n", c.vname, *c.vals[k])
		} else {
			fmt.Fprintf(&b, "%s{%s} %d\n", c.vname, labelText, *c.vals[k])
		}
	}
	c.mu.Unlock()
	return b.String()
}

func escapeLabel(v string) string {
	r := strings.NewReplacer(`\`, `\\`, "\n", `\n`, `"`, `\"`)
	return r.Replace(v)
}

// ────────────────────────── Histogram ──────────────────────────

// Histogram 直方图（固定桶，无标签）。
type Histogram struct {
	mu      sync.Mutex
	hname   string
	help    string
	buckets []float64 // 升序；不含 +Inf（渲染时补）
	counts  []int64   // 与 buckets 一一对应（<= le）
	sum     float64
	count   int64
}

// DefaultBuckets 延迟敏感服务的默认桶（5ms ~ 2.5s）。
var DefaultBuckets = []float64{.005, .01, .025, .05, .1, .25, .5, 1, 2.5}

// NewHistogram 构造并注册直方图（桶乱序/空时回退默认桶并排序）。
func NewHistogram(name, help string, buckets ...float64) *Histogram {
	if len(buckets) == 0 {
		buckets = DefaultBuckets
	}
	sorted := append([]float64(nil), buckets...)
	sort.Float64s(sorted)
	h := &Histogram{hname: name, help: help, buckets: sorted, counts: make([]int64, len(sorted))}
	Register(h)
	return h
}

func (h *Histogram) name() string { return h.hname }

// Observe 记录一个观测值（nil 接收器安全）。
func (h *Histogram) Observe(v float64) {
	if h == nil || math.IsNaN(v) {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for i, upper := range h.buckets {
		if v <= upper {
			h.counts[i]++
		}
	}
	h.sum += v
	h.count++
}

func (h *Histogram) render() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	var b strings.Builder
	fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s histogram\n", h.hname, h.help, h.hname)
	for i, upper := range h.buckets {
		fmt.Fprintf(&b, "%s_bucket{le=\"%s\"} %d\n", h.hname, formatLE(upper), h.counts[i])
	}
	fmt.Fprintf(&b, "%s_bucket{le=\"+Inf\"} %d\n", h.hname, h.count)
	fmt.Fprintf(&b, "%s_sum %s\n", h.hname, strconv.FormatFloat(h.sum, 'f', -1, 64))
	fmt.Fprintf(&b, "%s_count %d\n", h.hname, h.count)
	return b.String()
}

func formatLE(v float64) string {
	return strconv.FormatFloat(v, 'g', -1, 64)
}
