package hook

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestRegistry_RegisterAndList(t *testing.T) {
	r := NewRegistry()

	require.Error(t, r.Register(nil, nil))
	require.Error(t, r.Register(&ActionFunc{ActionName: ""}, nil))

	a1 := &ActionFunc{ActionName: "a1"}
	require.NoError(t, r.Register(a1, nil))
	require.NoError(t, r.RegisterFor([]EventType{EventUserCreated}, &ActionFunc{ActionName: "a2"}))

	// 重名注册
	require.Error(t, r.Register(&ActionFunc{ActionName: "a1"}, nil))

	require.Equal(t, []string{"a1", "a2"}, r.Actions())

	r.Unregister("a1")
	require.Equal(t, []string{"a2"}, r.Actions())
}

func TestHandler_DispatchFiltersAndIsolation(t *testing.T) {
	r := NewRegistry()

	var userCreated, all int32
	require.NoError(t, r.Register(&ActionFunc{
		ActionName: "all",
		Fn: func(ctx context.Context, e Event) error {
			atomic.AddInt32(&all, 1)
			return nil
		},
	}, nil))
	require.NoError(t, r.RegisterFor([]EventType{EventUserCreated}, &ActionFunc{
		ActionName: "user-created",
		Fn: func(ctx context.Context, e Event) error {
			atomic.AddInt32(&userCreated, 1)
			return nil
		},
	}))

	h := NewHandler(r, time.Second)

	// 未关心的事件只触发 all
	res := h.DispatchType(context.Background(), EventLoginSucceeded, 0, 0, 0, nil)
	require.Len(t, res, 1)
	require.Equal(t, "all", res[0].Action)
	require.Equal(t, int32(1), atomic.LoadInt32(&all))
	require.Equal(t, int32(0), atomic.LoadInt32(&userCreated))

	// 关心的事件两个都触发
	res = h.DispatchType(context.Background(), EventUserCreated, 0, 0, 0, nil)
	require.Len(t, res, 2)
	require.Equal(t, int32(2), atomic.LoadInt32(&all))
	require.Equal(t, int32(1), atomic.LoadInt32(&userCreated))
}

func TestHandler_ActionFailureIsolated(t *testing.T) {
	r := NewRegistry()
	require.NoError(t, r.Register(&ActionFunc{
		ActionName: "boom",
		Fn:         func(ctx context.Context, e Event) error { return errors.New("boom") },
	}, nil))
	require.NoError(t, r.Register(&ActionFunc{
		ActionName: "ok",
		Fn:         func(ctx context.Context, e Event) error { return nil },
	}, nil))

	h := NewHandler(r, time.Second)
	res := h.Dispatch(context.Background(), NewEvent(EventLoginSucceeded, 0, 0, 0, nil))
	require.Len(t, res, 2)

	byName := map[string]Result{}
	for _, it := range res {
		byName[it.Action] = it
	}
	require.False(t, byName["boom"].OK())
	require.Equal(t, "boom", byName["boom"].ErrorMessage)
	require.True(t, byName["ok"].OK())
}

func TestHandler_PanicRecovered(t *testing.T) {
	r := NewRegistry()
	require.NoError(t, r.Register(&ActionFunc{
		ActionName: "panic",
		Fn:         func(ctx context.Context, e Event) error { panic("kaboom") },
	}, nil))

	h := NewHandler(r, time.Second)
	res := h.Dispatch(context.Background(), NewEvent(EventUserCreated, 0, 0, 0, nil))
	require.Len(t, res, 1)
	require.False(t, res[0].OK())
	require.Contains(t, res[0].ErrorMessage, "panicked")
}

func TestHandler_DisabledAndEmpty(t *testing.T) {
	r := NewRegistry()
	h := NewHandler(r, time.Second)

	// 无动作
	require.Nil(t, h.Dispatch(context.Background(), NewEvent(EventUserCreated, 0, 0, 0, nil)))

	require.NoError(t, r.Register(&ActionFunc{ActionName: "a"}, nil))
	require.NotNil(t, h.Dispatch(context.Background(), NewEvent(EventUserCreated, 0, 0, 0, nil)))

	// 全局关闭
	r.SetEnabled(false)
	require.Nil(t, h.Dispatch(context.Background(), NewEvent(EventUserCreated, 0, 0, 0, nil)))
}

func TestHTTPAction_Success(t *testing.T) {
	var got Event
	var gotEventHeader, gotSig string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotEventHeader = r.Header.Get("X-Iam-Event")
		gotSig = r.Header.Get(HTTPSignatureHeader)
		body, _ := io.ReadAll(r.Body)
		require.NoError(t, json.Unmarshal(body, &got))
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	action, err := NewHTTPAction("notify", srv.URL, "s3cret")
	require.NoError(t, err)
	require.Equal(t, "notify", action.Name())
	require.Equal(t, srv.URL, action.Endpoint())

	ev := NewEvent(EventUserCreated, 1, 2, 3, map[string]any{"username": "alice"})
	require.NoError(t, action.Execute(context.Background(), ev))

	require.Equal(t, EventUserCreated, got.Type)
	require.Equal(t, "user.created", gotEventHeader)
	require.Equal(t, int64(1), got.TenantID)
	require.Equal(t, int64(2), got.ActorID)
	require.Equal(t, int64(3), got.SubjectID)
	require.Equal(t, "alice", got.Payload["username"])
	require.NotEmpty(t, gotSig)
}

func TestHTTPAction_Non2xxIsError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("boom"))
	}))
	defer srv.Close()

	action, err := NewHTTPAction("notify", srv.URL, "")
	require.NoError(t, err)

	err = action.Execute(context.Background(), NewEvent(EventUserCreated, 0, 0, 0, nil))
	require.Error(t, err)
	require.Contains(t, err.Error(), "500")
}

func TestHTTPAction_Validation(t *testing.T) {
	_, err := NewHTTPAction("", "http://x", "")
	require.Error(t, err)

	_, err = NewHTTPAction("name", "   ", "")
	require.Error(t, err)
}

func TestVerifySignature(t *testing.T) {
	body := []byte(`{"type":"user.created"}`)
	ts := time.Now().Unix()
	sig := signBody("secret", ts, body)

	require.True(t, VerifySignature("secret", ts, body, sig))
	require.False(t, VerifySignature("wrong", ts, body, sig))
	require.False(t, VerifySignature("secret", ts+1, body, sig))
	require.False(t, VerifySignature("secret", ts, []byte(`{"type":"x"}`), sig))
}

func TestIsValidEventType(t *testing.T) {
	require.True(t, IsValidEventType(EventUserCreated))
	require.True(t, IsValidEventType(EventElevationExpired))
	require.False(t, IsValidEventType("nope"))
	require.True(t, IsValidEventType(EventTokenIssued))
	require.Len(t, AllEventTypes(), 14)
}

func TestLoadConfigs(t *testing.T) {
	// 空
	cfgs, err := LoadConfigs("   ")
	require.NoError(t, err)
	require.Nil(t, cfgs)

	// 合法
	cfgs, err = LoadConfigs(`[
		{"name":"notify-user","event":"user.created","url":"https://hooks.example.com/iam","secret":"s3cret","timeout_ms":3000,"headers":{"X-Token":"abc"}},
		{"name":"all","url":"https://hooks.example.com/all"}
	]`)
	require.NoError(t, err)
	require.Len(t, cfgs, 2)
	require.Equal(t, EventUserCreated, cfgs[0].Event)
	require.Equal(t, "s3cret", cfgs[0].Secret)
	require.Equal(t, 3000, cfgs[0].TimeoutMS)
	require.Equal(t, "abc", cfgs[0].Headers["X-Token"])
	require.Equal(t, EventType(""), cfgs[1].Event)

	// 非法 JSON
	_, err = LoadConfigs("{not json")
	require.Error(t, err)

	// 缺 name
	_, err = LoadConfigs(`[{"url":"https://x"}]`)
	require.Error(t, err)
	// 缺 url
	_, err = LoadConfigs(`[{"name":"a"}]`)
	require.Error(t, err)
	// 未知事件
	_, err = LoadConfigs(`[{"name":"a","url":"https://x","event":"nope"}]`)
	require.Error(t, err)
}

func TestBuildRegistry(t *testing.T) {
	reg, err := BuildRegistry([]HookConfig{
		{Name: "notify-user", Event: EventUserCreated, URL: "http://example.com/hook", TimeoutMS: 2000},
		{Name: "all", URL: "http://example.com/all"},
	})
	require.NoError(t, err)
	require.Equal(t, []string{"notify-user", "all"}, reg.Actions())

	// 重名
	_, err = BuildRegistry([]HookConfig{
		{Name: "dup", URL: "http://example.com/1"},
		{Name: "dup", URL: "http://example.com/2"},
	})
	require.Error(t, err)
}

// TestRegistry_Metrics 统计指标：派发计数、成功/失败动作数。
func TestRegistry_Metrics(t *testing.T) {
	reg := NewRegistry()
	require.NoError(t, reg.Register(&ActionFunc{ActionName: "ok", Fn: func(context.Context, Event) error { return nil }}, nil))
	require.NoError(t, reg.Register(&ActionFunc{ActionName: "bad", Fn: func(context.Context, Event) error { return errors.New("boom") }}, nil))

	h := NewHandler(reg, time.Second)
	h.Dispatch(context.Background(), NewEvent(EventUserCreated, 1, 2, 3, nil))

	m := h.Metrics()
	require.Equal(t, 2, m.Actions)
	require.Equal(t, int64(1), m.Dispatched)
	require.Equal(t, int64(1), m.Succeeded)
	require.Equal(t, int64(1), m.Failed)
}

// ── 可观测性（管理面）────────────────────────────────────────────────

func TestRegistry_ActionStats(t *testing.T) {
	r := NewRegistry()

	require.NoError(t, r.Register(&ActionFunc{
		ActionName: "ok-action",
		Fn:         func(ctx context.Context, e Event) error { return nil },
	}, nil))
	require.NoError(t, r.Register(&ActionFunc{
		ActionName: "fail-action",
		Fn: func(ctx context.Context, e Event) error {
			return errors.New("boom")
		},
	}, nil))

	h := NewHandler(r, time.Second)
	h.DispatchType(context.Background(), EventUserCreated, 1, 2, 3, nil)
	h.DispatchType(context.Background(), EventUserCreated, 1, 2, 3, nil)

	stats := r.ActionStats()
	require.Len(t, stats, 2)

	byName := map[string]ActionStats{}
	for _, st := range stats {
		byName[st.Action] = st
	}

	require.Equal(t, int64(2), byName["ok-action"].Succeeded)
	require.Equal(t, int64(0), byName["ok-action"].Failed)
	require.Empty(t, byName["ok-action"].LastError)

	require.Equal(t, int64(0), byName["fail-action"].Succeeded)
	require.Equal(t, int64(2), byName["fail-action"].Failed)
	require.Equal(t, "boom", byName["fail-action"].LastError)
	require.False(t, byName["fail-action"].LastRunAt.IsZero())
}

func TestHandler_History(t *testing.T) {
	r := NewRegistry()
	require.NoError(t, r.Register(&ActionFunc{
		ActionName: "a1",
		Fn:         func(ctx context.Context, e Event) error { return nil },
	}, nil))

	h := NewHandler(r, time.Second)
	require.Nil(t, h.History(10))

	h.DispatchType(context.Background(), EventUserCreated, 7, 8, 9, nil)
	h.DispatchType(context.Background(), EventLoginSucceeded, 7, 8, 9, nil)

	hist := h.History(10)
	require.Len(t, hist, 2)
	// 最新在前
	require.Equal(t, EventLoginSucceeded, hist[0].EventType)
	require.Equal(t, EventUserCreated, hist[1].EventType)
	require.Equal(t, int64(7), hist[0].TenantID)
	require.Len(t, hist[0].Results, 1)
	require.True(t, hist[0].Results[0].OK)

	// limit 截断
	require.Len(t, h.History(1), 1)
}

func TestHandler_HistoryLimit(t *testing.T) {
	r := NewRegistry()
	require.NoError(t, r.Register(&ActionFunc{
		ActionName: "a1",
		Fn:         func(ctx context.Context, e Event) error { return nil },
	}, nil))

	h := NewHandler(r, time.Second)
	for i := 0; i < historyLimit+20; i++ {
		h.DispatchType(context.Background(), EventUserCreated, 1, 1, 1, nil)
	}

	require.Len(t, h.History(0), historyLimit)
}

// TestRegistry_ActionEnabled 按名启停与查询。
func TestRegistry_ActionEnabled(t *testing.T) {
	r := NewRegistry()
	require.NoError(t, r.Register(&ActionFunc{ActionName: "a", Fn: func(context.Context, Event) error { return nil }}, nil))

	enabled, exists := r.ActionEnabled("a")
	require.True(t, exists)
	require.True(t, enabled)

	require.True(t, r.SetActionEnabled("a", false))
	enabled, exists = r.ActionEnabled("a")
	require.True(t, exists)
	require.False(t, enabled)

	_, exists = r.ActionEnabled("nope")
	require.False(t, exists)
	require.False(t, r.SetActionEnabled("nope", true))
}

// TestRegistry_RegisterForRecordsEvents RegisterFor 记录关心的事件类型。
func TestRegistry_RegisterForRecordsEvents(t *testing.T) {
	r := NewRegistry()
	require.NoError(t, r.RegisterFor([]EventType{EventUserCreated, EventUserDeleted},
		&ActionFunc{ActionName: "a", Fn: func(context.Context, Event) error { return nil }}))

	events, ok := r.ActionEvents("a")
	require.True(t, ok)
	require.Equal(t, []EventType{EventUserCreated, EventUserDeleted}, events)

	_, ok = r.ActionEvents("nope")
	require.False(t, ok)
}

// TestHandler_ReplaceConfigs 整体替换配置（先建后换，失败不改变现状）。
func TestHandler_ReplaceConfigs(t *testing.T) {
	h := NewHandler(NewRegistry(), time.Second)
	require.NoError(t, h.ReplaceConfigs([]HookConfig{
		{Name: "a", Event: EventUserCreated, URL: "https://hooks.example.com/a"},
		{Name: "b", URL: "https://hooks.example.com/b"},
	}))
	require.ElementsMatch(t, []string{"a", "b"}, h.Registry().Actions())

	// 非法配置：保留原注册表
	require.Error(t, h.ReplaceConfigs([]HookConfig{{Name: "", URL: "https://x"}}))
	require.ElementsMatch(t, []string{"a", "b"}, h.Registry().Actions())

	// 替换为空
	require.NoError(t, h.ReplaceConfigs(nil))
	require.Empty(t, h.Registry().Actions())
}

// TestHandler_UnregisterConfig 按名移除。
func TestHandler_UnregisterConfig(t *testing.T) {
	h := NewHandler(NewRegistry(), time.Second)
	require.NoError(t, h.RegisterConfig(HookConfig{Name: "a", URL: "https://hooks.example.com/a"}))
	require.Equal(t, []string{"a"}, h.Registry().Actions())

	h.UnregisterConfig("a")
	require.Empty(t, h.Registry().Actions())

	// 不存在时不 panic
	h.UnregisterConfig("nope")
}

// recordingSink 测试用持久化出口（捕获收到的派发记录）。
type recordingSink struct {
	records []DeliveryRecord
}

func (s *recordingSink) OnDispatch(rec DeliveryRecord) {
	s.records = append(s.records, rec)
}

// TestHandler_Sink 派发后持久化出口收到完整记录（含触发者与各动作结果）。
func TestHandler_Sink(t *testing.T) {
	reg := NewRegistry()
	h := NewHandler(reg, 0)
	sink := &recordingSink{}
	h.SetDeliverySink(sink)

	called := false
	require.NoError(t, reg.Register(&ActionFunc{ActionName: "persist_action",
		Fn: func(ctx context.Context, e Event) error {
			called = true
			return nil
		}}, func(e Event) bool { return e.Type == EventUserCreated }))

	h.DispatchType(context.Background(), EventUserCreated, 7, 42, 1001, map[string]any{"k": "v"})
	require.True(t, called)
	require.Len(t, sink.records, 1)
	rec := sink.records[0]
	require.Equal(t, EventUserCreated, rec.EventType)
	require.Equal(t, int64(7), rec.TenantID)
	require.Equal(t, int64(42), rec.ActorID)
	require.Equal(t, int64(1001), rec.SubjectID)
	require.Len(t, rec.Results, 1)
	require.Equal(t, "persist_action", rec.Results[0].Action)
	require.True(t, rec.Results[0].OK)

	// 替换 sink 后旧 sink 不再收到，新 sink 收到
	other := &recordingSink{}
	h.SetDeliverySink(other)
	h.DispatchType(context.Background(), EventUserCreated, 7, 42, 1002, nil)
	require.Len(t, other.records, 1)
	require.Len(t, sink.records, 1, "旧 sink 不再收到新派发")
}
