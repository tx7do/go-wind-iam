package siemforwarder

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/go-kratos/kratos/v2/log"
	"github.com/stretchr/testify/require"
)

type capturedRequest struct {
	body      string
	signature string
	eventType string
}

// TestForwarder_PostsAndSigns worker 推送到 httptest 桩：事件体 kind/timestamp/data
// 齐全，X-GoWind-Signature 为 HMAC-SHA256（body, secret）。
func TestForwarder_PostsAndSigns(t *testing.T) {
	var mu sync.Mutex
	var captured []capturedRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		captured = append(captured, capturedRequest{
			body:      string(body),
			signature: r.Header.Get("X-GoWind-Signature"),
			eventType: r.Header.Get("X-GoWind-Event-Type"),
		})
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	f := New(Config{
		Endpoint:  srv.URL,
		Secret:    "test-secret",
		Timeout:   2 * time.Second,
		QueueSize: 8,
		Workers:   1,
	}, log.DefaultLogger)
	require.NotNil(t, f)
	f.Start()

	// protoreflect 入参形态：用满足接口的动态消息不可行，直接构造 Event
	// 走内部管道——Enqueue 的 proto marshal 分支由集成层覆盖。
	ev := Event{Kind: "login", Timestamp: time.Now().UTC().Format(time.RFC3339Nano), Data: json.RawMessage(`{"username":"admin"}`)}
	f.queue <- ev
	time.Sleep(300 * time.Millisecond)
	f.Stop()

	mu.Lock()
	defer mu.Unlock()
	require.Len(t, captured, 1)
	require.Equal(t, "login", captured[0].eventType)

	var out map[string]any
	require.NoError(t, json.Unmarshal([]byte(captured[0].body), &out))
	require.Equal(t, "login", out["kind"])

	// HMAC 签名校验：sha256=hex(hmac(body, "test-secret"))
	mac := hmac.New(sha256.New, []byte("test-secret"))
	_, _ = mac.Write([]byte(captured[0].body))
	require.Equal(t, "sha256="+hex.EncodeToString(mac.Sum(nil)), captured[0].signature)
}

// TestForwarder_DropsWhenQueueFull 队列满丢弃并计数（不反压、不阻塞）。
func TestForwarder_DropsWhenQueueFull(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	f := New(Config{Endpoint: srv.URL, Timeout: time.Second, QueueSize: 2, Workers: 1}, log.DefaultLogger)
	require.NotNil(t, f)
	// 不启动 worker：队列只进不消费 → 溢出丢弃
	ev := Event{Kind: "api", Data: json.RawMessage(`{}`)}
	// 全部走非阻塞 enqueueEvent：溢出丢弃而非阻塞
	done := make(chan struct{})
	go func() {
		for i := 0; i < 6; i++ {
			f.enqueueEvent(ev)
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("enqueue blocked when queue full")
	}
	sent, failed, dropped := f.Metrics()
	require.Equal(t, int64(0), sent)
	require.Equal(t, int64(4), dropped) // 2 缓冲满 + 4 条溢出丢弃
	require.GreaterOrEqual(t, failed, int64(0))
}

// TestForwarder_NilSafe 未启用（endpoint 空）返回 nil，方法全部 nil-safe。
func TestForwarder_NilSafe(t *testing.T) {
	var f *Forwarder
	require.NotPanics(t, func() {
		f = New(Config{}, log.DefaultLogger)
	})
	require.Nil(t, f)
	require.NotPanics(t, func() {
		f.Start()
		f.Stop()
		f.Metrics()
	})
}

// TestConfigStore_LoadAndSave 配置段读写往返（临时 yaml 文件）。
func TestConfigStore_LoadAndSave(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/authenticator.yaml"
	require.NoError(t, writeTestConfig(path))

	store := NewConfigStore(path)
	cfg := store.Load()
	require.Empty(t, cfg.Endpoint) // 未配置 siem 段

	require.NoError(t, store.SaveWithEnabled(Config{
		Endpoint: "http://127.0.0.1:9998/siem",
		Secret:   "s3cret",
		Timeout:  3 * time.Second,
		QueueSize: 64,
		Workers:  2,
	}))

	cfg = store.Load()
	require.Equal(t, "http://127.0.0.1:9998/siem", cfg.Endpoint)
	require.Equal(t, "s3cret", cfg.Secret)
	require.Equal(t, 3*time.Second, cfg.Timeout)
	require.Equal(t, 64, cfg.QueueSize)
	require.Equal(t, 2, cfg.Workers)
}

func writeTestConfig(path string) error {
	content := `authenticator:
  admin:
    method: "HS256"
    key: "k"
`
	return os.WriteFile(path, []byte(content), 0o600)
}
