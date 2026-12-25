package apiclient

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestClient_LoginAndApplicationCRUD(t *testing.T) {
	var loginCalls atomic.Int32
	var force401Once atomic.Bool
	force401Once.Store(true)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/admin/v1/login":
			n := loginCalls.Add(1)
			tok := "jwt-1"
			if n > 1 {
				tok = "jwt-2"
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"accessToken": tok})
		case r.Method == http.MethodPost && r.URL.Path == "/admin/v1/applications":
			if force401Once.CompareAndSwap(true, false) {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			if r.Header.Get("Authorization") != "Bearer jwt-2" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data":         map[string]any{"id": "10", "clientId": "app-10", "name": "Demo"},
				"clientSecret": "sec-once",
			})
		case r.Method == http.MethodGet && r.URL.Path == "/admin/v1/applications":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]any{{"id": "10", "clientId": "app-10", "name": "Demo"}},
				"total": 1,
			})
		case r.Method == http.MethodGet && r.URL.Path == "/admin/v1/applications/10":
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "10", "clientId": "app-10", "name": "Demo"})
		case r.Method == http.MethodPut && r.URL.Path == "/admin/v1/applications/10":
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodDelete && r.URL.Path == "/admin/v1/applications/10":
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	// AES key 长度校验
	if _, err := New(Config{AESKey: "short"}); err == nil {
		t.Fatal("expected error for invalid aes key length")
	}

	// 末尾斜杠容错 + 加密密码登录
	cli, err := New(Config{
		Endpoint:   srv.URL + "/",
		Username:   "admin",
		Password:   "pass",
		AESKey:     "1234567890123456",
		EncryptPwd: true,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// Create（含 401 自动重登重试）
	created, err := cli.CreateApplication(map[string]any{"name": "Demo"})
	if err != nil {
		t.Fatalf("CreateApplication: %v", err)
	}
	if created["clientSecret"] != "sec-once" || created["id"] != "10" {
		t.Fatalf("unexpected created payload: %+v", created)
	}
	if loginCalls.Load() != 2 {
		t.Fatalf("expected 2 login calls after 401 retry, got %d", loginCalls.Load())
	}

	// Find / Get / Update / Delete
	found, err := cli.FindApplicationByClientID("app-10")
	if err != nil || found["id"] != "10" {
		t.Fatalf("FindApplicationByClientID = (%+v, %v)", found, err)
	}
	if _, err := cli.FindApplicationByClientID("missing"); err != ErrNotFound {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
	got, err := cli.GetApplication("10")
	if err != nil || got["name"] != "Demo" {
		t.Fatalf("GetApplication = (%+v, %v)", got, err)
	}
	if err := cli.UpdateApplication("10", map[string]any{"name": "Demo2"}, []string{"name"}); err != nil {
		t.Fatalf("UpdateApplication: %v", err)
	}
	if err := cli.DeleteApplication("10"); err != nil {
		t.Fatalf("DeleteApplication: %v", err)
	}

	// 工具函数
	if tok := findToken(map[string]any{"tokens": map[string]any{"access_token": "nested"}}); tok != "nested" {
		t.Fatalf("findToken nested = %q", tok)
	}
	if got := truncate("abcdef", 3); got != "abc..." {
		t.Fatalf("truncate = %q", got)
	}
	if !strings.Contains((&APIError{Status: 500, Body: "boom"}).Error(), "500") {
		t.Fatal("APIError.Error missing status")
	}
}
