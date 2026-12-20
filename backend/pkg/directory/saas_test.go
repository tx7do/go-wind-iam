package directory

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// newMockSaaS 起一个 mock SaaS 目录服务器；handler 按 path 分派（由各用例注入）。
func newMockSaaS(t *testing.T, h http.HandlerFunc) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv
}

// ── 飞书 ──

func TestFeishuConnectorPull(t *testing.T) {
	var gotAuthHeader string
	srv := newMockSaaS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/tenant_access_token/internal"):
			_, _ = w.Write([]byte(`{"code":0,"tenant_access_token":"t-abc","expire":7200}`))
		case strings.Contains(r.URL.Path, "/departments/"):
			// 根(0)第一页两个直接子级、第二页 od-3；其余部门子级为空
			if strings.HasSuffix(r.URL.Path, "/departments/0/children") {
				if r.URL.Query().Get("page_token") == "" {
					_, _ = w.Write([]byte(`{"code":0,"data":{"has_more":true,"page_token":"p2","items":[
						{"open_department_id":"od-1","parent_department_id":"0","name":"研发部","code":"RD"},
						{"open_department_id":"od-2","parent_department_id":"0","name":"产品部"}]}}`))
					return
				}
				_, _ = w.Write([]byte(`{"code":0,"data":{"has_more":false,"items":[
					{"open_department_id":"od-3","parent_department_id":"od-1","name":"后端组","code":"BE"}]}}`))
				return
			}
			_, _ = w.Write([]byte(`{"code":0,"data":{"items":[]}}`))
		case strings.Contains(r.URL.Path, "/users/find_by_department"):
			if gotAuthHeader == "" {
				gotAuthHeader = r.Header.Get("Authorization")
			}
			// od-1 有两页；其余部门为空
			if r.URL.Query().Get("department_id") == "od-1" && r.URL.Query().Get("page_token") == "" {
				_, _ = w.Write([]byte(`{"code":0,"data":{"has_more":true,"page_token":"up2","items":[
					{"open_id":"ou-1","name":"张三","email":"zhang@x.com","mobile":"13800000001","department_ids":["od-1"],"status":{"is_frozen":false,"is_resigned":false}}]}}`))
				return
			}
			if r.URL.Query().Get("department_id") == "od-1" {
				_, _ = w.Write([]byte(`{"code":0,"data":{"has_more":false,"items":[
					{"open_id":"ou-2","name":"李四","mobile":"13800000002","department_ids":["od-1","od-3"],"status":{"is_resigned":true}}]}}`))
				return
			}
			_, _ = w.Write([]byte(`{"code":0,"data":{"items":[]}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})

	c := NewFeishuConnector(FeishuConfig{
		saasHTTPConfig: saasHTTPConfig{BaseURL: srv.URL, AppID: "cli-x", AppSecret: "sec"},
	})
	snap, err := c.Pull(context.Background(), time.Time{})
	if err != nil {
		t.Fatalf("pull: %v", err)
	}

	if gotAuthHeader != "Bearer t-abc" {
		t.Fatalf("auth header = %q", gotAuthHeader)
	}
	if len(snap.OrgUnits) != 3 {
		t.Fatalf("org units = %d, want 3", len(snap.OrgUnits))
	}
	// 根的直接子级 parent 归空
	if snap.OrgUnits[0].ParentExternalID != "" {
		t.Fatalf("root child parent = %q, want empty", snap.OrgUnits[0].ParentExternalID)
	}
	if snap.OrgUnits[2].ParentExternalID != "od-1" {
		t.Fatalf("od-3 parent = %q, want od-1", snap.OrgUnits[2].ParentExternalID)
	}
	if len(snap.Users) != 2 {
		t.Fatalf("users = %d, want 2", len(snap.Users))
	}
	u2 := snap.Users[1]
	if !u2.Disabled {
		t.Fatal("resigned user should be disabled")
	}
	if len(u2.OrgUnitExternalIDs) != 2 || u2.OrgUnitExternalIDs[1] != "od-3" {
		t.Fatalf("u2 orgs = %v", u2.OrgUnitExternalIDs)
	}
}

// ── 钉钉 ──

func TestDingtalkConnectorPull(t *testing.T) {
	srv := newMockSaaS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.Contains(r.URL.Path, "/gettoken"):
			_, _ = w.Write([]byte(`{"errcode":0,"access_token":"dt-tok","expires_in":7200}`))
		case strings.Contains(r.URL.Path, "/department/listsub"):
			// 根(1)返回两个直接子级；其余部门子级为空（读 body 的 dept_id）
			var req struct {
				DeptID int64 `json:"dept_id"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			if req.DeptID == 1 {
				_, _ = w.Write([]byte(`{"errcode":0,"result":[
					{"dept_id":10,"parent_id":1,"name":"研发部","source_identifier":"RD"},
					{"dept_id":11,"parent_id":10,"name":"后端组"}]}`))
				return
			}
			_, _ = w.Write([]byte(`{"errcode":0,"result":[]}`))
		case strings.Contains(r.URL.Path, "/user/list"):
			_, _ = w.Write([]byte(`{"errcode":0,"result":{"has_more":false,"list":[
				{"userid":"u-1","name":"王五","email":"wang@x.com","mobile":"13900000001","dept_id_list":[10]},
				{"userid":"u-2","name":"赵六","dept_id_list":[10,11]}]}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})

	c := NewDingtalkConnector(DingtalkConfig{
		saasHTTPConfig: saasHTTPConfig{BaseURL: srv.URL, AppID: "key-x", AppSecret: "sec"},
	})
	snap, err := c.Pull(context.Background(), time.Time{})
	if err != nil {
		t.Fatalf("pull: %v", err)
	}
	if len(snap.OrgUnits) != 2 {
		t.Fatalf("org units = %d, want 2", len(snap.OrgUnits))
	}
	if snap.OrgUnits[0].ParentExternalID != "" {
		t.Fatalf("root child parent = %q, want empty", snap.OrgUnits[0].ParentExternalID)
	}
	if snap.OrgUnits[1].ParentExternalID != "10" {
		t.Fatalf("dept 11 parent = %q, want 10", snap.OrgUnits[1].ParentExternalID)
	}
	if len(snap.Users) != 2 {
		t.Fatalf("users = %d, want 2", len(snap.Users))
	}
	if snap.Users[0].Username != "u-1" || snap.Users[0].Email != "wang@x.com" {
		t.Fatalf("u1 = %+v", snap.Users[0])
	}
}

// ── 企业微信 ──

func TestWeComConnectorPull(t *testing.T) {
	srv := newMockSaaS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.Contains(r.URL.Path, "/gettoken"):
			_, _ = w.Write([]byte(`{"errcode":0,"access_token":"wx-tok","expires_in":7200}`))
		case strings.Contains(r.URL.Path, "/department/list"):
			_, _ = w.Write([]byte(`{"errcode":0,"department":[
				{"id":2,"parentid":1,"name":"研发部"},
				{"id":3,"parentid":2,"name":"后端组"}]}`))
		case strings.Contains(r.URL.Path, "/user/list"):
			_, _ = w.Write([]byte(`{"errcode":0,"userlist":[
				{"userid":"wx-1","name":"孙七","email":"sun@x.com","mobile":"13700000001","department":[2],"status":1},
				{"userid":"wx-2","name":"周八","department":[2],"status":5}]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})

	c := NewWeComConnector(WeComConfig{
		saasHTTPConfig: saasHTTPConfig{BaseURL: srv.URL, AppID: "corp-x", AppSecret: "sec"},
	})
	snap, err := c.Pull(context.Background(), time.Time{})
	if err != nil {
		t.Fatalf("pull: %v", err)
	}
	if len(snap.OrgUnits) != 2 {
		t.Fatalf("org units = %d, want 2", len(snap.OrgUnits))
	}
	if snap.OrgUnits[0].ParentExternalID != "1" {
		t.Fatalf("dept 2 parent = %q, want 1", snap.OrgUnits[0].ParentExternalID)
	}
	if len(snap.Users) != 2 {
		t.Fatalf("users = %d, want 2", len(snap.Users))
	}
	if !snap.Users[1].Disabled {
		t.Fatal("status=5 (resigned) should map to disabled")
	}
	if snap.Users[1].Email != "" {
		t.Fatalf("missing email should be empty, got %q", snap.Users[1].Email)
	}
}

// ── 错误路径 ──

func TestFeishuConnectorBadToken(t *testing.T) {
	srv := newMockSaaS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"code":40014,"msg":"invalid app_id"}`))
	})
	c := NewFeishuConnector(FeishuConfig{
		saasHTTPConfig: saasHTTPConfig{BaseURL: srv.URL, AppID: "bad", AppSecret: "bad"},
	})
	if _, err := c.Pull(context.Background(), time.Time{}); err == nil {
		t.Fatal("expected error on bad token response")
	}
}

func TestWeComConnectorErrCode(t *testing.T) {
	srv := newMockSaaS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"errcode":40013,"errmsg":"invalid corpid"}`))
	})
	c := NewWeComConnector(WeComConfig{
		saasHTTPConfig: saasHTTPConfig{BaseURL: srv.URL, AppID: "bad", AppSecret: "bad"},
	})
	if _, err := c.Pull(context.Background(), time.Time{}); err == nil {
		t.Fatal("expected error on errcode!=0")
	}
}
