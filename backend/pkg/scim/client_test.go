package scim

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// scimStubTarget 模拟 SCIM 下游：记录请求、按路径返回。
type scimStubTarget struct {
	t          *testing.T
	lastPath   string
	lastMethod string
	lastToken  string
	lastBody   []byte
}

func (s *scimStubTarget) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/Users", func(w http.ResponseWriter, r *http.Request) {
		s.remember(r)
		if r.Method == http.MethodPost {
			// 回显请求里的 userName（模拟真实下游以提交内容建号）
			var body struct {
				UserName string `json:"userName"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"id":"u1","userName":"` + body.UserName + `"}`))
			return
		}
		// GET 带 filter：命中 alice
		_, _ = w.Write([]byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:ListResponse"],"totalResults":1,"Resources":[{"id":"u1","userName":"alice"}]}`))
	})
	mux.HandleFunc("/Users/", func(w http.ResponseWriter, r *http.Request) {
		s.remember(r)
		if r.Method == http.MethodDelete {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		// PUT 回显请求内容（模拟真实下游全量替换）
		var body struct {
			UserName string `json:"userName"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		_, _ = w.Write([]byte(`{"id":"u1","userName":"` + body.UserName + `"}`))
	})
	mux.HandleFunc("/Groups", func(w http.ResponseWriter, r *http.Request) {
		s.remember(r)
		_, _ = w.Write([]byte(`{"totalResults":0,"Resources":[]}`))
	})
	return mux
}

func (s *scimStubTarget) remember(r *http.Request) {
	s.lastPath = r.URL.RequestURI()
	s.lastMethod = r.Method
	s.lastToken = r.Header.Get("Authorization")
	_ = s.lastBody
}

// TestClientUserLifecycle 用户查建改删全链路（httptest 下游 + Bearer 头）。
func TestClientUserLifecycle(t *testing.T) {
	stub := &scimStubTarget{t: t}
	srv := httptest.NewServer(stub.handler())
	t.Cleanup(srv.Close)

	c := NewClient(srv.URL, "tok-1", 5*time.Second)
	ctx := context.Background()

	// 查：filter 透传 + Bearer
	u, err := c.FindUserByUserName(ctx, `alice`)
	require.NoError(t, err)
	require.NotNil(t, u)
	require.Equal(t, "u1", u.ID)
	require.Contains(t, stub.lastPath, "filter=")
	require.Equal(t, "Bearer tok-1", stub.lastToken)

	// 建立时注入 Schemas
	created, err := c.CreateUser(ctx, &User{UserName: "bob"})
	require.NoError(t, err)
	require.Equal(t, "bob", created.UserName)
	require.Equal(t, http.MethodPost, stub.lastMethod)

	updated, err := c.UpdateUser(ctx, "u1", &User{UserName: "alice2"})
	require.NoError(t, err)
	require.Equal(t, http.MethodPut, stub.lastMethod)
	require.Equal(t, "alice2", updated.UserName)

	require.NoError(t, c.DeleteUser(ctx, "u1"))
	require.Equal(t, http.MethodDelete, stub.lastMethod)
}

// TestClientFindMiss 下游空列表 / 404 → (nil, nil)。
func TestClientFindMiss(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/Users", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"totalResults":0,"Resources":[]}`))
	})
	mux.HandleFunc("/Groups", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	c := NewClient(srv.URL, "t", time.Second)
	u, err := c.FindUserByUserName(context.Background(), "ghost")
	require.NoError(t, err)
	require.Nil(t, u, "空列表应视为不存在")

	g, err := c.FindGroupByDisplayName(context.Background(), "ghost")
	require.NoError(t, err)
	require.Nil(t, g, "404 应视为不存在而非错误")
}

// TestClientErrorPassthrough 下游 500 → 错误透传（不吞）。
func TestClientErrorPassthrough(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(srv.Close)

	c := NewClient(srv.URL, "t", time.Second)
	_, err := c.CreateUser(context.Background(), &User{UserName: "x"})
	require.Error(t, err)
}

// TestNewClient_DefaultTimeout 非法超时回退默认。
func TestNewClient_DefaultTimeout(t *testing.T) {
	c := NewClient("http://x/", "", 0)
	require.Equal(t, 15*time.Second, c.http.Timeout)
}
