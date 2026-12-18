// Command mockscimtarget 是 SCIM 出向推送 E2E 用的下游 SCIM 服务端。
//
// 监听 :18200，实现最小 SCIM 2.0：
//
//	GET  /scim/v2/Users?filter=...   按 userName 查
//	POST /scim/v2/Users              创建
//	PUT  /scim/v2/Users/{id}         更新
//	GET  /scim/v2/Groups?filter=...  按 displayName 查
//	POST /scim/v2/Groups             创建
//	PUT  /scim/v2/Groups/{id}        更新
//
// 内存存储，供 E2E 断言推送结果。
package main

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"
	"sync"
)

type scimUser struct {
	ID          string   `json:"id"`
	ExternalID  string   `json:"externalId,omitempty"`
	UserName    string   `json:"userName"`
	DisplayName string   `json:"displayName,omitempty"`
	Active      bool     `json:"active"`
	Emails      []any    `json:"emails,omitempty"`
	PhoneNumber []any    `json:"phoneNumbers,omitempty"`
}

type scimGroup struct {
	ID          string `json:"id"`
	ExternalID  string `json:"externalId,omitempty"`
	DisplayName string `json:"displayName"`
	Members     []any  `json:"members,omitempty"`
}

type store struct {
	mu     sync.Mutex
	users  map[string]*scimUser
	groups map[string]*scimGroup
	seq    int
}

func main() {
	s := &store{users: map[string]*scimUser{}, groups: map[string]*scimGroup{}}

	http.HandleFunc("/scim/v2/Users", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			filter := r.URL.Query().Get("filter")
			want := extractFilterValue(filter, "userName")
			s.mu.Lock()
			defer s.mu.Unlock()
			res := make([]*scimUser, 0)
			for _, u := range s.users {
				if want == "" || strings.EqualFold(u.UserName, want) {
					res = append(res, u)
				}
			}
			writeJSON(w, 200, map[string]any{
				"schemas":      []string{"urn:ietf:params:scim:api:messages:2.0:ListResponse"},
				"totalResults": len(res), "Resources": res,
			})
		case http.MethodPost:
			var u scimUser
			_ = json.NewDecoder(r.Body).Decode(&u)
			s.mu.Lock()
			s.seq++
			u.ID = fmt.Sprintf("u%d", s.seq)
			s.users[u.ID] = &u
			s.mu.Unlock()
			log.Printf("created user %s (%s)", u.UserName, u.ID)
			writeJSON(w, 201, u)
		default:
			w.WriteHeader(405)
		}
	})

	http.HandleFunc("/scim/v2/Users/", func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimPrefix(r.URL.Path, "/scim/v2/Users/")
		s.mu.Lock()
		defer s.mu.Unlock()
		if _, ok := s.users[id]; !ok {
			w.WriteHeader(404)
			return
		}
		switch r.Method {
		case http.MethodPut:
			var nu scimUser
			_ = json.NewDecoder(r.Body).Decode(&nu)
			nu.ID = id
			s.users[id] = &nu
			writeJSON(w, 200, nu)
		case http.MethodDelete:
			delete(s.users, id)
			w.WriteHeader(204)
		}
	})

	http.HandleFunc("/scim/v2/Groups", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			filter := r.URL.Query().Get("filter")
			want := extractFilterValue(filter, "displayName")
			s.mu.Lock()
			defer s.mu.Unlock()
			res := make([]*scimGroup, 0)
			for _, g := range s.groups {
				if want == "" || strings.EqualFold(g.DisplayName, want) {
					res = append(res, g)
				}
			}
			writeJSON(w, 200, map[string]any{
				"schemas":      []string{"urn:ietf:params:scim:api:messages:2.0:ListResponse"},
				"totalResults": len(res), "Resources": res,
			})
		case http.MethodPost:
			var g scimGroup
			_ = json.NewDecoder(r.Body).Decode(&g)
			s.mu.Lock()
			s.seq++
			g.ID = fmt.Sprintf("g%d", s.seq)
			s.groups[g.ID] = &g
			s.mu.Unlock()
			log.Printf("created group %s (%s)", g.DisplayName, g.ID)
			writeJSON(w, 201, g)
		default:
			w.WriteHeader(405)
		}
	})

	http.HandleFunc("/scim/v2/Groups/", func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimPrefix(r.URL.Path, "/scim/v2/Groups/")
		s.mu.Lock()
		defer s.mu.Unlock()
		if _, ok := s.groups[id]; !ok {
			w.WriteHeader(404)
			return
		}
		switch r.Method {
		case http.MethodPut:
			var ng scimGroup
			_ = json.NewDecoder(r.Body).Decode(&ng)
			ng.ID = id
			s.groups[id] = &ng
			writeJSON(w, 200, ng)
		case http.MethodDelete:
			delete(s.groups, id)
			w.WriteHeader(204)
		}
	})

	// 诊断端点：查看当前存量
	http.HandleFunc("/debug/state", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		writeJSON(w, 200, map[string]any{"users": s.users, "groups": s.groups})
	})

	log.Println("mock scim target listening on 127.0.0.1:18200")
	log.Fatal(http.ListenAndServe("127.0.0.1:18200", nil))
}

func extractFilterValue(filter, attr string) string {
	prefix := attr + ` eq "`
	i := strings.Index(filter, prefix)
	if i < 0 {
		return ""
	}
	rest := filter[i+len(prefix):]
	j := strings.Index(rest, `"`)
	if j < 0 {
		return ""
	}
	return rest[:j]
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/scim+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
