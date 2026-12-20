package authorizer

import "testing"

func TestCanonicalizePathTemplate(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		// json_name 拼写（OpenAPI→sys_apis 链）→ snake_case
		{"/admin/v1/users/{userId}/password", "/admin/v1/users/{user_id}/password"},
		{"/admin/v1/sessions/{sessionId}/revoke", "/admin/v1/sessions/{session_id}/revoke"},
		{"/admin/v1/tasks/type-name/{typeName}", "/admin/v1/tasks/type-name/{type_name}"},
		{"/admin/v1/applications/client-id/{clientId}", "/admin/v1/applications/client-id/{client_id}"},
		// proto 字段名拼写（mux 运行时模板）→ 恒等
		{"/admin/v1/users/{user_id}/password", "/admin/v1/users/{user_id}/password"},
		{"/admin/v1/users/{id}", "/admin/v1/users/{id}"},
		// 无占位符 / 动作后缀保持原样
		{"/admin/v1/sessions:all", "/admin/v1/sessions:all"},
		{"/admin/v1/applications/{id}/secret:reset", "/admin/v1/applications/{id}/secret:reset"},
	}
	for _, c := range cases {
		if got := CanonicalizePathTemplate(c.in); got != c.want {
			t.Errorf("CanonicalizePathTemplate(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}
