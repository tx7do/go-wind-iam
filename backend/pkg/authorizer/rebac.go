package authorizer

import (
	"context"
	"sort"
	"strings"
	"sync"

	authzEngine "github.com/tx7do/kratos-authz/engine"
)

// ReBAC（Zanzibar 子集）授权引擎。
//
// 语义：关系元组 `(object, relation, user)`，例如
//   document:readme#viewer@user:42
//   document:readme#owner@user:7
//   folder:docs#parent@document:readme
//
// 权限判定 = 关系图上的可达性：`Check(user, relation, object)` 沿
// 1) 直接元组命中；2) 关系重写（userset：`group:eng#member`）；
// 3) 用户集展开（`object#relation@group:eng#member`）；
// 4) 父子继承（`object#parent@parent_object` → 递归父级同关系）。
//
// 路由映射（RBAC 风格的 `role → (path, method)` 策略）：由 SetPolicies 的
// roles 参数提供，形如 `{"role:admin": {"policies": [...]}}` 或直接
// `{"admin": [{"path": "...", "method": "..."}]}`；未提供时回退到
// `policies` 里的 `zanzibar` 键。这样中间件按角色调 IsAuthorized 时，
// 先按路由映射做 RBAC 判定，再（可选）叠加对象级关系检查。

// Tuple 关系元组。
type Tuple struct {
	// Object 对象（如 document:readme）。
	Object string `json:"object"`
	// Relation 关系（如 viewer/owner/parent）。
	Relation string `json:"relation"`
	// User 主体（如 user:42 / group:eng#member）。
	User string `json:"user"`
}

// String 打印为 `object#relation@user`。
func (t Tuple) String() string {
	return t.Object + "#" + t.Relation + "@" + t.User
}

// parseTupleString 解析 `object#relation@user`。
func parseTupleString(s string) (Tuple, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return Tuple{}, false
	}
	at := strings.Index(s, "@")
	if at < 0 {
		return Tuple{}, false
	}
	objRel := s[:at]
	user := s[at+1:]
	hash := strings.Index(objRel, "#")
	if hash < 0 {
		return Tuple{}, false
	}
	obj := objRel[:hash]
	rel := objRel[hash+1:]
	if obj == "" || rel == "" || user == "" {
		return Tuple{}, false
	}
	return Tuple{Object: obj, Relation: rel, User: user}, true
}

// zanzibarEngine 内存版 Zanzibar 子集引擎。
type zanzibarEngine struct {
	mu sync.RWMutex

	// tuples 全部关系元组（去重由 index 保证）。
	tuples []Tuple
	// index object -> relation -> set(user)
	index map[string]map[string]map[string]struct{}
	// routePolicies 角色 -> [(path, method)]（RBAC 路由映射）。
	routePolicies map[string][]PermissionData
}

// NewZanzibarEngine 创建 Zanzibar 子集引擎。
func NewZanzibarEngine() authzEngine.Engine {
	return &zanzibarEngine{
		index:         make(map[string]map[string]map[string]struct{}),
		routePolicies: make(map[string][]PermissionData),
	}
}

func (e *zanzibarEngine) Name() string {
	return "zanzibar"
}

// SetPolicies 装载策略。
//
// policies 兼容两种形态：
//   - `{"tuples": ["document:readme#viewer@user:42", ...]}` 或 `{"tuples": [Tuple...]}`
//   - 直接 `[]Tuple` / `[]string`
//
// roles 为 `role → []PermissionData`（路由映射），装载后 IsAuthorized 可
// 按 `(subject, action, resource, project)` 做 RBAC 判定。
func (e *zanzibarEngine) SetPolicies(_ context.Context, policies authzEngine.PolicyMap, roles authzEngine.RoleMap) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	e.tuples = nil
	e.index = make(map[string]map[string]map[string]struct{})
	e.routePolicies = make(map[string][]PermissionData)

	if policies != nil {
		if raw, ok := policies["tuples"]; ok {
			e.loadTuplesLocked(raw)
		}
	}

	if roles != nil {
		for role, raw := range roles {
			e.loadRoutePoliciesLocked(role, raw)
		}
	}

	return nil
}

// loadTuplesLocked 装载元组（支持 []Tuple / []string / []interface{}）。
func (e *zanzibarEngine) loadTuplesLocked(raw any) {
	switch v := raw.(type) {
	case []Tuple:
		for _, t := range v {
			e.addTupleLocked(t)
		}
	case []string:
		for _, s := range v {
			if t, ok := parseTupleString(s); ok {
				e.addTupleLocked(t)
			}
		}
	case []any:
		for _, item := range v {
			switch it := item.(type) {
			case Tuple:
				e.addTupleLocked(it)
			case string:
				if t, ok := parseTupleString(it); ok {
					e.addTupleLocked(t)
				}
			case map[string]any:
				e.addTupleLocked(Tuple{
					Object:   toString(it["object"]),
					Relation: toString(it["relation"]),
					User:     toString(it["user"]),
				})
			}
		}
	}
}

// loadRoutePoliciesLocked 装载角色路由策略。
func (e *zanzibarEngine) loadRoutePoliciesLocked(role string, raw any) {
	switch v := raw.(type) {
	case []PermissionData:
		e.routePolicies[role] = append(e.routePolicies[role], v...)
	case []string:
		for _, s := range v {
			if t, ok := parseTupleString(s); ok {
				e.addTupleLocked(t)
			}
		}
	case []any:
		for _, item := range v {
			switch it := item.(type) {
			case PermissionData:
				e.routePolicies[role] = append(e.routePolicies[role], it)
			case map[string]any:
				e.routePolicies[role] = append(e.routePolicies[role], PermissionData{
					Path:   toString(it["path"]),
					Method: toString(it["method"]),
				})
			}
		}
	}
}

func toString(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func (e *zanzibarEngine) addTupleLocked(t Tuple) {
	if t.Object == "" || t.Relation == "" || t.User == "" {
		return
	}
	rel, ok := e.index[t.Object]
	if !ok {
		rel = make(map[string]map[string]struct{})
		e.index[t.Object] = rel
	}
	users, ok := rel[t.Relation]
	if !ok {
		users = make(map[string]struct{})
		rel[t.Relation] = users
	}
	if _, exists := users[t.User]; exists {
		return
	}
	users[t.User] = struct{}{}
	e.tuples = append(e.tuples, t)
}

// Check 对象级关系检查：`user` 是否对 `object` 拥有 `relation`。
func (e *zanzibarEngine) Check(user, relation, object string) bool {
	e.mu.RLock()
	defer e.mu.RUnlock()

	visited := make(map[string]struct{})
	return e.checkLocked(user, relation, object, visited)
}

func (e *zanzibarEngine) checkLocked(user, relation, object string, visited map[string]struct{}) bool {
	key := object + "#" + relation + "@" + user
	if _, ok := visited[key]; ok {
		return false
	}
	visited[key] = struct{}{}

	users := e.index[object][relation]

	// 1) 直接命中
	if _, ok := users[user]; ok {
		return true
	}

	// 2) userset / 组展开：`group:eng#member` 形式的主体 → 递归
	for u := range users {
		if hash := strings.Index(u, "#"); hash > 0 {
			groupObj := u[:hash]
			groupRel := u[hash+1:]
			if e.checkLocked(user, groupRel, groupObj, visited) {
				return true
			}
			continue
		}
		// 3) 父级继承：`parent` 关系指向父对象时，递归查父对象的同关系
		if relation == "parent" || u == "" {
			continue
		}
	}

	// 4) parent 继承：object#parent@parent → 查 parent 上的同 relation
	if parents := e.index[object]["parent"]; parents != nil {
		for p := range parents {
			if strings.Contains(p, "#") {
				continue
			}
			if e.checkLocked(user, relation, p, visited) {
				return true
			}
		}
	}

	return false
}

// routeAllowed 按路由映射判定 `(subject, action, resource, project)`。
func (e *zanzibarEngine) routeAllowed(subject authzEngine.Subject, action authzEngine.Action, resource authzEngine.Resource, project authzEngine.Project) bool {
	e.mu.RLock()
	defer e.mu.RUnlock()

	// 支持 `role:<code>` 前缀（与 RBAC 角色编码区分）。
	key := strings.TrimPrefix(string(subject), "role:")
	policies := e.routePolicies[key]
	if len(policies) == 0 {
		policies = e.routePolicies[string(subject)]
	}
	if len(policies) == 0 {
		return false
	}
	for _, p := range policies {
		if p.Method != "" && p.Method != string(action) {
			continue
		}
		if p.Domain != "" && project != "" && p.Domain != string(project) {
			continue
		}
		if pathMatch(p.Path, string(resource)) {
			return true
		}
	}
	return false
}

// pathMatch 简单路径匹配：支持 `*` 通配段（如 `/admin/v1/users/*`）与
// `:param`/`{param}` 占位段。
func pathMatch(pattern, path string) bool {
	if pattern == "" {
		return false
	}
	if pattern == path {
		return true
	}
	// 通配
	if strings.HasSuffix(pattern, "*") {
		return strings.HasPrefix(path, strings.TrimSuffix(pattern, "*"))
	}
	ps := strings.Split(pattern, "/")
	xs := strings.Split(path, "/")
	if len(ps) != len(xs) {
		return false
	}
	for i := range ps {
		if ps[i] == xs[i] {
			continue
		}
		if strings.HasPrefix(ps[i], "{") || strings.HasPrefix(ps[i], ":") {
			continue
		}
		return false
	}
	return true
}

func (e *zanzibarEngine) IsAuthorized(_ context.Context, subject authzEngine.Subject, action authzEngine.Action, resource authzEngine.Resource, project authzEngine.Project) (bool, error) {
	// 先按对象级关系判定：`<resource>#<action>@<subject>` 命中即通过
	// （例如 object=document:readme relation=viewer user=user:42）。
	if e.Check(string(subject), string(action), string(resource)) {
		return true, nil
	}
	// 再按角色路由映射判定（兼容 `role:<code>` 主体前缀）。
	return e.routeAllowed(subject, action, resource, project), nil
}

func (e *zanzibarEngine) ProjectsAuthorized(_ context.Context, subjects authzEngine.Subjects, action authzEngine.Action, resource authzEngine.Resource, projects authzEngine.Projects) (authzEngine.Projects, error) {
	var out authzEngine.Projects
	for _, p := range projects {
		for _, sub := range subjects {
			ok, err := e.IsAuthorized(context.Background(), sub, action, resource, p)
			if err != nil {
				return nil, err
			}
			if ok {
				out = append(out, p)
				break
			}
		}
	}
	return out, nil
}

func (e *zanzibarEngine) FilterAuthorizedPairs(_ context.Context, subjects authzEngine.Subjects, pairs authzEngine.Pairs) (authzEngine.Pairs, error) {
	var out authzEngine.Pairs
	for _, pair := range pairs {
		for _, sub := range subjects {
			ok, err := e.IsAuthorized(context.Background(), sub, pair.Action, pair.Resource, "")
			if err != nil {
				return nil, err
			}
			if ok {
				out = append(out, pair)
				break
			}
		}
	}
	return out, nil
}

func (e *zanzibarEngine) FilterAuthorizedProjects(_ context.Context, _ authzEngine.Subjects) (authzEngine.Projects, error) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	seen := make(map[string]struct{})
	var out authzEngine.Projects
	for _, policies := range e.routePolicies {
		for _, p := range policies {
			if p.Domain == "" {
				continue
			}
			if _, ok := seen[p.Domain]; ok {
				continue
			}
			seen[p.Domain] = struct{}{}
			out = append(out, authzEngine.Project(p.Domain))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out, nil
}

// Tuples 返回当前全部元组（快照，按字符串排序）。
func (e *zanzibarEngine) Tuples() []Tuple {
	e.mu.RLock()
	defer e.mu.RUnlock()
	out := make([]Tuple, len(e.tuples))
	copy(out, e.tuples)
	sort.Slice(out, func(i, j int) bool { return out[i].String() < out[j].String() })
	return out
}

// generateZanzibarTuples 从权限数据提取关系元组。
//
// 约定：PermissionData.Path 若为 `object#relation@user` 形态（Zanzibar 元组），
// 视为一条关系元组；其余仍按路由策略处理。
func (a *Authorizer) generateZanzibarTuples(data PermissionDataMap) []string {
	var tuples []string
	for key, apis := range data {
		for _, api := range apis {
			// 保留键 `zanzibar-tuples` 下的条目全部是元组。
			if key == ZanzibarTuplesKey {
				if t, ok := parseTupleString(api.Path); ok {
					tuples = append(tuples, t.String())
				}
				continue
			}
			if t, ok := parseTupleString(api.Path); ok {
				tuples = append(tuples, t.String())
			}
		}
	}
	return tuples
}

// generateZanzibarRoles 把权限数据转为角色 → 路由策略映射。
func (a *Authorizer) generateZanzibarRoles(data PermissionDataMap) authzEngine.RoleMap {
	roles := make(authzEngine.RoleMap, len(data))
	for roleCode, apis := range data {
		if roleCode == ZanzibarTuplesKey {
			continue
		}
		routes := make([]PermissionData, 0, len(apis))
		for _, api := range apis {
			if _, ok := parseTupleString(api.Path); ok {
				continue
			}
			routes = append(routes, api)
		}
		if len(routes) > 0 {
			roles[roleCode] = routes
		}
	}
	return roles
}
