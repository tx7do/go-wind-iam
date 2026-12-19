package authorizer

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	authzEngine "github.com/tx7do/kratos-authz/engine"
)

// ABAC 条件收窄（P18）。
//
// 语义：RBAC 负责「谁能访问哪个端点」（role → (path, method) 策略），
// ABAC 在此基础上做**条件收窄**——角色授权仍然必要，但还需满足附加条件
// （时间窗、来源 IP、租户、HTTP 方法、请求头、属性比较等）才放行。
//
// 条件来源：策略装载阶段由 Provider 把每个端点的条件表达式写入
// ConditionIndex（按 subject/resource/action 索引）；授权时
// abacAwareAuthorizer 先跑 RBAC，再对命中的条件做求值。
//
// 条件 DSL 见 ParseCondition：支持 `==`、`!=`、`in`、`contains`、`>`、`>=`、`<`、`<=`、
// `between`（时间窗）、`&&`、`||`。任一条件求值为 false 即收窄失败（拒绝）。

// AuthContext 鉴权条件上下文（ABAC 输入属性）。
type AuthContext struct {
	// TenantID 请求所属租户（0 = 平台级/未指定）。
	TenantID int64
	// UserID 请求用户 ID。
	UserID int64
	// Method HTTP 方法（如 GET/POST）。
	Method string
	// Path 请求路径。
	Path string
	// IP 客户端 IP（可选）。
	IP string
	// Time 评估时间（默认 now）。
	Time time.Time
	// Attributes 额外属性（请求头、用户属性等），键为小写。
	Attributes map[string]string
}

// Get 按属性名取条件值；未命中返回空串。
func (c *AuthContext) Get(key string) string {
	if c == nil {
		return ""
	}
	k := strings.ToLower(strings.TrimSpace(key))
	switch k {
	case "tenant_id", "tenantid", "tenant":
		return strconv.FormatInt(c.TenantID, 10)
	case "user_id", "userid", "user", "sub":
		return strconv.FormatInt(c.UserID, 10)
	case "method", "action":
		return c.Method
	case "path", "resource":
		return c.Path
	case "ip", "client_ip":
		return c.IP
	case "time", "now":
		t := c.Time
		if t.IsZero() {
			t = time.Now()
		}
		return t.Format(time.RFC3339)
	case "hour":
		t := c.Time
		if t.IsZero() {
			t = time.Now()
		}
		return strconv.Itoa(t.Hour())
	case "weekday":
		t := c.Time
		if t.IsZero() {
			t = time.Now()
		}
		return strconv.Itoa(int(t.Weekday()))
	}
	if c.Attributes != nil {
		return c.Attributes[k]
	}
	return ""
}

// authContextKey 类型化上下文键，避免与其他包冲突。
type authContextKey struct{}

// WithAuthContext 把 ABAC 上下文注入 ctx。
func WithAuthContext(ctx context.Context, ac *AuthContext) context.Context {
	return context.WithValue(ctx, authContextKey{}, ac)
}

// AuthContextFromContext 从 ctx 取 ABAC 上下文（未注入返回 nil）。
func AuthContextFromContext(ctx context.Context) *AuthContext {
	if ctx == nil {
		return nil
	}
	if v, ok := ctx.Value(authContextKey{}).(*AuthContext); ok {
		return v
	}
	return nil
}

// Condition 一条已解析的条件谓词。
type Condition struct {
	// Field 属性名（小写）。
	Field string
	// Op 运算符：== != in contains > >= < <= between
	Op string
	// Value 比较值（between 时为 `lo,hi`）。
	Value string
}

// String 打印条件（调试用）。
func (c Condition) String() string {
	return fmt.Sprintf("%s %s %s", c.Field, c.Op, c.Value)
}

// parseOne 解析单条条件 `field op value`。
//
// 未知运算符返回 Op="" 的占位条件（Field 为空），求值时恒为假——
// 避免「写错运算符 → 无解析结果 → 恒真放行」的 fail-open 漏洞。
func parseOne(part string) (Condition, bool) {
	part = strings.TrimSpace(part)
	if part == "" {
		return Condition{}, false
	}

	// 按运算符长度优先匹配，避免 `>=` 被 `>` 抢先。
	ops := []string{"==", "!=", ">=", "<=", "in", "contains", "between", ">", "<"}
	for _, op := range ops {
		// 运算符需以空白或字段边界分隔：`field op value`。
		idx := strings.Index(part, " "+op+" ")
		if idx < 0 {
			continue
		}
		field := strings.ToLower(strings.TrimSpace(part[:idx]))
		value := strings.TrimSpace(part[idx+len(op)+2:])
		if field == "" || value == "" {
			return Condition{Field: "", Op: op, Value: ""}, true
		}
		return Condition{Field: field, Op: op, Value: value}, true
	}
	// 无法识别：保留占位，求值恒假（fail-closed）。
	return Condition{Field: "", Op: "", Value: ""}, true
}

// ConditionGroup 一条 OR 分支（内部为 AND 的条件列表）。
type ConditionGroup []Condition

// ParseCondition 解析条件串为条件列表（AND 语义）。
func ParseCondition(expr string) []Condition {
	expr = strings.TrimSpace(expr)
	if expr == "" {
		return nil
	}
	var conds []Condition
	for _, group := range strings.Split(expr, "||") {
		for _, part := range strings.Split(group, "&&") {
			if c, ok := parseOne(strings.TrimSpace(part)); ok {
				conds = append(conds, c)
			}
		}
	}
	return conds
}

// ParseConditionGroups 解析条件串为 OR 组列表：组间 OR，组内 AND。
func ParseConditionGroups(expr string) []ConditionGroup {
	expr = strings.TrimSpace(expr)
	if expr == "" {
		return nil
	}
	var groups []ConditionGroup
	for _, group := range strings.Split(expr, "||") {
		var g ConditionGroup
		for _, part := range strings.Split(group, "&&") {
			if c, ok := parseOne(strings.TrimSpace(part)); ok {
				g = append(g, c)
			}
		}
		if len(g) > 0 {
			groups = append(groups, g)
		}
	}
	return groups
}

// EvaluateCondition 按上下文求值条件列表。
//
// 语义：空条件恒真；列表内为 AND（任一条为假即 false）。
// 未知运算符按不匹配处理（保守拒绝）。
func EvaluateCondition(conds []Condition, ac *AuthContext) bool {
	if len(conds) == 0 {
		return true
	}
	for _, c := range conds {
		if !evalOne(c, ac) {
			return false
		}
	}
	return true
}

// EvaluateConditionExpr 求值条件串（OR 组：任一组内条件全真即通过；空串恒真）。
func EvaluateConditionExpr(expr string, ac *AuthContext) bool {
	groups := ParseConditionGroups(expr)
	if len(groups) == 0 {
		return true
	}
	for _, g := range groups {
		if EvaluateCondition(g, ac) {
			return true
		}
	}
	return false
}

func evalOne(c Condition, ac *AuthContext) bool {
	if c.Field == "" || c.Op == "" {
		return false
	}
	actual := ac.Get(c.Field)
	switch c.Op {
	case "==":
		return actual == c.Value
	case "!=":
		return actual != c.Value
	case "in":
		for _, v := range strings.Split(c.Value, ",") {
			if strings.TrimSpace(v) == actual {
				return true
			}
		}
		return false
	case "contains":
		return strings.Contains(actual, c.Value)
	case "between":
		parts := strings.Split(c.Value, ",")
		if len(parts) != 2 {
			return false
		}
		lo, err1 := strconv.ParseFloat(strings.TrimSpace(parts[0]), 64)
		hi, err2 := strconv.ParseFloat(strings.TrimSpace(parts[1]), 64)
		v, err3 := strconv.ParseFloat(actual, 64)
		if err1 != nil || err2 != nil || err3 != nil {
			return false
		}
		return v >= lo && v <= hi
	case ">", ">=", "<", "<=":
		a, err1 := strconv.ParseFloat(actual, 64)
		b, err2 := strconv.ParseFloat(c.Value, 64)
		if err1 != nil || err2 != nil {
			return false
		}
		switch c.Op {
		case ">":
			return a > b
		case ">=":
			return a >= b
		case "<":
			return a < b
		case "<=":
			return a <= b
		}
	}
	return false
}

// SplitPolicyDomain 把策略行 Domain 字段拆为 (tenantID, condition)。
//
// 约定：Domain 形如 `tenantId|condition`（`|` 分隔）；不含 `|` 时，
// 纯数字视为 tenantID（无附加条件），其余视为条件串（tenantID=0）。
func SplitPolicyDomain(domain string) (tenantID string, condition string) {
	if domain == "" {
		return "", ""
	}
	if i := strings.Index(domain, "|"); i >= 0 {
		return domain[:i], strings.TrimSpace(domain[i+1:])
	}
	if _, err := strconv.ParseInt(domain, 10, 64); err == nil {
		return domain, ""
	}
	return "", domain
}

// ConditionFromPolicy 把策略行的 Domain 解析为条件。
func ConditionFromPolicy(domain string) []Condition {
	_, cond := SplitPolicyDomain(domain)
	return ParseCondition(cond)
}

// IsAuthorizedWithCondition 在 RBAC 判定通过后叠加 ABAC 条件收窄。
//
// 语义：无上下文或无条件 → 直接按 RBAC 结果；有条件 → 必须条件也通过。
func IsAuthorizedWithCondition(
	ctx context.Context,
	engine authzEngine.Authorizer,
	subject authzEngine.Subject,
	action authzEngine.Action,
	resource authzEngine.Resource,
	project authzEngine.Project,
	conditionExpr string,
) (bool, error) {
	allowed, err := engine.IsAuthorized(ctx, subject, action, resource, project)
	if err != nil || !allowed {
		return allowed, err
	}
	if conditionExpr == "" {
		return true, nil
	}
	ac := AuthContextFromContext(ctx)
	if ac == nil {
		// 有条件但无上下文：保守拒绝，避免绕过条件收窄。
		return false, nil
	}
	return EvaluateConditionExpr(conditionExpr, ac), nil
}

// abacAwareAuthorizer 在任意 Authorizer 之上叠加 ABAC 条件收窄。
//
// 包装 authz 中间件使用的引擎：RBAC 判定沿用内层引擎；若该
// (subject, resource, action) 存在挂载的 ABAC 条件（由 Provider 经
// ConditionIndex 装载），则还要求上下文条件通过才放行。
type abacAwareAuthorizer struct {
	inner authzEngine.Authorizer
	// condsFn 动态取条件索引（每次判定时调用）,随 ResetPolicies 的索引
	// 重建保持最新——包装层不再持有构造期快照。
	condsFn func() *ConditionIndex

	// resultCache 条件收窄结果 TTL 缓存（cache_ttl > 0 的策略启用）。
	resultCache *abacResultCache
}

// abacCacheEntry 条件收窄结果缓存条目。
type abacCacheEntry struct {
	allowed bool
	expires time.Time
}

// abacResultCache 收窄结果 TTL 缓存（并发安全;TTL 来自策略 cache_ttl;
// 上限 4096 条,写入时顺带清过期）。
type abacResultCache struct {
	mu      sync.Mutex
	entries map[string]abacCacheEntry
}

func newABACResultCache() *abacResultCache {
	return &abacResultCache{entries: make(map[string]abacCacheEntry)}
}

func (c *abacResultCache) get(key string) (bool, bool) {
	if c == nil {
		return false, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[key]
	if !ok || time.Now().After(e.expires) {
		if ok {
			delete(c.entries, key)
		}
		return false, false
	}
	return e.allowed, true
}

func (c *abacResultCache) put(key string, allowed bool, ttl time.Duration) {
	if c == nil || ttl <= 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	if len(c.entries) >= 4096 {
		for k, e := range c.entries {
			if now.After(e.expires) {
				delete(c.entries, k)
			}
		}
	}
	c.entries[key] = abacCacheEntry{allowed: allowed, expires: now.Add(ttl)}
}

// contextFingerprint 上下文指纹：条件求值随上下文（时间窗/IP/属性）变化,
// 缓存键必须并入这些维度。时间按分钟截断（时间窗条件的最细粒度）。
func contextFingerprint(ac *AuthContext) string {
	if ac == nil {
		return "nil"
	}
	minute := ac.Time.Truncate(time.Minute).Unix()
	attrs := ""
	if len(ac.Attributes) > 0 {
		keys := make([]string, 0, len(ac.Attributes))
		for k := range ac.Attributes {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var b strings.Builder
		for _, k := range keys {
			b.WriteString(k)
			b.WriteByte('=')
			b.WriteString(ac.Attributes[k])
			b.WriteByte(';')
		}
		attrs = b.String()
	}
	return fmt.Sprintf("%d|%d|%s|%s|%s|%d|%s", ac.TenantID, ac.UserID, ac.IP, ac.Method, ac.Path, minute, attrs)
}

// NewABACAwareAuthorizer 包装引擎为「RBAC + ABAC 条件收窄」。
// condsFn 动态取条件索引（每次判定时调用）;传 nil 按空索引处理（无条件直通）。
func NewABACAwareAuthorizer(inner authzEngine.Authorizer, condsFn func() *ConditionIndex) authzEngine.Authorizer {
	if inner == nil {
		return nil
	}
	if condsFn == nil {
		condsFn = func() *ConditionIndex { return nil }
	}
	return &abacAwareAuthorizer{inner: inner, condsFn: condsFn, resultCache: newABACResultCache()}
}

func (a *abacAwareAuthorizer) Name() string {
	return a.inner.Name()
}

func (a *abacAwareAuthorizer) IsAuthorized(ctx context.Context, subject authzEngine.Subject, action authzEngine.Action, resource authzEngine.Resource, project authzEngine.Project) (bool, error) {
	allowed, err := a.inner.IsAuthorized(ctx, subject, action, resource, project)
	if err != nil || !allowed {
		return allowed, err
	}
	return a.checkConditions(ctx, []authzEngine.Subject{subject}, action, resource, project)
}

// checkConditions 对全部主体检查条件：任一主体无条件或条件通过即放行。
// 整组条件都有 cache_ttl 时先查结果缓存（键含上下文指纹,时间按分钟截断）。
func (a *abacAwareAuthorizer) checkConditions(ctx context.Context, subjects []authzEngine.Subject, action authzEngine.Action, resource authzEngine.Resource, project authzEngine.Project) (bool, error) {
	conds := a.condsFn()
	if conds == nil {
		conds = NewConditionIndex()
	}
	ac := AuthContextFromContext(ctx)

	for _, sub := range subjects {
		entries := conds.LookupEntries(string(sub), string(resource), string(action), string(project))
		if len(entries) == 0 {
			return true, nil
		}
		if ac == nil {
			continue
		}

		// TTL：取整组里最小的非零 cache_ttl；任一条为 0（禁缓存）则整组不缓存。
		var ttl time.Duration
		cacheable := true
		for _, e := range entries {
			if e.TTL <= 0 {
				cacheable = false
				break
			}
			d := time.Duration(e.TTL) * time.Second
			if ttl == 0 || d < ttl {
				ttl = d
			}
		}
		cacheKey := ""
		if cacheable && ttl > 0 {
			cacheKey = string(sub) + "\x00" + string(resource) + "\x00" + string(action) + "\x00" + string(project) + "\x00" + contextFingerprint(ac)
			if allowed, hit := a.resultCache.get(cacheKey); hit {
				return allowed, nil
			}
		}

		ok := true
		for _, e := range entries {
			if !EvaluateConditionExpr(e.Expr, ac) {
				ok = false
				break
			}
		}
		if cacheable && ttl > 0 {
			a.resultCache.put(cacheKey, ok, ttl)
		}
		if ok {
			return true, nil
		}
	}
	return false, nil
}

func (a *abacAwareAuthorizer) ProjectsAuthorized(ctx context.Context, subjects authzEngine.Subjects, action authzEngine.Action, resource authzEngine.Resource, projects authzEngine.Projects) (authzEngine.Projects, error) {
	allowed, err := a.inner.ProjectsAuthorized(ctx, subjects, action, resource, projects)
	if err != nil {
		return nil, err
	}
	var out authzEngine.Projects
	for _, p := range allowed {
		ok, err := a.checkConditions(ctx, []authzEngine.Subject(subjects), action, resource, authzEngine.Project(p))
		if err != nil {
			return nil, err
		}
		if ok {
			out = append(out, p)
		}
	}
	return out, nil
}

func (a *abacAwareAuthorizer) FilterAuthorizedPairs(ctx context.Context, subjects authzEngine.Subjects, pairs authzEngine.Pairs) (authzEngine.Pairs, error) {
	allowed, err := a.inner.FilterAuthorizedPairs(ctx, subjects, pairs)
	if err != nil {
		return nil, err
	}
	var out authzEngine.Pairs
	for _, pair := range allowed {
		ok, err := a.checkConditions(ctx, []authzEngine.Subject(subjects), pair.Action, pair.Resource, "")
		if err != nil {
			return nil, err
		}
		if ok {
			out = append(out, pair)
		}
	}
	return out, nil
}

func (a *abacAwareAuthorizer) FilterAuthorizedProjects(ctx context.Context, subjects authzEngine.Subjects) (authzEngine.Projects, error) {
	return a.inner.FilterAuthorizedProjects(ctx, subjects)
}

// ConditionEntry 一条条件及其结果缓存 TTL（秒;0=禁缓存）。
type ConditionEntry struct {
	Expr string
	TTL  uint32
}

// ConditionIndex 条件索引：按 (subject, resource, action) 查 ABAC 条件表达式。
type ConditionIndex struct {
	// entries 键为 subject\x00resource\x00action\x00project，值为条件列表。
	entries map[string][]ConditionEntry
	// byKey 键为 resource\x00action\x00project（忽略主体，用于无 subject 命中的兜底）。
	byKey map[string][]ConditionEntry
}

// NewConditionIndex 创建空索引。
func NewConditionIndex() *ConditionIndex {
	return &ConditionIndex{
		entries: make(map[string][]ConditionEntry),
		byKey:   make(map[string][]ConditionEntry),
	}
}

// Add 注册一条条件（ttl = 该策略的结果缓存秒数,0=禁缓存）；
// 同一键多条条件以 AND 关系并存。
func (c *ConditionIndex) Add(subject, resource, action, project, expr string, ttl uint32) {
	if expr == "" {
		return
	}
	entry := ConditionEntry{Expr: expr, TTL: ttl}
	k := subject + "\x00" + resource + "\x00" + action + "\x00" + project
	c.entries[k] = append(c.entries[k], entry)
	ck := resource + "\x00" + action + "\x00" + project
	c.byKey[ck] = append(c.byKey[ck], entry)
}

// Lookup 查某主体在 (resource, action, project) 上的条件表达式。
// 先按主体精确查，再退到按资源+动作查（角色粒度条件）。
func (c *ConditionIndex) Lookup(subject, resource, action, project string) []string {
	entries := c.LookupEntries(subject, resource, action, project)
	if len(entries) == 0 {
		return nil
	}
	exprs := make([]string, 0, len(entries))
	for _, e := range entries {
		exprs = append(exprs, e.Expr)
	}
	return exprs
}

// LookupEntries 查条件（含 TTL），解析顺序同 Lookup。
func (c *ConditionIndex) LookupEntries(subject, resource, action, project string) []ConditionEntry {
	if c == nil {
		return nil
	}
	if entries := c.entries[subject+"\x00"+resource+"\x00"+action+"\x00"+project]; len(entries) > 0 {
		return entries
	}
	if entries := c.entries[subject+"\x00"+resource+"\x00"+action+"\x00"+"*"]; len(entries) > 0 {
		return entries
	}
	return c.byKey[resource+"\x00"+action+"\x00"+project]
}

// Empty 索引是否为空。
func (c *ConditionIndex) Empty() bool {
	return c == nil || len(c.entries) == 0
}
