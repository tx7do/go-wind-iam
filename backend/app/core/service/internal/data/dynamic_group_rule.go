package data

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	identityV1 "go-wind-iam/api/gen/go/identity/service/v1"
)

// DynamicGroupRule 动态组成员规则。
//
//	{
//	  "match": "all",                     // all=全部条件满足（与），any=任一条件满足（或）
//	  "conditions": [
//	    {"field": "org_unit_id", "op": "in", "value": [1, 2]},
//	    {"field": "email",       "op": "endswith", "value": "@example.com"}
//	  ]
//	}
//
// 支持字段（用户属性）：id / username / nickname / realname / email / mobile /
// telephone / status / gender / org_unit_id(s) / position_id(s) / role_id(s) / tenant_id；
// 以及嵌套组（P20 补强）：in_group（用户是否为某动态组成员,成员资格来自
// 已物化的 DYNAMIC 角色绑定,不递归展开——循环引用经多次重算自然收敛）。
// 支持运算符：eq / ne / in / not_in / contains / starts_with / ends_with /
// exists / gt / gte / lt / lte / regex。
type DynamicGroupRule struct {
	MatchMode  string                      `json:"match"`
	Conditions []DynamicGroupRuleCondition `json:"conditions"`
}

// GroupMembershipResolver 用户的动态组成员资格（组编码列表）。
// 返回 nil/空 = 用户不属于任何动态组;由服务层按已物化绑定实现。
type GroupMembershipResolver func(userID, tenantID int64) []string

// DynamicGroupRuleCondition 单条属性谓词。
type DynamicGroupRuleCondition struct {
	Field string      `json:"field"`
	Op    string      `json:"op"`
	Value interface{} `json:"value"`
}

// ParseDynamicGroupRule 解析并校验规则 JSON。
func ParseDynamicGroupRule(raw string) (*DynamicGroupRule, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, fmt.Errorf("rule is empty")
	}

	rule := &DynamicGroupRule{}
	if err := json.Unmarshal([]byte(raw), rule); err != nil {
		return nil, fmt.Errorf("invalid rule json: %w", err)
	}

	if len(rule.Conditions) == 0 {
		return nil, fmt.Errorf("rule has no conditions")
	}

	switch strings.ToLower(strings.TrimSpace(rule.MatchMode)) {
	case "", "all":
		rule.MatchMode = "all"
	case "any":
		rule.MatchMode = "any"
	default:
		return nil, fmt.Errorf("unsupported match: %s", rule.MatchMode)
	}

	for i := range rule.Conditions {
		c := &rule.Conditions[i]
		c.Field = strings.ToLower(strings.TrimSpace(c.Field))
		c.Op = strings.ToLower(strings.TrimSpace(c.Op))
		if c.Field == "" {
			return nil, fmt.Errorf("condition[%d]: field is required", i)
		}
		if !isDynamicGroupFieldSupported(c.Field) {
			return nil, fmt.Errorf("condition[%d]: unsupported field %s", i, c.Field)
		}
		if !isDynamicGroupOpSupported(c.Op) {
			return nil, fmt.Errorf("condition[%d]: unsupported op %s", i, c.Op)
		}
	}

	return rule, nil
}

// dynamicGroupFieldAlias 字段别名归一化。
var dynamicGroupFieldAlias = map[string]string{
	"org_unit_id":   "org_unit_ids",
	"org_unit_ids":  "org_unit_ids",
	"orgunit":       "org_unit_ids",
	"org_units":     "org_unit_ids",
	"position_id":   "position_ids",
	"position_ids":  "position_ids",
	"position":      "position_ids",
	"role_id":       "role_ids",
	"role_ids":      "role_ids",
	"role":          "role_ids",
	"in_group":      "in_group_codes",
	"in_groups":     "in_group_codes",
	"group_codes":   "in_group_codes",
	"dynamic_group": "in_group_codes",
	"email":         "email",
	"username":      "username",
	"nickname":      "nickname",
	"realname":      "realname",
	"mobile":        "mobile",
	"telephone":     "telephone",
	"status":        "status",
	"gender":        "gender",
	"id":            "id",
	"tenant_id":     "tenant_id",
}

func isDynamicGroupFieldSupported(field string) bool {
	_, ok := dynamicGroupFieldAlias[field]
	return ok
}

func isDynamicGroupOpSupported(op string) bool {
	switch op {
	case "eq", "ne", "in", "not_in", "contains", "starts_with", "ends_with",
		"exists", "gt", "gte", "lt", "lte", "regex":
		return true
	}
	return false
}

// normalizeField 把字段别名归一化为标准字段名。
func normalizeField(field string) string {
	if v, ok := dynamicGroupFieldAlias[strings.ToLower(strings.TrimSpace(field))]; ok {
		return v
	}
	return strings.ToLower(strings.TrimSpace(field))
}

// Matches 判断用户是否命中规则。用户为 nil 时不命中（fail-closed）。
// 不注入成员解析器：in_group 条件按「字段不存在」处理（不命中）。
func (r *DynamicGroupRule) Matches(user *identityV1.User) bool {
	return r.MatchesWithResolver(user, nil)
}

// MatchesWithResolver 判断用户是否命中规则（resolver 供嵌套组条件取成员资格;
// 可为 nil,此时 in_group 条件视为字段缺失）。
func (r *DynamicGroupRule) MatchesWithResolver(user *identityV1.User, resolver GroupMembershipResolver) bool {
	if r == nil || user == nil || len(r.Conditions) == 0 {
		return false
	}

	matched := 0
	for i := range r.Conditions {
		if r.Conditions[i].MatchesWithResolver(user, resolver) {
			matched++
		}
	}

	if r.MatchMode == "any" {
		return matched > 0
	}
	return matched == len(r.Conditions)
}

// Matches 单条谓词求值（无嵌套组解析器）。
func (c *DynamicGroupRuleCondition) Matches(user *identityV1.User) bool {
	return c.MatchesWithResolver(user, nil)
}

// MatchesWithResolver 单条谓词求值（嵌套组条件经 resolver 取用户所在组编码）。
func (c *DynamicGroupRuleCondition) MatchesWithResolver(user *identityV1.User, resolver GroupMembershipResolver) bool {
	if normalizeField(c.Field) == "in_group_codes" {
		return c.matchesInGroup(user, resolver)
	}
	values := userFieldValues(user, normalizeField(c.Field))
	if len(values) == 0 {
		// exists 语义：字段不存在时返回 false；ne 语义：字段不存在视为不相等
		return c.Op == "ne" && c.Value != nil
	}

	switch c.Op {
	case "exists":
		return boolValue(c.Value)
	case "eq":
		want := scalarString(c.Value)
		for _, v := range values {
			if v == want {
				return true
			}
		}
		return false
	case "ne":
		want := scalarString(c.Value)
		for _, v := range values {
			if v == want {
				return false
			}
		}
		return true
	case "in":
		wants := stringSet(c.Value)
		for _, v := range values {
			if _, ok := wants[v]; ok {
				return true
			}
		}
		return false
	case "not_in":
		wants := stringSet(c.Value)
		for _, v := range values {
			if _, ok := wants[v]; ok {
				return false
			}
		}
		return true
	case "contains":
		want := scalarString(c.Value)
		for _, v := range values {
			if strings.Contains(v, want) {
				return true
			}
		}
		return false
	case "starts_with":
		want := scalarString(c.Value)
		for _, v := range values {
			if strings.HasPrefix(v, want) {
				return true
			}
		}
		return false
	case "ends_with":
		want := scalarString(c.Value)
		for _, v := range values {
			if strings.HasSuffix(v, want) {
				return true
			}
		}
		return false
	case "gt", "gte", "lt", "lte":
		want, ok := floatValue(c.Value)
		if !ok {
			return false
		}
		for _, v := range values {
			got, err := strconv.ParseFloat(v, 64)
			if err != nil {
				continue
			}
			switch c.Op {
			case "gt":
				if got > want {
					return true
				}
			case "gte":
				if got >= want {
					return true
				}
			case "lt":
				if got < want {
					return true
				}
			case "lte":
				if got <= want {
					return true
				}
			}
		}
		return false
	case "regex":
		// 规则表达式编译失败视为不命中（避免脏规则放行）
		re, err := regexp.Compile(scalarString(c.Value))
		if err != nil {
			return false
		}
		for _, v := range values {
			if re.MatchString(v) {
				return true
			}
		}
		return false
	}

	return false
}

// userFieldValues 取用户属性值（多值字段返回多个元素）。
func userFieldValues(user *identityV1.User, field string) []string {
	if user == nil {
		return nil
	}

	switch field {
	case "id":
		if user.GetId() > 0 {
			return []string{strconv.FormatInt(user.GetId(), 10)}
		}
	case "tenant_id":
		if user.GetTenantId() > 0 {
			return []string{strconv.FormatInt(user.GetTenantId(), 10)}
		}
	case "username":
		if v := user.GetUsername(); v != "" {
			return []string{v}
		}
	case "nickname":
		if v := user.GetNickname(); v != "" {
			return []string{v}
		}
	case "realname":
		if v := user.GetRealname(); v != "" {
			return []string{v}
		}
	case "email":
		if v := user.GetEmail(); v != "" {
			return []string{v}
		}
	case "mobile":
		if v := user.GetMobile(); v != "" {
			return []string{v}
		}
	case "telephone":
		if v := user.GetTelephone(); v != "" {
			return []string{v}
		}
	case "status":
		return []string{user.GetStatus().String()}
	case "gender":
		return []string{user.GetGender().String()}
	case "org_unit_ids":
		return int64SliceToStrings(user.GetOrgUnitIds())
	case "position_ids":
		return int64SliceToStrings(user.GetPositionIds())
	case "role_ids":
		return int64SliceToStrings(user.GetRoleIds())
	}

	return nil
}

func int64SliceToStrings(ids []int64) []string {
	if len(ids) == 0 {
		return nil
	}
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		out = append(out, strconv.FormatInt(id, 10))
	}
	return out
}

// scalarString 把 JSON 标量转成字符串。
func scalarString(v interface{}) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	case bool:
		return strconv.FormatBool(t)
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	case int:
		return strconv.Itoa(t)
	case int64:
		return strconv.FormatInt(t, 10)
	case json.Number:
		return t.String()
	default:
		return fmt.Sprintf("%v", v)
	}
}

// stringSet 把 JSON 值（标量或数组）转成字符串集合。
func stringSet(v interface{}) map[string]struct{} {
	out := make(map[string]struct{})
	switch t := v.(type) {
	case []interface{}:
		for _, item := range t {
			out[scalarString(item)] = struct{}{}
		}
	default:
		out[scalarString(v)] = struct{}{}
	}
	return out
}

func floatValue(v interface{}) (float64, bool) {
	switch t := v.(type) {
	case float64:
		return t, true
	case int:
		return float64(t), true
	case int64:
		return float64(t), true
	case json.Number:
		f, err := t.Float64()
		return f, err == nil
	case string:
		f, err := strconv.ParseFloat(t, 64)
		return f, err == nil
	}
	return 0, false
}

func boolValue(v interface{}) bool {
	switch t := v.(type) {
	case bool:
		return t
	case string:
		return t == "true" || t == "1"
	case float64:
		return t != 0
	}
	return false
}

// matchesInGroup 嵌套组条件求值：用户属于 value 指定的动态组之一（eq/in 语义）。
// 成员资格来自已物化的 DYNAMIC 角色绑定（resolvers 由服务层注入）;
// 解析器缺失或查询为空时按不命中处理。
func (c *DynamicGroupRuleCondition) matchesInGroup(user *identityV1.User, resolver GroupMembershipResolver) bool {
	if user == nil || resolver == nil {
		return false
	}
	codes := resolver(user.GetId(), user.GetTenantId())
	if len(codes) == 0 {
		return false
	}
	wants := stringSet(c.Value)
	for _, code := range codes {
		if _, ok := wants[code]; ok {
			// eq 语义：用户任一所在组等于目标即命中
			if c.Op == "eq" || c.Op == "in" {
				return true
			}
		}
	}
	// not_in：用户不在目标组中
	if c.Op == "not_in" {
		for _, code := range codes {
			if _, ok := wants[code]; ok {
				return false
			}
		}
		return true
	}
	return false
}
