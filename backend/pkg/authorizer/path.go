package authorizer

import (
	"regexp"
	"strings"
	"unicode"
)

// pathParamRe 匹配路由模板里的 {param} 占位符。
var pathParamRe = regexp.MustCompile(`\{[^}]*\}`)

// CanonicalizePathTemplate 规范化路由路径模板：把 {camelCase} 路径参数统一
// 折算成 {snake_case}。授权精确匹配的两侧来自不同生成器——运行时 mux 模板
// 用 proto 字段名（如 {user_id}），OpenAPI→sys_apis 同步链用 json_name
// （如 {userId}）——历史数据两种拼写并存，rego 逐字比较恒不命中导致 403。
// 两侧装载前都过本函数即可同形；对无占位符或已是 snake_case 的路径是恒等变换。
func CanonicalizePathTemplate(path string) string {
	if !strings.Contains(path, "{") {
		return path
	}
	return pathParamRe.ReplaceAllStringFunc(path, func(p string) string {
		name := p[1 : len(p)-1]
		return "{" + camelToSnake(name) + "}"
	})
}

// camelToSnake 驼峰转下划线（userId→user_id、typeName→type_name）。
func camelToSnake(s string) string {
	if s == "" {
		return s
	}
	var b strings.Builder
	runes := []rune(s)
	for i, r := range runes {
		if unicode.IsUpper(r) {
			if i > 0 {
				b.WriteByte('_')
			}
			b.WriteRune(unicode.ToLower(r))
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}
