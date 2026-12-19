package hook

import (
	"gopkg.in/yaml.v3"
)

// parseYAMLMap 把 YAML 文本解析成通用 map（键为 string）。
func parseYAMLMap(raw []byte) (map[string]any, error) {
	var doc map[string]any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	if doc == nil {
		doc = map[string]any{}
	}
	return doc, nil
}

// marshalYAMLMap 把通用 map 序列化成 YAML 文本。
func marshalYAMLMap(doc map[string]any) ([]byte, error) {
	return yaml.Marshal(doc)
}
