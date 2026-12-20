// Package yamlpatch 提供「保注释的 YAML 配置段写入」。
//
// authenticator.yaml 承载大量运维文档注释；既往风控/钩子/周期任务/密码策略
// 各配置存储的 Save 走 map 反序列化再 yaml.Marshal 的路子，会把整份文件的
// 注释全部抹掉。本包基于 yaml.Node 原位改写：只替换目标段节点，其余节点
// （连同其头注释/行注释）原样保留。
package yamlpatch

import (
	"bytes"
	"fmt"

	"gopkg.in/yaml.v3"
)

const rootKey = "authenticator"

// SetSection 把 raw（整份 YAML 文本）中 authenticator.<key> 段替换为 value
// （不存在则追加），返回改写后的全文。注释与未触碰的节点保持原样。
func SetSection(raw []byte, key string, value any) ([]byte, error) {
	if key == "" {
		return nil, fmt.Errorf("yamlpatch: section key is empty")
	}

	var root yaml.Node
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := yaml.Unmarshal(raw, &root); err != nil {
			return nil, fmt.Errorf("yamlpatch: parse config failed: %w", err)
		}
	}
	if root.Kind == 0 {
		// 空文件：构造 document → mapping
		root.Kind = yaml.DocumentNode
		mapping := &yaml.Node{Kind: yaml.MappingNode}
		root.Content = []*yaml.Node{mapping}
	}
	if root.Kind != yaml.DocumentNode || len(root.Content) == 0 {
		return nil, fmt.Errorf("yamlpatch: unexpected document structure")
	}
	doc := root.Content[0]
	if doc.Kind != yaml.MappingNode {
		// 顶层不是映射（如纯注释文件）：注释保留在头注释里，正文按新映射重建
		doc = &yaml.Node{Kind: yaml.MappingNode, HeadComment: doc.HeadComment}
		root.Content[0] = doc
	}

	mapping := doc
	secValue, err := marshalNode(value)
	if err != nil {
		return nil, err
	}

	// authenticator 段（本包服务的配置文件正文都以 authenticator 开头）
	_, idx := child(mapping, rootKey)
	if idx < 0 {
		keyNode := &yaml.Node{Kind: yaml.ScalarNode, Value: rootKey}
		authMapping := &yaml.Node{Kind: yaml.MappingNode}
		mapping.Content = append(mapping.Content, keyNode, authMapping)
		idx = len(mapping.Content) - 2
	}
	secRoot := mapping.Content[idx+1]
	if secRoot == nil || secRoot.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("yamlpatch: %s is not a mapping", rootKey)
	}
	rootNode := secRoot

	// 目标段写入（存在即原位替换 value 节点，键节点连同其注释保留）
	_, idx = child(rootNode, key)
	if idx < 0 {
		keyNode := &yaml.Node{Kind: yaml.ScalarNode, Value: key}
		rootNode.Content = append(rootNode.Content, keyNode, secValue)
	} else {
		rootNode.Content[idx+1] = secValue
	}

	var out bytes.Buffer
	enc := yaml.NewEncoder(&out)
	enc.SetIndent(2)
	if err := enc.Encode(&root); err != nil {
		_ = enc.Close()
		return nil, fmt.Errorf("yamlpatch: marshal config failed: %w", err)
	}
	if err := enc.Close(); err != nil {
		return nil, fmt.Errorf("yamlpatch: flush config failed: %w", err)
	}
	return out.Bytes(), nil
}

// child 在 mapping 节点的键列表里找 key，返回 (键节点, 键的下标)；找不到返回 (nil, -1)。
// MappingNode.Content 结构为 [k1, v1, k2, v2, ...]。
func child(mapping *yaml.Node, key string) (*yaml.Node, int) {
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		if k := mapping.Content[i]; k != nil && k.Value == key {
			return k, i
		}
	}
	return nil, -1
}

// marshalNode 把 value 编码成 yaml.Node（段内容整体替换用）。
func marshalNode(value any) (*yaml.Node, error) {
	var n yaml.Node
	if err := n.Encode(value); err != nil {
		return nil, fmt.Errorf("yamlpatch: encode section failed: %w", err)
	}
	return &n, nil
}
