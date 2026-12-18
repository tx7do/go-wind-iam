// Package scim 实现 SCIM 2.0（RFC 7643 资源模型 / RFC 7644 协议）的最小可用子集。
//
// 只覆盖企业目录同步场景真正用到的部分：
//   - 资源：User、Group（以及 ListResponse / Error / PatchOp）
//   - 操作：GET 单条、GET 列表（filter/startIndex/count）、POST 创建、
//     PUT 全量替换、PATCH 局部更新、DELETE 删除
//   - 过滤：仅支持等值匹配（userName eq "..."、externalId eq "..."、displayName eq "..."），
//     足以满足 Okta / Azure AD / Entra ID 的存量对账需求
//
// 不实现：复杂过滤表达式、排序、ETag/版本协商、/Bulk、/Me、/ServiceProviderConfig 之外的发现端点。
package scim

import (
	"encoding/json"
	"strings"
)

// ContentType SCIM 2.0 媒体类型。
const ContentType = "application/scim+json"

// Schema 命名空间。
const (
	// SchemaUser RFC 7643 §4.1 核心用户 schema
	SchemaUser = "urn:ietf:params:scim:schemas:core:2.0:User"
	// SchemaGroup RFC 7643 §4.2 核心组 schema
	SchemaGroup = "urn:ietf:params:scim:schemas:core:2.0:Group"
	// SchemaListResponse 列表响应 schema
	SchemaListResponse = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
	// SchemaError 错误响应 schema
	SchemaError = "urn:ietf:params:scim:api:messages:2.0:Error"
	// SchemaPatchOp PATCH 请求 schema
	SchemaPatchOp = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
)

// 错误类型（RFC 7644 §3.12）。
const (
	ErrTypeInvalidFilter = "invalidFilter"
	ErrTypeTooMany       = "tooMany"
	ErrTypeUniqueness    = "uniqueness"
	ErrTypeMutability    = "mutability"
	ErrTypeInvalidSyntax = "invalidSyntax"
	ErrTypeInvalidValue  = "invalidValue"
	ErrTypeInvalidPath   = "invalidPath"
	ErrTypeNoTarget      = "noTarget"
	ErrTypeInvalidBody   = "invalidBody"
	ErrTypeInvalidVer    = "invalidVers"
	ErrTypeSensitive     = "sensitive"
)

// ListResponse SCIM 列表响应包装。
type ListResponse[T any] struct {
	Schemas      []string `json:"schemas"`
	TotalResults int      `json:"totalResults"`
	StartIndex   int      `json:"startIndex"`
	ItemsPerPage int      `json:"itemsPerPage"`
	Resources    []T      `json:"Resources"`
}

// NewListResponse 构造列表响应（分页语义对齐 RFC 7644 §3.4.2.4）。
func NewListResponse[T any](items []T, total, startIndex, count int) *ListResponse[T] {
	if items == nil {
		items = []T{}
	}
	return &ListResponse[T]{
		Schemas:      []string{SchemaListResponse},
		TotalResults: total,
		StartIndex:   startIndex,
		ItemsPerPage: len(items),
		Resources:    items,
	}
}

// Error SCIM 错误响应。
type Error struct {
	Schemas []string `json:"schemas"`
	Detail  string   `json:"detail"`
	Status  string   `json:"status"`
	ScimTyp string   `json:"scimType,omitempty"`
}

// NewError 构造错误响应。
func NewError(status string, detail string, scimType string) *Error {
	return &Error{
		Schemas: []string{SchemaError},
		Detail:  detail,
		Status:  status,
		ScimTyp: scimType,
	}
}

// Name 用户姓名字段（RFC 7643 §4.1.2）。
type Name struct {
	Formatted  string `json:"formatted,omitempty"`
	FamilyName string `json:"familyName,omitempty"`
	GivenName  string `json:"givenName,omitempty"`
	MiddleName string `json:"middleName,omitempty"`
	Honorific  string `json:"honorificPrefix,omitempty"`
	Suffix     string `json:"honorificSuffix,omitempty"`
}

// Email 用户邮箱（RFC 7643 §4.1.2，支持 primary/type）。
type Email struct {
	Value   string `json:"value"`
	Type    string `json:"type,omitempty"`
	Primary bool   `json:"primary,omitempty"`
}

// Meta 资源元信息。
type Meta struct {
	ResourceType string `json:"resourceType,omitempty"`
	Created      string `json:"created,omitempty"`
	LastModified string `json:"lastModified,omitempty"`
	Location     string `json:"location,omitempty"`
	Version      string `json:"version,omitempty"`
}

// User SCIM 2.0 User 资源。
type User struct {
	Schemas []string `json:"schemas"`

	ID           string        `json:"id,omitempty"`
	ExternalID   string        `json:"externalId,omitempty"`
	UserName     string        `json:"userName"`
	Name         *Name         `json:"name,omitempty"`
	DisplayName  string        `json:"displayName,omitempty"`
	NickName     string        `json:"nickName,omitempty"`
	Title        string        `json:"title,omitempty"`
	Emails       []Email       `json:"emails,omitempty"`
	PhoneNumbers []PhoneNumber `json:"phoneNumbers,omitempty"`
	Active       *bool         `json:"active,omitempty"`
	Locale       string        `json:"locale,omitempty"`
	Meta         *Meta         `json:"meta,omitempty"`
}

// PhoneNumber 用户电话。
type PhoneNumber struct {
	Value   string `json:"value"`
	Type    string `json:"type,omitempty"`
	Primary bool   `json:"primary,omitempty"`
}

// GroupMember 组成员。
type GroupMember struct {
	Value   string `json:"value"`
	Display string `json:"display,omitempty"`
	Type    string `json:"type,omitempty"`
	Ref     string `json:"$ref,omitempty"`
}

// Group SCIM 2.0 Group 资源。
type Group struct {
	Schemas     []string      `json:"schemas"`
	ID          string        `json:"id,omitempty"`
	ExternalID  string        `json:"externalId,omitempty"`
	DisplayName string        `json:"displayName"`
	Members     []GroupMember `json:"members,omitempty"`
	Meta        *Meta         `json:"meta,omitempty"`
}

// PatchOp PATCH 请求体（RFC 7644 §3.5.2）。
type PatchOp struct {
	Schemas []string    `json:"schemas"`
	Ops     []PatchOpOp `json:"Operations"`
}

// PatchOpOp 单个 PATCH 操作。
type PatchOpOp struct {
	Op    string          `json:"op"`
	Path  string          `json:"path,omitempty"`
	Value json.RawMessage `json:"value,omitempty"`
}

// Supported 判断是否被支持的 patch op 动作（add/replace/remove，大小写不敏感）。
func (p PatchOpOp) Supported() bool {
	switch strings.ToLower(strings.TrimSpace(p.Op)) {
	case "add", "replace", "remove":
		return true
	}
	return false
}

// NormalizePath 归一化 PATCH path：去掉 schema 前缀、去掉数组下标、转小写首字母。
//
//	"urn:ietf:params:scim:schemas:core:2.0:User:userName" -> "userName"
//	"emails[type eq \"work\"].value"                      -> "emails.value"
func NormalizePath(path string) string {
	p := strings.TrimSpace(path)
	if p == "" {
		return ""
	}
	if idx := strings.LastIndex(p, ":"); idx >= 0 {
		p = p[idx+1:]
	}
	// 去掉数组下标 [ ... ]
	if i := strings.Index(p, "["); i >= 0 {
		if j := strings.Index(p[i:], "]"); j >= 0 {
			p = p[:i] + p[i+j+1:]
		}
	}
	p = strings.TrimPrefix(p, ".")
	return strings.TrimSpace(p)
}

// ParseFilter 解析等值过滤表达式，返回 (属性名, 值, 是否合法)。
//
// 仅支持 `attr eq "value"` 形态，属性名大小写不敏感。
func ParseFilter(filter string) (attr, value string, ok bool) {
	f := strings.TrimSpace(filter)
	if f == "" {
		return "", "", false
	}
	// 找 " eq " 关键字（大小写不敏感）
	lower := strings.ToLower(f)
	idx := strings.Index(lower, " eq ")
	if idx < 0 {
		return "", "", false
	}
	attr = strings.TrimSpace(f[:idx])
	rest := strings.TrimSpace(f[idx+4:])
	if attr == "" || rest == "" {
		return "", "", false
	}
	// 去掉首尾引号
	value = strings.Trim(rest, `"`)
	return attr, value, true
}

// BuildLocation 构造资源 Location。
func BuildLocation(basePath, resourceType, id string) string {
	return strings.TrimSuffix(basePath, "/") + "/" + resourceType + "/" + id
}
