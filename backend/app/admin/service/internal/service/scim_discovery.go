package service

import (
	"github.com/go-kratos/kratos/v2/transport/http"

	"go-wind-iam/pkg/scim"
)

// SCIM 2.0 发现端点（RFC 7644 §4）。
//
// Okta / Azure AD / Entra ID 在配置 SCIM 连接器时会先拉
// /ServiceProviderConfig、/ResourceTypes、/Schemas 判断服务端能力。

func (s *ScimService) handleServiceProviderConfig(ctx http.Context) error {
	if _, ok := s.authenticate(ctx); !ok {
		return nil
	}

	return s.writeScimJSON(ctx, 200, map[string]any{
		"schemas":          []string{"urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"},
		"documentationUri": "https://github.com/go-wind-iam",
		"patch":            map[string]any{"supported": true},
		"bulk":             map[string]any{"supported": false, "maxOperations": 0, "maxPayloadSize": 0},
		"filter":           map[string]any{"supported": true, "maxResults": 200},
		"changePassword":   map[string]any{"supported": false},
		"sort":             map[string]any{"supported": false},
		"etag":             map[string]any{"supported": false},
		"authenticationSchemes": []map[string]any{
			{
				"type":        "oauthbearertoken",
				"name":        "OAuth Bearer Token",
				"description": "SCIM Token via Authorization: Bearer <token>",
				"primary":     true,
			},
		},
		"meta": map[string]any{
			"resourceType": "ServiceProviderConfig",
			"location":     "/scim/v2/ServiceProviderConfig",
		},
	})
}

func (s *ScimService) handleResourceTypes(ctx http.Context) error {
	if _, ok := s.authenticate(ctx); !ok {
		return nil
	}

	types := []map[string]any{
		{
			"schemas":          []string{"urn:ietf:params:scim:schemas:core:2.0:ResourceType"},
			"id":               "User",
			"name":             "User",
			"endpoint":         "/Users",
			"description":      "User Account",
			"schema":           scim.SchemaUser,
			"schemaExtensions": []map[string]any{},
			"meta": map[string]any{
				"resourceType": "ResourceType",
				"location":     scim.BuildLocation("/scim/v2", "ResourceTypes", "User"),
			},
		},
		{
			"schemas":          []string{"urn:ietf:params:scim:schemas:core:2.0:ResourceType"},
			"id":               "Group",
			"name":             "Group",
			"endpoint":         "/Groups",
			"description":      "Group",
			"schema":           scim.SchemaGroup,
			"schemaExtensions": []map[string]any{},
			"meta": map[string]any{
				"resourceType": "ResourceType",
				"location":     scim.BuildLocation("/scim/v2", "ResourceTypes", "Group"),
			},
		},
	}

	return s.writeScimJSON(ctx, 200, scim.NewListResponse(types, len(types), 1, len(types)))
}

func (s *ScimService) handleSchemas(ctx http.Context) error {
	if _, ok := s.authenticate(ctx); !ok {
		return nil
	}

	schemas := []map[string]any{
		{
			"schemas":     []string{"urn:ietf:params:scim:schemas:core:2.0:Schema"},
			"id":          scim.SchemaUser,
			"name":        "User",
			"description": "User Account",
			"attributes": []map[string]any{
				{"name": "userName", "type": "string", "multiValued": false, "required": true, "caseExact": false, "mutability": "readWrite", "returned": "default", "uniqueness": "server"},
				{"name": "displayName", "type": "string", "multiValued": false, "required": false, "mutability": "readWrite", "returned": "default"},
				{"name": "externalId", "type": "string", "multiValued": false, "required": false, "mutability": "readWrite", "returned": "default"},
				{"name": "active", "type": "boolean", "multiValued": false, "required": false, "mutability": "readWrite", "returned": "default"},
				{"name": "emails", "type": "complex", "multiValued": true, "required": false, "mutability": "readWrite", "returned": "default",
					"subAttributes": []map[string]any{
						{"name": "value", "type": "string", "multiValued": false, "required": false, "mutability": "readWrite", "returned": "default"},
						{"name": "type", "type": "string", "multiValued": false, "required": false, "mutability": "readWrite", "returned": "default"},
						{"name": "primary", "type": "boolean", "multiValued": false, "required": false, "mutability": "readWrite", "returned": "default"},
					},
				},
				{"name": "name", "type": "complex", "multiValued": false, "required": false, "mutability": "readWrite", "returned": "default",
					"subAttributes": []map[string]any{
						{"name": "givenName", "type": "string", "multiValued": false, "required": false, "mutability": "readWrite", "returned": "default"},
						{"name": "familyName", "type": "string", "multiValued": false, "required": false, "mutability": "readWrite", "returned": "default"},
					},
				},
			},
			"meta": map[string]any{
				"resourceType": "Schema",
				"location":     scim.BuildLocation("/scim/v2", "Schemas", scim.SchemaUser),
			},
		},
		{
			"schemas":     []string{"urn:ietf:params:scim:schemas:core:2.0:Schema"},
			"id":          scim.SchemaGroup,
			"name":        "Group",
			"description": "Group",
			"attributes": []map[string]any{
				{"name": "displayName", "type": "string", "multiValued": false, "required": true, "mutability": "readWrite", "returned": "default", "uniqueness": "server"},
				{"name": "externalId", "type": "string", "multiValued": false, "required": false, "mutability": "readWrite", "returned": "default"},
				{"name": "members", "type": "complex", "multiValued": true, "required": false, "mutability": "readWrite", "returned": "default",
					"subAttributes": []map[string]any{
						{"name": "value", "type": "string", "multiValued": false, "required": false, "mutability": "immutable", "returned": "default"},
						{"name": "type", "type": "string", "multiValued": false, "required": false, "mutability": "immutable", "returned": "default"},
					},
				},
			},
			"meta": map[string]any{
				"resourceType": "Schema",
				"location":     scim.BuildLocation("/scim/v2", "Schemas", scim.SchemaGroup),
			},
		},
	}

	return s.writeScimJSON(ctx, 200, scim.NewListResponse(schemas, len(schemas), 1, len(schemas)))
}
