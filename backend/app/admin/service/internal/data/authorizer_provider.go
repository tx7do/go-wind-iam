package data

import (
	"context"
	"strconv"

	"github.com/go-kratos/kratos/v2/log"

	"github.com/tx7do/kratos-bootstrap/bootstrap"

	"go-wind-iam/pkg/authorizer"

	"go-wind-iam/app/admin/service/cmd/server/assets"

	identityV1 "go-wind-iam/api/gen/go/identity/service/v1"
	permissionV1 "go-wind-iam/api/gen/go/permission/service/v1"

	"go-wind-iam/pkg/metadata"
)

// AuthorizerProvider 权限数据提供者(BFF 形态):经 gRPC 从 core-service 拉取
// 全量角色的 API 端点策略快照,装载进授权引擎(OPA/Casbin)。
// 与单体版(go-wind-admin)的差异仅在数据来源:单体直查 roleRepo,BFF 走一次
// ListRoleApiEndpointPolicies RPC(策略装载非请求热路径,拉全量可接受)。
type AuthorizerProvider struct {
	log *log.Helper

	roleServiceClient permissionV1.RoleServiceClient
}

func NewAuthorizerProvider(
	ctx *bootstrap.Context,
	roleServiceClient permissionV1.RoleServiceClient,
) authorizer.Provider {
	return &AuthorizerProvider{
		log:               ctx.NewLoggerHelper("authorizer-data-provider/data/admin-service"),
		roleServiceClient: roleServiceClient,
	}
}

// ProvideModels 提供模型数据
func (p *AuthorizerProvider) ProvideModels(engineName string) authorizer.ModelDataMap {
	switch engineName {
	case "casbin":
		return make(map[string][]byte)
	case "opa":
		return map[string][]byte{
			"rbac.rego": assets.OpaRbacRego,
		}
	}
	return nil
}

// ProvidePolicies 提供策略数据:角色编码 → [(path, method)]。
// 绑定存 (path, method) 快照:绑定即策略,直接装载,不再回查 sys_apis。
func (p *AuthorizerProvider) ProvidePolicies(ctx context.Context) (authorizer.PermissionDataMap, error) {
	// 系统身份调用：core 的 ent viewer 中间件要求 operator 元数据，
	// 平台管理员(0) + 全域数据scope。忽略调用方 ctx 的 viewer/截止时间语义。
	ctx, _ = metadata.NewContext(context.Background(),
		metadata.NewUserOperator(0, 0, 0, identityV1.DataScope_ALL))
	resp, err := p.roleServiceClient.ListRoleApiEndpointPolicies(ctx,
		&permissionV1.ListRoleApiEndpointPoliciesRequest{})
	if err != nil {
		p.log.Errorf("failed to list role api endpoint policies: %v", err)
		return nil, err
	}

	result := make(authorizer.PermissionDataMap)
	for _, item := range resp.GetItems() {
		if item == nil || item.GetRoleCode() == "" || len(item.GetEndpoints()) == 0 {
			continue
		}

		var dataArray authorizer.PermissionDataArray
		for _, e := range item.GetEndpoints() {
			if e.GetPath() == "" || e.GetMethod() == "" {
				continue
			}
			dataArray = append(dataArray, authorizer.PermissionData{
				Domain:    strconv.FormatInt(item.GetTenantId(), 10),
				Path:      e.GetPath(),
				Method:    e.GetMethod(),
				Condition: e.GetCondition(),
				CacheTTL:  e.GetCacheTtl(),
			})
		}
		if len(dataArray) > 0 {
			// 不同租户可能拥有相同 role_code（如均叫 editor），必须 append 合并而非覆盖。
			result[item.GetRoleCode()] = append(result[item.GetRoleCode()], dataArray...)
		}
	}

	// ReBAC 关系元组：挂在 `zanzibar-tuples` 保留键下，由 Authorizer 的
	// zanzibar 装载路径提取（不占角色编码空间）。
	if tuples := resp.GetRelationTuples(); len(tuples) > 0 {
		arr := make(authorizer.PermissionDataArray, 0, len(tuples))
		for _, t := range tuples {
			if t == "" {
				continue
			}
			arr = append(arr, authorizer.PermissionData{Path: t})
		}
		if len(arr) > 0 {
			result[authorizer.ZanzibarTuplesKey] = arr
		}
	}

	return result, nil
}
