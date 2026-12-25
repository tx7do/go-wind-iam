package data

import (
	"context"
	"errors"
	"testing"

	"github.com/go-kratos/kratos/v2/log"
	"github.com/stretchr/testify/require"
	"github.com/tx7do/go-utils/trans"
	"google.golang.org/grpc"

	conf "github.com/tx7do/kratos-bootstrap/api/gen/go/conf/v1"
	"github.com/tx7do/kratos-bootstrap/bootstrap"

	permissionV1 "go-wind-iam/api/gen/go/permission/service/v1"
	"go-wind-iam/pkg/authorizer"
)

type stubRoleServiceClient struct {
	permissionV1.RoleServiceClient
	resp *permissionV1.ListRoleApiEndpointPoliciesResponse
	err  error
}

func (s *stubRoleServiceClient) ListRoleApiEndpointPolicies(context.Context, *permissionV1.ListRoleApiEndpointPoliciesRequest, ...grpc.CallOption) (*permissionV1.ListRoleApiEndpointPoliciesResponse, error) {
	return s.resp, s.err
}

func TestAuthorizerProvider_ProvideModels(t *testing.T) {
	bctx := bootstrap.NewContextWithParam(context.Background(), nil, &conf.Bootstrap{}, log.DefaultLogger)
	p := NewAuthorizerProvider(bctx, &stubRoleServiceClient{})

	opa := p.ProvideModels("opa")
	require.Contains(t, opa, "rbac.rego")
	require.NotEmpty(t, opa["rbac.rego"])

	casbin := p.ProvideModels("casbin")
	require.NotNil(t, casbin)
	require.Empty(t, casbin)

	require.Nil(t, p.ProvideModels("unknown"))
}

// TestAuthorizerProvider_ProvidePolicies_MultiTenantMerge 回归：
// 多个租户拥有相同 role_code（如均叫 editor）时，端点策略必须合并而不是后者覆盖前者。
func TestAuthorizerProvider_ProvidePolicies_MultiTenantMerge(t *testing.T) {
	bctx := bootstrap.NewContextWithParam(context.Background(), nil, &conf.Bootstrap{}, log.DefaultLogger)
	client := &stubRoleServiceClient{
		resp: &permissionV1.ListRoleApiEndpointPoliciesResponse{
			Items: []*permissionV1.RoleApiEndpointPolicy{
				nil,
				{RoleCode: "", Endpoints: []*permissionV1.RoleApiEndpoint{{Path: "/x", Method: "GET"}}},
				{
					RoleCode: "editor",
					TenantId: trans.Ptr(int64(1)),
					Endpoints: []*permissionV1.RoleApiEndpoint{
						{Path: "/admin/v1/users", Method: "GET"},
						{Path: "", Method: "GET"},
						{Path: "/ignored", Method: ""},
					},
				},
				{
					RoleCode: "editor",
					TenantId: trans.Ptr(int64(2)),
					Endpoints: []*permissionV1.RoleApiEndpoint{
						{Path: "/admin/v1/roles", Method: "POST"},
					},
				},
			},
			RelationTuples: []string{"", "doc:1#viewer@user:2"},
		},
	}

	p := NewAuthorizerProvider(bctx, client)
	got, err := p.ProvidePolicies(context.Background())
	require.NoError(t, err)
	require.Len(t, got["editor"], 2, "同 role_code 跨租户策略必须合并")
	require.Equal(t, "1", got["editor"][0].Domain)
	require.Equal(t, "/admin/v1/users", got["editor"][0].Path)
	require.Equal(t, "2", got["editor"][1].Domain)
	require.Equal(t, "/admin/v1/roles", got["editor"][1].Path)
	require.Len(t, got[authorizer.ZanzibarTuplesKey], 1)
	require.Equal(t, "doc:1#viewer@user:2", got[authorizer.ZanzibarTuplesKey][0].Path)
}

func TestAuthorizerProvider_ProvidePolicies_Error(t *testing.T) {
	bctx := bootstrap.NewContextWithParam(context.Background(), nil, &conf.Bootstrap{}, log.DefaultLogger)
	wantErr := errors.New("rpc down")
	p := NewAuthorizerProvider(bctx, &stubRoleServiceClient{err: wantErr})

	_, err := p.ProvidePolicies(context.Background())
	require.ErrorIs(t, err, wantErr)
}
