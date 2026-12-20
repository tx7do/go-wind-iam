package service

import (
	"context"
	"testing"

	"github.com/go-kratos/kratos/v2/log"
	"github.com/stretchr/testify/require"

	adminV1 "go-wind-iam/api/gen/go/admin/service/v1"
)

// TestTenantService_GetBranding_Empty 空请求/空编码返回空租户（前端回退默认主题）。
func TestTenantService_GetBranding_Empty(t *testing.T) {
	svc := &TenantService{log: log.NewHelper(log.DefaultLogger)}

	out, err := svc.GetBranding(context.Background(), nil)
	require.NoError(t, err)
	require.NotNil(t, out)
	require.Equal(t, "", out.GetTenantCode())

	out, err = svc.GetBranding(context.Background(), &adminV1.GetBrandingRequest{})
	require.NoError(t, err)
	require.Equal(t, "", out.GetTenantCode())
}
