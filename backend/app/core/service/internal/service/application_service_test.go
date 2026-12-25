package service

import (
	"context"
	"strings"
	"testing"

	"github.com/go-kratos/kratos/v2/log"
	"github.com/stretchr/testify/require"

	applicationV1 "go-wind-iam/api/gen/go/application/service/v1"
)

func TestApplicationService_HelpersAndGuards(t *testing.T) {
	id, err := deriveClientID("My Cool_App 01")
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(id, "my-cool-app-01-"))

	cnID, err := deriveClientID("统一认证中心")
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(cnID, "app-"))

	longID, err := deriveClientID(strings.Repeat("a", 50))
	require.NoError(t, err)
	require.Len(t, longID, 32+1+6)

	sec1, err := randomSecret()
	require.NoError(t, err)
	sec2, err := randomSecret()
	require.NoError(t, err)
	require.NotEqual(t, sec1, sec2)
	require.Len(t, sha256HexSecret(sec1), 64)

	svc := &ApplicationService{log: log.NewHelper(log.DefaultLogger)}
	_, err = svc.Create(context.Background(), nil)
	require.Error(t, err)
	_, err = svc.Update(context.Background(), nil)
	require.Error(t, err)
	_, err = svc.Delete(context.Background(), nil)
	require.Error(t, err)
	_, err = svc.ResetClientSecret(context.Background(), &applicationV1.ResetClientSecretRequest{Id: 0})
	require.Error(t, err)
	_, err = svc.DebugOidcFlow(context.Background(), &applicationV1.DebugOidcFlowRequest{})
	require.Error(t, err)
}
