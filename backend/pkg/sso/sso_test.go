package sso

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

type stubVerifier struct{}

func (stubVerifier) AuthorizeURL(context.Context) (string, string, error) {
	return "https://idp/authorize", "state-1", nil
}
func (stubVerifier) Verify(context.Context, string, string) (string, string, string, error) {
	return "oidc", "email", "u@x.com", nil
}

// TestVerifierLifecycle 开源默认不可用;注入后可用;nil 清除。
func TestVerifierLifecycle(t *testing.T) {
	require.False(t, Available(), "开源构建默认无校验器")
	require.Nil(t, Current())

	SetVerifier(stubVerifier{})
	require.True(t, Available())
	p, typ, id, err := Current().Verify(context.Background(), "code", "state")
	require.NoError(t, err)
	require.Equal(t, "oidc", p)
	require.Equal(t, "email", typ)
	require.Equal(t, "u@x.com", id)

	SetVerifier(nil)
	require.False(t, Available())
}
