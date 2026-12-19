package service

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/metadata"
)

// TestClientUserAgentFromContext_MetadataPreferred 网关透传的 gRPC 元数据优先。
func TestClientUserAgentFromContext_MetadataPreferred(t *testing.T) {
	ctx := metadata.NewIncomingContext(context.Background(),
		metadata.Pairs("x-client-user-agent", "Mozilla/5.0 Test"))

	require.Equal(t, "Mozilla/5.0 Test", clientUserAgentFromContext(ctx))
}

// TestClientUserAgentFromContext_Empty 无元数据也无入站 HTTP 头时返回空串。
func TestClientUserAgentFromContext_Empty(t *testing.T) {
	require.Equal(t, "", clientUserAgentFromContext(context.Background()))
}
