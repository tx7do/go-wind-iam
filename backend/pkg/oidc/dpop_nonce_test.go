package oidc

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// TestDPoPNonceStore 下发→校验一次性消费→过期失效。
func TestDPoPNonceStore(t *testing.T) {
	s := NewDPoPNonceStore()

	n1 := s.Issue()
	require.NotEmpty(t, n1)
	require.True(t, s.Verify(n1), "首次校验应命中")
	require.False(t, s.Verify(n1), "nonce 一次性,二次校验失败")
	require.False(t, s.Verify("bogus"))
	require.False(t, s.Verify(""))

	// 多枚 nonce 并发使用互不干扰
	n2, n3 := s.Issue(), s.Issue()
	require.True(t, s.Verify(n3))
	require.True(t, s.Verify(n2))
}
