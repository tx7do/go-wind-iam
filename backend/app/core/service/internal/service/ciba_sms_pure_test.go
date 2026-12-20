package service

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// TestMaskedPhone 手机号脱敏：保留前 3 后 4；短号保护性截断。
func TestMaskedPhone(t *testing.T) {
	require.Equal(t, "138****9901", maskedPhone("13800009901"))
	require.Equal(t, "+85****2301", maskedPhone("+85212342301"))
	require.Equal(t, "***", maskedPhone("123"))
	require.Equal(t, "***", maskedPhone(""))
}

// TestEnrollSmsPhone 绑定手机号归一：剥空格/连字符、形态校验、错误形态拒绝。
func TestEnrollSmsPhone(t *testing.T) {
	normalized, err := enrollSmsPhone("138 0000-9901")
	require.NoError(t, err)
	require.Equal(t, "13800009901", normalized)

	normalized, err = enrollSmsPhone(" +85212342301 ")
	require.NoError(t, err)
	require.Equal(t, "+85212342301", normalized)

	_, err = enrollSmsPhone("")
	require.Error(t, err)
	_, err = enrollSmsPhone("abc")
	require.Error(t, err)
	_, err = enrollSmsPhone("12")
	require.Error(t, err)
}

// TestGenerateApiToken 形态与唯一性：at_ 前缀 + prefix 片段 + 摘要 64 hex。
func TestGenerateApiToken(t *testing.T) {
	plain, prefix, hash, err := generateApiToken()
	require.NoError(t, err)
	require.Len(t, plain, 3+43)             // at_ + 32B base64url
	require.Len(t, prefix, 8)               // 明文前 8 字符（辨认片段）
	require.Len(t, hash, 64)                // SHA-256 hex
	require.Equal(t, plain[3:11], prefix)
	require.Contains(t, plain, "at_")

	plain2, _, hash2, err := generateApiToken()
	require.NoError(t, err)
	require.NotEqual(t, plain, plain2)
	require.NotEqual(t, hash, hash2)
}
