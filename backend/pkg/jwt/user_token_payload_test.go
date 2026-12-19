package jwt

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	authenticationV1 "go-wind-iam/api/gen/go/authentication/service/v1"
)

// DPoP 绑定：cnf.jkt 随令牌签发写入 claims，并能从 claims 还原回 payload。
func TestUserTokenPayload_DpopJktRoundTrip(t *testing.T) {
	payload := &authenticationV1.UserTokenPayload{
		UserId:   42,
		Username: strPtr("alice"),
	}
	payload.DpopJkt = strPtr("jkt-thumbprint")

	exp := time.Now().Add(time.Hour)
	claims := NewUserTokenAuthClaims(payload, &exp)
	cnf, ok := (*claims)[ClaimFieldConfirmation].(map[string]interface{})
	require.True(t, ok)
	require.Equal(t, "jkt-thumbprint", cnf["jkt"])

	restored, err := NewUserTokenPayloadWithClaims(claims)
	require.NoError(t, err)
	require.Equal(t, "jkt-thumbprint", restored.GetDpopJkt())

	// 未绑定时不产生 cnf claim
	plain := NewUserTokenAuthClaims(&authenticationV1.UserTokenPayload{UserId: 7}, &exp)
	_, hasCnf := (*plain)[ClaimFieldConfirmation]
	require.False(t, hasCnf)
}

func TestUserTokenPayload_NoDpopJkt(t *testing.T) {
	payload := &authenticationV1.UserTokenPayload{UserId: 1}
	exp := time.Now().Add(time.Hour)
	claims := NewUserTokenAuthClaims(payload, &exp)
	restored, err := NewUserTokenPayloadWithClaims(claims)
	require.NoError(t, err)
	require.Empty(t, restored.GetDpopJkt())
}

func strPtr(s string) *string { return &s }

// mTLS 绑定：cnf.x5t#S256 与 cnf.jkt 可共存，并能从 claims 还原。
func TestUserTokenPayload_MTLSRoundTrip(t *testing.T) {
	payload := &authenticationV1.UserTokenPayload{UserId: 99}
	payload.MtlsX5TS256 = strPtr("cert-thumb")
	payload.DpopJkt = strPtr("jkt-thumb")

	exp := time.Now().Add(time.Hour)
	claims := NewUserTokenAuthClaims(payload, &exp)

	cnf, ok := (*claims)[ClaimFieldConfirmation].(map[string]interface{})
	require.True(t, ok)
	require.Equal(t, "cert-thumb", cnf["x5t#S256"])
	require.Equal(t, "jkt-thumb", cnf["jkt"])

	restored, err := NewUserTokenPayloadWithClaims(claims)
	require.NoError(t, err)
	require.Equal(t, "cert-thumb", restored.GetMtlsX5TS256())
	require.Equal(t, "jkt-thumb", restored.GetDpopJkt())
}
