package service

import (
	"context"
	"encoding/base64"
	"net/url"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

func TestBasicClientCredentials(t *testing.T) {
	id, secret, ok := basicClientCredentials("Basic " + base64.StdEncoding.EncodeToString([]byte("my-client:my-sec:ret")))
	require.True(t, ok)
	require.Equal(t, "my-client", id)
	require.Equal(t, "my-sec:ret", secret)

	_, _, ok = basicClientCredentials("Bearer token")
	require.False(t, ok)
	_, _, ok = basicClientCredentials("Basic !!!")
	require.False(t, ok)
	_, _, ok = basicClientCredentials("Basic " + base64.StdEncoding.EncodeToString([]byte(":nosecret")))
	require.False(t, ok)
}

func TestConsumePushedAuthorize(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })

	svc := &OidcService{redisClient: rdb}
	ctx := context.Background()

	_, err := svc.ConsumePushedAuthorize(ctx, "http://evil.example/par")
	require.Error(t, err)

	_, err = svc.ConsumePushedAuthorize(ctx, parURIPrefix+"missing")
	require.Error(t, err)

	want := url.Values{"client_id": {"c1"}, "scope": {"openid"}}
	require.NoError(t, rdb.Set(ctx, "iam:oidc:par:tok123", want.Encode(), parTTL).Err())
	got, err := svc.ConsumePushedAuthorize(ctx, parURIPrefix+"tok123")
	require.NoError(t, err)
	require.Equal(t, "c1", got.Get("client_id"))
	require.Equal(t, "openid", got.Get("scope"))
}
