package data

import (
	"context"
	"testing"

	"github.com/go-kratos/kratos/v2/log"
	"github.com/stretchr/testify/require"
	"github.com/tx7do/kratos-bootstrap/bootstrap"

	conf "github.com/tx7do/kratos-bootstrap/api/gen/go/conf/v1"

	permissionV1 "go-wind-iam/api/gen/go/permission/service/v1"
)

func TestPrivilegeElevationRepo_NilRequest(t *testing.T) {
	repo := &PrivilegeElevationRepo{}

	_, err := repo.List(context.Background(), nil)
	require.Error(t, err)

	_, err = repo.Get(context.Background(), nil)
	require.Error(t, err)

	_, err = repo.Get(context.Background(), &permissionV1.GetPrivilegeElevationRequest{})
	require.Error(t, err)

	_, err = repo.Create(context.Background(), nil)
	require.Error(t, err)

	err = repo.Delete(context.Background(), 0)
	require.Error(t, err)

	_, err = repo.GetByID(context.Background(), 0)
	require.Error(t, err)

	_, err = repo.ListActiveForUser(context.Background(), 0)
	require.NoError(t, err)
	_, err = repo.ListByUser(context.Background(), 0)
	require.NoError(t, err)
}

// 保证 bootstrap 相关 import 被使用（构造真实 repo 时用）。
func newTestPrivilegeElevationRepo() *PrivilegeElevationRepo {
	cfg := &conf.Bootstrap{}
	bctx := bootstrap.NewContextWithParam(context.Background(), nil, cfg, log.DefaultLogger)
	return NewPrivilegeElevationRepo(bctx, nil)
}

func TestPrivilegeElevationRepo_New(t *testing.T) {
	repo := newTestPrivilegeElevationRepo()
	require.NotNil(t, repo)
	require.NotNil(t, repo.repository)
	require.NotNil(t, repo.mapper)
}
