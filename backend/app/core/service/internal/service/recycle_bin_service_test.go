package service

import (
	"context"
	"testing"
	"time"

	"entgo.io/ent/dialect"
	"github.com/go-kratos/kratos/v2/log"
	_ "github.com/mattn/go-sqlite3"
	"github.com/stretchr/testify/require"
	"github.com/tx7do/go-utils/trans"
	conf "github.com/tx7do/kratos-bootstrap/api/gen/go/conf/v1"
	"github.com/tx7do/kratos-bootstrap/bootstrap"

	monitorV1 "go-wind-iam/api/gen/go/monitor/service/v1"
	"go-wind-iam/app/core/service/internal/data/ent/enttest"
	"go-wind-iam/app/core/service/internal/data/ent/usercredential"
	appViewer "go-wind-iam/pkg/entgo/viewer"
)

func TestRecycleBinService_ListRestorePurge(t *testing.T) {
	client := enttest.Open(t, dialect.SQLite, "file:recycle_bin_svc_test?mode=memory&cache=shared&_fk=1")
	t.Cleanup(func() { _ = client.Close() })

	bctx := bootstrap.NewContextWithParam(context.Background(), nil, &conf.Bootstrap{}, log.DefaultLogger)
	svc := NewRecycleBinService(bctx, client)
	ctx := appViewer.NewSystemViewerContext(context.Background())

	now := time.Now()
	older := now.Add(-time.Hour)

	// 播种已软删用户 + 凭据、角色、租户、应用
	u, err := client.User.Create().
		SetUsername("ghost-user").
		SetEmail("ghost@example.com").
		SetDeletedAt(now).
		SetDeletedBy(1).
		Save(ctx)
	require.NoError(t, err)
	cred, err := client.UserCredential.Create().
		SetUserID(u.ID).
		SetIdentityType(usercredential.IdentityTypeUsername).
		SetIdentifier("ghost-user").
		SetCredentialType(usercredential.CredentialTypePasswordHash).
		SetCredential("hash").
		SetDeletedAt(now).
		Save(ctx)
	require.NoError(t, err)

	r, err := client.Role.Create().SetCode("old-role").SetName("Old Role").SetDeletedAt(older).Save(ctx)
	require.NoError(t, err)
	ten, err := client.Tenant.Create().SetCode("old-ten").SetName("Old Tenant").SetDeletedAt(older).Save(ctx)
	require.NoError(t, err)
	app, err := client.Application.Create().
		SetClientID("old-app").
		SetName("Old App").
		SetClientSecretHash("h").
		SetRedirectUris([]string{"https://old.example/cb"}).
		SetGrantTypes([]string{"authorization_code"}).
		SetScopes([]string{"openid"}).
		SetDeletedAt(older).
		Save(ctx)
	require.NoError(t, err)

	// 列表全量：按删除时间倒序
	list, err := svc.ListRecycleBin(ctx, &monitorV1.ListRecycleBinRequest{})
	require.NoError(t, err)
	require.Equal(t, int64(4), list.GetTotal())
	require.Equal(t, monitorV1.RecycleEntityType_RECYCLE_ENTITY_USER, list.GetItems()[0].GetEntityType())

	// 按类型 + 关键字过滤
	et := monitorV1.RecycleEntityType_RECYCLE_ENTITY_USER
	filtered, err := svc.ListRecycleBin(ctx, &monitorV1.ListRecycleBinRequest{
		EntityType: &et,
		Keyword:    trans.Ptr("ghost"),
	})
	require.NoError(t, err)
	require.Equal(t, int64(1), filtered.GetTotal())
	require.Equal(t, "ghost-user", filtered.GetItems()[0].GetName())

	// 恢复用户（联动恢复凭据）
	_, err = svc.RestoreRecycleBinItem(ctx, &monitorV1.RestoreRecycleBinItemRequest{
		EntityType: monitorV1.RecycleEntityType_RECYCLE_ENTITY_USER,
		Id:         u.ID,
	})
	require.NoError(t, err)
	uAfter, err := client.User.Get(ctx, u.ID)
	require.NoError(t, err)
	require.Nil(t, uAfter.DeletedAt)
	cAfter, err := client.UserCredential.Get(ctx, cred.ID)
	require.NoError(t, err)
	require.Nil(t, cAfter.DeletedAt, "恢复用户应联动恢复凭据")

	// 重复恢复 → NotFound
	_, err = svc.RestoreRecycleBinItem(ctx, &monitorV1.RestoreRecycleBinItemRequest{
		EntityType: monitorV1.RecycleEntityType_RECYCLE_ENTITY_USER,
		Id:         u.ID,
	})
	require.Error(t, err)

	// 恢复其余三类
	_, err = svc.RestoreRecycleBinItem(ctx, &monitorV1.RestoreRecycleBinItemRequest{
		EntityType: monitorV1.RecycleEntityType_RECYCLE_ENTITY_ROLE, Id: r.ID,
	})
	require.NoError(t, err)
	_, err = svc.RestoreRecycleBinItem(ctx, &monitorV1.RestoreRecycleBinItemRequest{
		EntityType: monitorV1.RecycleEntityType_RECYCLE_ENTITY_TENANT, Id: ten.ID,
	})
	require.NoError(t, err)
	_, err = svc.RestoreRecycleBinItem(ctx, &monitorV1.RestoreRecycleBinItemRequest{
		EntityType: monitorV1.RecycleEntityType_RECYCLE_ENTITY_APPLICATION, Id: app.ID,
	})
	require.NoError(t, err)

	// 不支持的实体类型
	_, err = svc.RestoreRecycleBinItem(ctx, &monitorV1.RestoreRecycleBinItemRequest{
		EntityType: monitorV1.RecycleEntityType_RECYCLE_ENTITY_UNSPECIFIED, Id: 1,
	})
	require.Error(t, err)
	_, err = svc.PurgeRecycleBinItem(ctx, &monitorV1.PurgeRecycleBinItemRequest{
		EntityType: monitorV1.RecycleEntityType_RECYCLE_ENTITY_UNSPECIFIED, Id: 1,
	})
	require.Error(t, err)

	// 彻底删除（用户联动清凭据）
	_, err = svc.PurgeRecycleBinItem(ctx, &monitorV1.PurgeRecycleBinItemRequest{
		EntityType: monitorV1.RecycleEntityType_RECYCLE_ENTITY_USER, Id: u.ID,
	})
	require.NoError(t, err)
	_, err = svc.PurgeRecycleBinItem(ctx, &monitorV1.PurgeRecycleBinItemRequest{
		EntityType: monitorV1.RecycleEntityType_RECYCLE_ENTITY_ROLE, Id: r.ID,
	})
	require.NoError(t, err)
	_, err = svc.PurgeRecycleBinItem(ctx, &monitorV1.PurgeRecycleBinItemRequest{
		EntityType: monitorV1.RecycleEntityType_RECYCLE_ENTITY_TENANT, Id: ten.ID,
	})
	require.NoError(t, err)
	_, err = svc.PurgeRecycleBinItem(ctx, &monitorV1.PurgeRecycleBinItemRequest{
		EntityType: monitorV1.RecycleEntityType_RECYCLE_ENTITY_APPLICATION, Id: app.ID,
	})
	require.NoError(t, err)

	cnt, err := client.UserCredential.Query().Count(ctx)
	require.NoError(t, err)
	require.Equal(t, 0, cnt)
}
