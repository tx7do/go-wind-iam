package service

import (
	"context"
	"database/sql"
	"testing"

	"entgo.io/ent/dialect"
	entsql "entgo.io/ent/dialect/sql"
	"github.com/go-kratos/kratos/v2/log"
	_ "github.com/mattn/go-sqlite3"
	"github.com/stretchr/testify/require"
	"github.com/tx7do/go-crud/entgo"
	conf "github.com/tx7do/kratos-bootstrap/api/gen/go/conf/v1"
	"github.com/tx7do/kratos-bootstrap/bootstrap"

	identityV1 "go-wind-iam/api/gen/go/identity/service/v1"
	"go-wind-iam/app/core/service/internal/data"
	"go-wind-iam/app/core/service/internal/data/ent"
	"go-wind-iam/app/core/service/internal/data/ent/migrate"
	appViewer "go-wind-iam/pkg/entgo/viewer"
)

// TestScimProvision_CrossTenantExfiltrationRejected 回归：
// PushUserToTargets 与 PushGroupToTargets 必须校验资源归属租户，
// 防止租户 A 将租户 B 的用户或组织推送到自己的外部 SCIM 目标。
func TestScimProvision_CrossTenantExfiltrationRejected(t *testing.T) {
	db, err := sql.Open("sqlite3", "file:scim_prov_iso_test?mode=memory&cache=shared&_fk=1")
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })

	drv := entsql.OpenDB(dialect.SQLite, db)
	client := ent.NewClient(ent.Driver(drv))
	t.Cleanup(func() { _ = client.Close() })
	require.NoError(t, client.Schema.Create(context.Background(), migrate.WithGlobalUniqueID(true)))

	entClient := entgo.NewEntClient[*ent.Client](client, drv)
	bctx := bootstrap.NewContextWithParam(context.Background(), nil, &conf.Bootstrap{}, log.DefaultLogger)

	userRepo := data.NewUserRepo(bctx, entClient,
		data.NewUserRoleRepo(bctx, entClient),
		data.NewUserOrgUnitRepo(bctx, entClient),
		data.NewUserPositionRepo(bctx, entClient),
	)
	orgRepo := data.NewOrgUnitRepo(bctx, entClient)
	targetRepo := data.NewScimProvisionTargetRepo(bctx, entClient)
	svc := NewScimService(nil, nil, userRepo, orgRepo, nil, targetRepo, log.DefaultLogger)

	ctx := appViewer.NewSystemViewerContext(context.Background())

	tA, err := client.Tenant.Create().SetName("A").SetCode("pa").Save(ctx)
	require.NoError(t, err)
	tB, err := client.Tenant.Create().SetName("B").SetCode("pb").Save(ctx)
	require.NoError(t, err)

	userB, err := client.User.Create().SetTenantID(tB.ID).SetUsername("victim-b").SetEmail("b@example.com").Save(ctx)
	require.NoError(t, err)
	orgB, err := client.OrgUnit.Create().SetTenantID(tB.ID).SetName("Dept B").SetCode("db").Save(ctx)
	require.NoError(t, err)

	_, err = svc.PushUserToTargets(ctx, &identityV1.PushUserToTargetsRequest{
		TenantId: tA.ID,
		UserId:   userB.ID,
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "user not found")

	_, err = svc.PushGroupToTargets(ctx, &identityV1.PushGroupToTargetsRequest{
		TenantId:  tA.ID,
		OrgUnitId: orgB.ID,
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "org unit not found")
}
