package service

import (
	"context"
	"database/sql"
	"strconv"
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

// TestScimGroup_CrossTenantIsolation 回归：SCIM Group 读写删必须校验组织归属租户，
// 防止租户 A 的 SCIM 令牌越权读写/删除租户 B 的组织单元。
func TestScimGroup_CrossTenantIsolation(t *testing.T) {
	db, err := sql.Open("sqlite3", "file:scim_group_iso_test?mode=memory&cache=shared&_fk=1")
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })

	drv := entsql.OpenDB(dialect.SQLite, db)
	client := ent.NewClient(ent.Driver(drv))
	t.Cleanup(func() { _ = client.Close() })
	require.NoError(t, client.Schema.Create(context.Background(), migrate.WithGlobalUniqueID(true)))

	entClient := entgo.NewEntClient[*ent.Client](client, drv)
	bctx := bootstrap.NewContextWithParam(context.Background(), nil, &conf.Bootstrap{}, log.DefaultLogger)

	orgRepo := data.NewOrgUnitRepo(bctx, entClient)
	extRepo := data.NewScimExternalIDRepo(bctx, entClient)
	svc := NewScimService(nil, extRepo, nil, orgRepo, nil, nil, log.DefaultLogger)

	ctx := appViewer.NewSystemViewerContext(context.Background())

	tA, err := client.Tenant.Create().SetName("A").SetCode("ta").Save(ctx)
	require.NoError(t, err)
	tB, err := client.Tenant.Create().SetName("B").SetCode("tb").Save(ctx)
	require.NoError(t, err)

	orgB, err := client.OrgUnit.Create().
		SetTenantID(tB.ID).
		SetName("Secret Dept B").
		SetCode("dept-b").
		Save(ctx)
	require.NoError(t, err)
	idStr := strconv.FormatInt(orgB.ID, 10)

	// 租户 A 越权读取租户 B 组 → 拒绝（NotFound）
	_, err = svc.GetScimGroup(ctx, &identityV1.GetScimGroupRequest{TenantId: tA.ID, Id: idStr})
	require.Error(t, err, "不得跨租户读取 SCIM Group")

	// 租户 A 越权修改租户 B 组 → 拒绝（NotFound）
	_, err = svc.UpdateScimGroup(ctx, &identityV1.UpdateScimGroupRequest{
		TenantId: tA.ID,
		Id:       idStr,
		Group:    &identityV1.ScimGroup{DisplayName: "Hijacked"},
	})
	require.Error(t, err, "不得跨租户修改 SCIM Group")

	// 租户 A 越权删除租户 B 组 → 拒绝（NotFound，未进入 Delete）
	_, err = svc.DeleteScimGroup(ctx, &identityV1.DeleteScimGroupRequest{TenantId: tA.ID, Id: idStr})
	require.Error(t, err, "不得跨租户删除 SCIM Group")
	require.Contains(t, err.Error(), "group not found")

	// 确认租户 B 组未被修改/删除
	still, err := client.OrgUnit.Get(ctx, orgB.ID)
	require.NoError(t, err)
	require.NotNil(t, still.Name)
	require.Equal(t, "Secret Dept B", *still.Name)

	// 租户 B 本人可正常读取；删除调用通过租户归属守卫（不返回 group not found）。
	// 注：OrgUnitRepo.Delete 内部递归查询使用 PG 方言，SQLite 下会报 INTERNAL_SERVER_ERROR。
	got, err := svc.GetScimGroup(ctx, &identityV1.GetScimGroupRequest{TenantId: tB.ID, Id: idStr})
	require.NoError(t, err)
	require.Equal(t, "Secret Dept B", got.GetDisplayName())

	_, err = svc.DeleteScimGroup(ctx, &identityV1.DeleteScimGroupRequest{TenantId: tB.ID, Id: idStr})
	if err != nil {
		require.NotContains(t, err.Error(), "group not found")
	}
}
