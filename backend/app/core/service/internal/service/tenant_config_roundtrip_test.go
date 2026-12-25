package service

import (
	"context"
	"testing"

	"entgo.io/ent/dialect"
	entsql "entgo.io/ent/dialect/sql"
	"github.com/go-kratos/kratos/v2/log"
	_ "github.com/mattn/go-sqlite3"
	"github.com/stretchr/testify/require"
	"github.com/tx7do/go-crud/entgo"
	"github.com/tx7do/kratos-bootstrap/bootstrap"

	conf "github.com/tx7do/kratos-bootstrap/api/gen/go/conf/v1"

	identityV1 "go-wind-iam/api/gen/go/identity/service/v1"

	"go-wind-iam/app/core/service/internal/data"
	"go-wind-iam/app/core/service/internal/data/ent"
	"go-wind-iam/app/core/service/internal/data/ent/enttest"
	"go-wind-iam/app/core/service/internal/data/ent/identityprovider"
	"go-wind-iam/app/core/service/internal/data/ent/role"
	appViewer "go-wind-iam/pkg/entgo/viewer"
)

// tenantConfigStackForTest 内存 SQLite 上构造租户配置导出/导入所需的全部仓储
// （tenant/org/position/role+permission/application/identity provider）。
func tenantConfigStackForTest(t *testing.T) (*ent.Client, *TenantConfigService, *data.RolePermissionRepo) {
	t.Helper()
	client := enttest.Open(t, dialect.SQLite, "file:tenant_config_rt_test?mode=memory&cache=shared&_fk=1")
	t.Cleanup(func() { _ = client.Close() })

	drv := entsql.OpenDB(dialect.SQLite, nil)
	entClient := entgo.NewEntClient[*ent.Client](client, drv)
	bctx := bootstrap.NewContextWithParam(context.Background(), nil, &conf.Bootstrap{}, log.DefaultLogger)

	tenantRepo := data.NewTenantRepo(bctx, entClient)
	orgRepo := data.NewOrgUnitRepo(bctx, entClient)
	positionRepo := data.NewPositionRepo(bctx, entClient)
	roleRepo := data.NewRoleRepoForTest(entClient, log.NewHelper(log.DefaultLogger))
	rolePermissionRepo := data.NewRolePermissionRepo(bctx, entClient)
	permissionRepo := data.NewPermissionRepo(bctx, entClient,
		data.NewPermissionApiRepo(bctx, entClient),
		data.NewPermissionMenuRepo(bctx, entClient),
	)
	applicationRepo := data.NewApplicationRepo(bctx, entClient)
	identityProviderRepo := data.NewIdentityProviderRepo(bctx, entClient)

	svc := NewTenantConfigService(bctx, tenantRepo, orgRepo, positionRepo,
		roleRepo, rolePermissionRepo, permissionRepo, applicationRepo, identityProviderRepo)
	return client, svc, rolePermissionRepo
}

// TestTenantConfigExportImport_RoundTrip 导出 → dry-run 校验 → 真实导入 → 复导出比对：
// 覆盖权限码绑定回挂、应用/身份源幂等 upsert、凭据脱敏（实机 E2E 抓到的键族 bug 回归）。
func TestTenantConfigExportImport_RoundTrip(t *testing.T) {
	client, svc, rpRepo := tenantConfigStackForTest(t)
	ctx := appViewer.NewSystemViewerContext(context.Background())

	// ── 播种 ──
	tenant, err := client.Tenant.Create().
		SetName("ACME").SetCode("acme").
		SetBrandDisplayName("ACME Theme").
		Save(ctx)
	require.NoError(t, err)

	p1, err := client.Permission.Create().SetName("Perm A").SetCode("perm.a").Save(ctx)
	require.NoError(t, err)
	p2, err := client.Permission.Create().SetName("Perm B").SetCode("perm.b").Save(ctx)
	require.NoError(t, err)

	roleRow, err := client.Role.Create().
		SetCode("editor").SetName("Editor").
		SetTenantID(tenant.ID).
		Save(ctx)
	require.NoError(t, err)
	// 角色-权限绑定经 join 表（AssignPermissions 需事务）
	tx, terr := client.Tx(ctx)
	require.NoError(t, terr)
	require.NoError(t, rpRepo.AssignPermissions(ctx, tx, tenant.ID, 0, roleRow.ID, []int64{p1.ID, p2.ID}))
	require.NoError(t, tx.Commit())

	_, err = client.Application.Create().
		SetName("acme-app").SetClientID("acme-app-x1").
		SetTenantID(tenant.ID).
		SetClientSecretHash("stored-hash-not-exportable").
		SetRedirectUris([]string{"https://acme.example/cb"}).
		SetGrantTypes([]string{"authorization_code", "refresh_token"}).
		SetScopes([]string{"openid"}).
		SetCustomClaimsJSON(`{"team":"{{.Custom.dept}}"}`).
		Save(ctx)
	require.NoError(t, err)

	_, err = client.IdentityProvider.Create().
		SetName("acme-oidc").SetType("oidc").
		SetTenantID(tenant.ID).
		SetConfig(`{"clientId":"c1","clientSecret":"super-secret-value"}`).
		SetEnabled(true).
		Save(ctx)
	require.NoError(t, err)

	// ── 导出（默认脱敏）──
	exported, err := svc.ExportTenantConfig(ctx, &identityV1.ExportTenantConfigRequest{TenantId: tenant.ID})
	require.NoError(t, err)
	require.Len(t, exported.GetRoles(), 1)
	require.ElementsMatch(t, []string{"perm.a", "perm.b"}, exported.GetRoles()[0].GetPermissionCodes(), "权限码绑定必须随角色导出")
	require.Len(t, exported.GetApplications(), 1)
	require.True(t, exported.GetApplications()[0].GetHasClientSecret())
	require.Len(t, exported.GetIdentityProviders(), 1)
	require.True(t, exported.GetIdentityProviders()[0].GetConfigMasked(), "凭据键必须命中脱敏（camelCase 键族回归）")
	require.NotContains(t, exported.GetIdentityProviders()[0].GetConfig(), "super-secret-value")

	// ── dry-run：只报摘要不落库 ──
	dry, err := svc.ImportTenantConfig(ctx, &identityV1.ImportTenantConfigRequest{
		Data:   exported,
		DryRun: true,
	})
	require.NoError(t, err)
	require.True(t, dry.GetDryRun())
	require.Zero(t, dry.GetRolesCreated())
	require.Equal(t, 1, int(dry.GetRolesUpdated()))
	require.Equal(t, 1, int(dry.GetApplicationsUpdated()))
	require.Equal(t, 1, int(dry.GetIdentityProvidersUpdated()))
	require.Empty(t, dry.GetErrors())

	// dry-run 不落库：角色名未被改动
	roleBefore, err := client.Role.Query().Where(role.CodeEQ("editor")).Only(ctx)
	require.NoError(t, err)

	// ── 真实导入（改名 + 权限码收缩到 perm.a）──
	exported.Roles[0].Name = "Editor Renamed"
	exported.Roles[0].PermissionCodes = []string{"perm.a"}
	imported, err := svc.ImportTenantConfig(ctx, &identityV1.ImportTenantConfigRequest{
		Data:   exported,
		DryRun: false,
	})
	require.NoError(t, err)
	require.Empty(t, imported.GetErrors())
	require.Equal(t, 1, int(imported.GetRolesUpdated()))

	roleAfter, err := client.Role.Query().Where(role.CodeEQ("editor")).Only(ctx)
	require.NoError(t, err)
	require.NotNil(t, roleAfter.Name)
	require.Equal(t, "Editor Renamed", *roleAfter.Name, "角色名应随导入更新")
	require.Equal(t, roleBefore.ID, roleAfter.ID, "按 code upsert：不得另建新角色")

	// 权限绑定收缩生效（角色-权限经 join 表，走 rolePermissionRepo 读取）
	permIDs, perr := rpRepo.ListPermissionIDs(ctx, roleAfter.ID)
	require.NoError(t, perr)
	require.Len(t, permIDs, 1)
	require.Equal(t, p1.ID, permIDs[0])

	// ── 身份源：脱敏快照导入保留既有凭据原文 ──
	idp, err := client.IdentityProvider.Query().Where(identityprovider.NameEQ("acme-oidc")).Only(ctx)
	require.NoError(t, err)
	require.Contains(t, idp.Config, "super-secret-value", "脱敏导入不得覆盖既有凭据")
	require.Equal(t, 1, int(imported.GetIdentityProvidersUpdated()))
}

// TestTenantConfigImport_CreatesMissing 导入到空租户：角色/应用/身份源走创建分支。
func TestTenantConfigImport_CreatesMissing(t *testing.T) {
	client, svc, rpRepo := tenantConfigStackForTest(t)
	ctx := appViewer.NewSystemViewerContext(context.Background())

	tenant, err := client.Tenant.Create().SetName("Fresh").SetCode("fresh").Save(ctx)
	require.NoError(t, err)

	_, err = client.Permission.Create().SetName("Perm X").SetCode("perm.x").Save(ctx)
	require.NoError(t, err)

	in := &identityV1.TenantConfigExport{
		FormatVersion: 1,
		TenantId:      tenant.ID,
		Roles: []*identityV1.RoleExport{{
			Code:            "viewer",
			Name:            "Viewer",
			PermissionCodes: []string{"perm.x"},
		}},
		Applications: []*identityV1.ApplicationExport{{
			ClientId: "fresh-app-1",
			Name:     "Fresh App",
		}},
		IdentityProviders: []*identityV1.IdentityProviderExport{{
			Name:    "fresh-idp",
			Type:    "oidc",
			Enabled: true,
		}},
	}

	resp, err := svc.ImportTenantConfig(ctx, &identityV1.ImportTenantConfigRequest{Data: in})
	require.NoError(t, err)
	require.Empty(t, resp.GetErrors())
	require.Equal(t, 1, int(resp.GetRolesCreated()))
	require.Equal(t, 1, int(resp.GetApplicationsCreated()))
	require.Equal(t, 1, int(resp.GetIdentityProvidersCreated()))

	// 创建分支权限码绑定生效
	roleCreated, rerr := client.Role.Query().Where(role.CodeEQ("viewer")).Only(ctx)
	require.NoError(t, rerr)
	permIDs, perr := rpRepo.ListPermissionIDs(ctx, roleCreated.ID)
	require.NoError(t, perr)
	require.Len(t, permIDs, 1)

	// 再导一次：角色权限码可读回（导出链路完整性）
	exported, err := svc.ExportTenantConfig(ctx, &identityV1.ExportTenantConfigRequest{TenantId: tenant.ID})
	require.NoError(t, err)
	require.Len(t, exported.GetRoles(), 1)
	require.ElementsMatch(t, []string{"perm.x"}, exported.GetRoles()[0].GetPermissionCodes())
}

// TestTenantConfigImport_CrossTenantClientIDRejected 回归：租户 B 导入包含租户 A 的 client_id 时，
// 必须拒绝并记错误，不得跨租户覆写租户 A 的接入应用。
func TestTenantConfigImport_CrossTenantClientIDRejected(t *testing.T) {
	client, svc, _ := tenantConfigStackForTest(t)
	ctx := appViewer.NewSystemViewerContext(context.Background())

	tenantA, err := client.Tenant.Create().SetName("Tenant A").SetCode("ta").Save(ctx)
	require.NoError(t, err)
	tenantB, err := client.Tenant.Create().SetName("Tenant B").SetCode("tb").Save(ctx)
	require.NoError(t, err)

	appA, err := client.Application.Create().
		SetName("App A").SetClientID("shared-client-id").
		SetTenantID(tenantA.ID).
		SetClientSecretHash("hash-a").
		SetRedirectUris([]string{"https://a.example/cb"}).
		SetGrantTypes([]string{"authorization_code"}).
		SetScopes([]string{"openid"}).
		Save(ctx)
	require.NoError(t, err)

	resp, err := svc.ImportTenantConfig(ctx, &identityV1.ImportTenantConfigRequest{
		Data: &identityV1.TenantConfigExport{
			TenantId: tenantB.ID,
			Applications: []*identityV1.ApplicationExport{
				{ClientId: "shared-client-id", Name: "Hijacked App"},
			},
		},
	})
	require.NoError(t, err)
	require.Equal(t, int32(0), resp.GetApplicationsUpdated())
	require.Equal(t, int32(0), resp.GetApplicationsCreated())
	require.NotEmpty(t, resp.GetErrors())
	require.Contains(t, resp.GetErrors()[0], "another tenant")

	// 原租户 A 应用未被修改
	after, err := client.Application.Get(ctx, appA.ID)
	require.NoError(t, err)
	require.NotNil(t, after.TenantID)
	require.Equal(t, tenantA.ID, *after.TenantID)
	require.Equal(t, "App A", after.Name)
}
