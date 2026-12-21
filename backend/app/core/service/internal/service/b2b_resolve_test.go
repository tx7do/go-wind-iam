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
	appViewer "go-wind-iam/pkg/entgo/viewer"
)

// b2bStackForTest 内存 SQLite 上构造 B2B 解析链的真实仓储
// （tenant / orgunit / identity provider + 主题服务 + 联邦服务）。
// 回归背景：匿名协议面/gRPC 调用进来，解析路径漏包系统 viewer 时，
// 租户隐私层按 viewer 租户 0 过滤——组织行永远查不到（实机 E2E 抓到）。
func b2bStackForTest(t *testing.T) (*ent.Client, *data.TenantRepo, *data.OrgUnitRepo, *data.IdentityProviderRepo) {
	t.Helper()
	client := enttest.Open(t, dialect.SQLite, "file:b2b_resolve_test?mode=memory&cache=shared&_fk=1")
	t.Cleanup(func() { _ = client.Close() })

	drv := entsql.OpenDB(dialect.SQLite, nil)
	entClient := entgo.NewEntClient[*ent.Client](client, drv)
	bctx := bootstrap.NewContextWithParam(context.Background(), nil, &conf.Bootstrap{}, log.DefaultLogger)

	return client,
		data.NewTenantRepo(bctx, entClient),
		data.NewOrgUnitRepo(bctx, entClient),
		data.NewIdentityProviderRepo(bctx, entClient)
}

func seedB2BTenant(t *testing.T, client *ent.Client) int64 {
	t.Helper()
	row, err := client.Tenant.Create().
		SetName("FengHang").
		SetCode("fenghang").
		SetBrandDisplayName("FengHang Tenant").
		SetBrandPrimaryColor("#1677ff").
		Save(appViewer.NewSystemViewerContext(context.Background()))
	require.NoError(t, err)
	return row.ID
}

func seedB2BOrg(t *testing.T, client *ent.Client, tenantID int64, code string, brandName, brandColor, idpFilter string) {
	t.Helper()
	create := client.OrgUnit.Create().
		SetName(code).
		SetCode(code).
		SetTenantID(tenantID)
	if brandName != "" {
		create = create.SetBrandDisplayName(brandName)
	}
	if brandColor != "" {
		create = create.SetBrandPrimaryColor(brandColor)
	}
	if idpFilter != "" {
		create = create.SetIdpFilterJSON(idpFilter)
	}
	_, err := create.Save(appViewer.NewSystemViewerContext(context.Background()))
	require.NoError(t, err)
}

func seedB2BProvider(t *testing.T, client *ent.Client, tenantID int64, name string) {
	t.Helper()
	_, err := client.IdentityProvider.Create().
		SetName(name).
		SetType("oauth2").
		SetTenantID(tenantID).
		SetEnabled(true).
		Save(appViewer.NewSystemViewerContext(context.Background()))
	require.NoError(t, err)
}

// TestBrandingResolveFor_OrgOverlay 组织级品牌覆盖 org > tenant；未知组织回退租户；
// 调用方不带 viewer（匿名协议面实况）也必须解析成功（系统 viewer 在 ResolveFor 内包）。
func TestBrandingResolveFor_OrgOverlay(t *testing.T) {
	client, tenantRepo, orgRepo, _ := b2bStackForTest(t)
	tenantID := seedB2BTenant(t, client)
	seedB2BOrg(t, client, tenantID, "portal", "Portal Org", "#0052cc", "")

	// OrgUnit 编码查询要求租户内唯一——补 code 唯一性维度无碍（GetByCode 按 tenant+code）
	svc := &BrandingService{
		log:         log.NewHelper(log.DefaultLogger),
		tenantRepo:  tenantRepo,
		orgUnitRepo: orgRepo,
	}

	// 覆盖生效（注意调用方 context 是裸的，未包 viewer）
	theme := svc.ResolveFor(context.Background(), "fenghang", "portal")
	require.Equal(t, "Portal Org", theme.DisplayName)
	require.Equal(t, "#0052cc", theme.PrimaryColor)

	// 未知组织：回退租户主题
	theme = svc.ResolveFor(context.Background(), "fenghang", "no-such")
	require.Equal(t, "FengHang Tenant", theme.DisplayName)
	require.Equal(t, "#1677ff", theme.PrimaryColor)

	// 无组织：租户主题
	theme = svc.ResolveFor(context.Background(), "fenghang", "")
	require.Equal(t, "FengHang Tenant", theme.DisplayName)

	_ = tenantID
}

// TestEnabledIdentitySources_OrgFilter 组织 idp_filter_json 白名单过滤：
// 调用方不带 viewer（匿名协议面实况）也必须解析成功；坏 JSON fail-open 不过滤。
func TestEnabledIdentitySources_OrgFilter(t *testing.T) {
	client, tenantRepo, orgRepo, providerRepo := b2bStackForTest(t)
	tenantID := seedB2BTenant(t, client)
	seedB2BProvider(t, client, tenantID, "feishu")
	seedB2BProvider(t, client, tenantID, "wecom")

	svc := &FederationService{
		log:          log.NewHelper(log.DefaultLogger),
		providerRepo: providerRepo,
	}
	svc.SetB2BDeps(tenantRepo, orgRepo)

	// 组织白名单只放 feishu（裸 context——回归系统 viewer 漏包）
	seedB2BOrg(t, client, tenantID, "portal", "", "", `["feishu"]`)
	items, err := svc.EnabledIdentitySources(context.Background(), "fenghang", "portal")
	require.NoError(t, err)
	require.Len(t, items, 1, "白名单过滤生效（漏包系统 viewer 时此处为 0/全量）")
	require.Equal(t, "feishu", items[0].GetName())

	// 无组织：全量
	items, err = svc.EnabledIdentitySources(context.Background(), "fenghang", "")
	require.NoError(t, err)
	require.Len(t, items, 2)

	// 坏 JSON fail-open 不过滤
	seedB2BOrg(t, client, tenantID, "broken", "", "", "not-json")
	items, err = svc.EnabledIdentitySources(context.Background(), "fenghang", "broken")
	require.NoError(t, err)
	require.Len(t, items, 2)

	// 未知租户：空表
	items, err = svc.EnabledIdentitySources(context.Background(), "no-such", "")
	require.NoError(t, err)
	require.Empty(t, items)
}

// TestOrgUnitGetByCode_OrgBrandFields 通过 gRPC 服务层验证按编码取组织
// （admin GetBranding 的 org 覆盖依赖此 RPC；漏包系统 viewer 时此处 nil）。
func TestOrgUnitGetByCode_OrgBrandFields(t *testing.T) {
	client, _, orgRepo, _ := b2bStackForTest(t)
	tenantID := seedB2BTenant(t, client)
	seedB2BOrg(t, client, tenantID, "portal", "Portal Org", "#0052cc", "")

	svc := &OrgUnitService{orgUnitRepo: orgRepo, log: log.NewHelper(log.DefaultLogger)}

	org, err := svc.GetByCode(context.Background(), &identityV1.GetOrgUnitByCodeRequest{
		TenantId: tenantID,
		Code:     "portal",
	})
	require.NoError(t, err)
	require.NotNil(t, org, "漏包系统 viewer 时隐私层按租户 0 过滤，此处 nil")
	require.Equal(t, "Portal Org", org.GetBrandDisplayName())
}
