package data

import (
	"context"
	"testing"

	"entgo.io/ent/dialect"
	entsql "entgo.io/ent/dialect/sql"
	"github.com/go-kratos/kratos/v2/log"
	_ "github.com/mattn/go-sqlite3"
	"github.com/stretchr/testify/require"
	"github.com/tx7do/go-crud/entgo"
	"github.com/tx7do/go-utils/trans"
	"github.com/tx7do/kratos-bootstrap/bootstrap"

	conf "github.com/tx7do/kratos-bootstrap/api/gen/go/conf/v1"

	identityV1 "go-wind-iam/api/gen/go/identity/service/v1"
	"go-wind-iam/app/core/service/internal/data/ent"
	"go-wind-iam/app/core/service/internal/data/ent/enttest"
	"go-wind-iam/app/core/service/internal/data/ent/orgunit"
	appViewer "go-wind-iam/pkg/entgo/viewer"
)

// newOrgUnitRepoForTest 内存 SQLite 的最小可用 OrgUnitRepo（真实 ent 客户端 + 真实 mapper）。
// 回归背景：B2B 批次新增的三列（brand_display_name/brand_primary_color/idp_filter_json）
// 曾漏出 CreateWithTx/Update 显式 setter 链——「200 但零写入」，实机 E2E 才抓到。
func newOrgUnitRepoForTest(t *testing.T) (*OrgUnitRepo, *ent.Client) {
	t.Helper()
	client := enttest.Open(t, dialect.SQLite, "file:org_unit_repo_test?mode=memory&cache=shared&_fk=1")
	t.Cleanup(func() { _ = client.Close() })

	drv := entsql.OpenDB(dialect.SQLite, nil)
	entClient := entgo.NewEntClient[*ent.Client](client, drv)
	bctx := bootstrap.NewContextWithParam(context.Background(), nil, &conf.Bootstrap{}, log.DefaultLogger)

	return NewOrgUnitRepo(bctx, entClient), client
}

// TestOrgUnitRepo_BrandFieldsRoundTrip 组织级品牌/身份源过滤三列必须真正落库
// （创建 + 更新两条显式 setter 链全覆盖——漏链即本测试红）。
func TestOrgUnitRepo_BrandFieldsRoundTrip(t *testing.T) {
	ctx := appViewer.NewSystemViewerContext(context.Background())
	repo, client := newOrgUnitRepoForTest(t)

	// ── 创建路径 ──
	require.NoError(t, repo.Create(ctx, &identityV1.CreateOrgUnitRequest{
		Data: &identityV1.OrgUnit{
			TenantId:          trans.Ptr(int64(1001)),
			Name:              trans.Ptr("E2E 部门"),
			Code:              trans.Ptr("e2e-org"),
			BrandDisplayName:  trans.Ptr("Portal Org"),
			BrandPrimaryColor: trans.Ptr("#0052cc"),
			IdpFilterJson:     trans.Ptr(`["feishu"]`),
		},
	}))

	org, err := client.OrgUnit.Query().
		Where(orgunit.CodeEQ("e2e-org")).
		Only(ctx)
	require.NoError(t, err)
	require.Equal(t, "Portal Org", derefStr(org.BrandDisplayName), "创建链漏 SetNillableBrandDisplayName 即此处红")
	require.Equal(t, "#0052cc", derefStr(org.BrandPrimaryColor))
	require.Equal(t, `["feishu"]`, derefStr(org.IdpFilterJSON))

	// ── 更新路径 ──
	dto, err := repo.GetByCode(ctx, 1001, "e2e-org")
	require.NoError(t, err)
	require.NotNil(t, dto)

	require.NoError(t, repo.Update(ctx, &identityV1.UpdateOrgUnitRequest{
		Id: dto.GetId(),
		Data: &identityV1.OrgUnit{
			Name:              dto.Name,
			Code:              dto.Code,
			BrandDisplayName:  trans.Ptr("Renamed Org"),
			BrandPrimaryColor: trans.Ptr("#1677ff"),
			IdpFilterJson:     trans.Ptr(`["github"]`),
		},
	}))

	updated, err := client.OrgUnit.Get(ctx, org.ID)
	require.NoError(t, err)
	require.Equal(t, "Renamed Org", derefStr(updated.BrandDisplayName), "更新链漏 SetNillableBrandDisplayName 即此处红")
	require.Equal(t, "#1677ff", derefStr(updated.BrandPrimaryColor))
	require.Equal(t, `["github"]`, derefStr(updated.IdpFilterJSON))
}

// TestOrgUnitRepo_GetByCode 编码查询：命中 / 跨租户不串 / 缺参返回 nil 不报错。
func TestOrgUnitRepo_GetByCode(t *testing.T) {
	ctx := appViewer.NewSystemViewerContext(context.Background())
	repo, client := newOrgUnitRepoForTest(t)

	require.NoError(t, repo.Create(ctx, &identityV1.CreateOrgUnitRequest{
		Data: &identityV1.OrgUnit{TenantId: trans.Ptr(int64(1001)), Name: trans.Ptr("A"), Code: trans.Ptr("org-a")},
	}))
	require.NoError(t, repo.Create(ctx, &identityV1.CreateOrgUnitRequest{
		Data: &identityV1.OrgUnit{TenantId: trans.Ptr(int64(1002)), Name: trans.Ptr("B"), Code: trans.Ptr("org-a")},
	}))
	_ = client // 同编码不同租户：靠 tenant_id 区分

	found, err := repo.GetByCode(ctx, 1001, "org-a")
	require.NoError(t, err)
	require.NotNil(t, found)
	require.Equal(t, int64(1001), found.GetTenantId())

	// 跨租户编码不串
	other, err := repo.GetByCode(ctx, 1002, "org-a")
	require.NoError(t, err)
	require.NotNil(t, other)
	require.NotEqual(t, found.GetId(), other.GetId())

	// 未命中 / 缺参：nil 不报错（调用方静默回退租户主题的契约）
	miss, err := repo.GetByCode(ctx, 1001, "no-such")
	require.NoError(t, err)
	require.Nil(t, miss)

	empty, err := repo.GetByCode(ctx, 1001, "")
	require.NoError(t, err)
	require.Nil(t, empty)
}

