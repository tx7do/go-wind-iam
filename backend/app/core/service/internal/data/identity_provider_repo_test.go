package data

import (
	"context"
	"testing"

	"entgo.io/ent/dialect"
	entsql "entgo.io/ent/dialect/sql"
	"github.com/go-kratos/kratos/v2/log"
	_ "github.com/mattn/go-sqlite3"
	"github.com/stretchr/testify/require"
	entCrud "github.com/tx7do/go-crud/entgo"
	conf "github.com/tx7do/kratos-bootstrap/api/gen/go/conf/v1"
	"github.com/tx7do/kratos-bootstrap/bootstrap"

	"go-wind-iam/app/core/service/internal/data/ent"
	"go-wind-iam/app/core/service/internal/data/ent/enttest"
	appViewer "go-wind-iam/pkg/entgo/viewer"
)

func TestIdentityProviderRepo_UpdatePersistsEmailDomains(t *testing.T) {
	client := enttest.Open(t, dialect.SQLite, "file:idp_repo_test?mode=memory&cache=shared&_fk=1")
	t.Cleanup(func() { _ = client.Close() })

	drv := entsql.OpenDB(dialect.SQLite, nil)
	entClient := entCrud.NewEntClient[*ent.Client](client, drv)
	bctx := bootstrap.NewContextWithParam(context.Background(), nil, &conf.Bootstrap{}, log.DefaultLogger)
	repo := NewIdentityProviderRepo(bctx, entClient)
	ctx := appViewer.NewSystemViewerContext(context.Background())

	created, err := repo.Create(ctx, &IdentityProvider{
		TenantID:     1,
		Name:         "  Acme-OIDC ",
		Type:         IdentityProviderTypeOIDC,
		DisplayName:  "ACME",
		Config:       `{"clientId":"c1"}`,
		EmailDomains: []string{"acme.com"},
		Enabled:      true,
		SortOrder:    1,
	})
	require.NoError(t, err)
	require.Equal(t, "acme-oidc", created.Name, "name 应规范为小写去空格")

	// Update 必须持久化 EmailDomains（回归：此前漏调 SetEmailDomains）
	created.DisplayName = "ACME Corp"
	created.EmailDomains = []string{"acme.com", "acme.io"}
	require.NoError(t, repo.Update(ctx, created))

	got, err := repo.GetByName(ctx, 1, "acme-oidc")
	require.NoError(t, err)
	require.NotNil(t, got)
	require.Equal(t, "ACME Corp", got.DisplayName)
	require.Equal(t, []string{"acme.com", "acme.io"}, got.EmailDomains)

	// List / ListAllEnabled / Get / Delete
	list, err := repo.List(ctx, 1, true)
	require.NoError(t, err)
	require.Len(t, list, 1)

	allEnabled, err := repo.ListAllEnabled(ctx)
	require.NoError(t, err)
	require.Len(t, allEnabled, 1)

	byID, err := repo.Get(ctx, created.ID)
	require.NoError(t, err)
	require.Equal(t, created.ID, byID.ID)

	require.NoError(t, repo.Delete(ctx, created.ID))
	missing, err := repo.Get(ctx, created.ID)
	require.NoError(t, err)
	require.Nil(t, missing)
}

func TestIdentityProviderConfigParsers(t *testing.T) {
	oidcCfg, err := ParseOIDCConfig("")
	require.NoError(t, err)
	require.Empty(t, oidcCfg.Issuer)

	oidcCfg, err = ParseOIDCConfig(`{"issuer":"https://idp.example","clientId":"abc"}`)
	require.NoError(t, err)
	require.Equal(t, "https://idp.example", oidcCfg.Issuer)

	_, err = ParseOIDCConfig("{bad")
	require.Error(t, err)

	samlCfg, err := ParseSAMLConfig("")
	require.NoError(t, err)
	require.Empty(t, samlCfg.EntityID)

	samlCfg, err = ParseSAMLConfig(`{"entityId":"sp-1"}`)
	require.NoError(t, err)
	require.Equal(t, "sp-1", samlCfg.EntityID)

	_, err = ParseSAMLConfig("{bad")
	require.Error(t, err)
}
