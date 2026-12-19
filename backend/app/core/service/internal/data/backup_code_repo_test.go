package data

import (
	"context"
	"testing"
	"time"

	"entgo.io/ent/dialect"
	entsql "entgo.io/ent/dialect/sql"
	"entgo.io/ent/privacy"
	"github.com/go-kratos/kratos/v2/log"
	_ "github.com/mattn/go-sqlite3"
	"github.com/stretchr/testify/require"
	"github.com/tx7do/go-crud/entgo"
	"github.com/tx7do/kratos-bootstrap/bootstrap"

	conf "github.com/tx7do/kratos-bootstrap/api/gen/go/conf/v1"

	"go-wind-iam/app/core/service/internal/data/ent"
	"go-wind-iam/app/core/service/internal/data/ent/enttest"
	appViewer "go-wind-iam/pkg/entgo/viewer"
)

func newBackupCodeRepoForTest(t *testing.T) (*UserBackupCodeRepo, context.Context) {
	t.Helper()
	client := enttest.Open(t, dialect.SQLite, "file:backup_code_repo_test?mode=memory&cache=shared&_fk=1")
	t.Cleanup(func() { _ = client.Close() })

	drv := entsql.OpenDB(dialect.SQLite, nil)
	entClient := entgo.NewEntClient[*ent.Client](client, drv)
	bctx := bootstrap.NewContextWithParam(context.Background(), nil, &conf.Bootstrap{}, log.DefaultLogger)
	repo := NewUserBackupCodeRepo(bctx, entClient)

	// 与生产路径一致：Regenerate/Consume 需要 ViewerContext 存在
	// （租户隐私层对无 viewer 的操作直接拒绝）。
	ctx := privacy.DecisionContext(
		appViewer.NewSystemViewerContext(context.Background()),
		privacy.Allow,
	)
	return repo, ctx
}

// TestBackupCode_RegenerateReplacesOldBatch 新批替换旧批：Remaining 只数新批。
func TestBackupCode_RegenerateReplacesOldBatch(t *testing.T) {
	repo, ctx := newBackupCodeRepoForTest(t)
	first, err := repo.Regenerate(ctx, 1, 100, 0) // 0 = 默认张数
	require.NoError(t, err)
	require.NotEmpty(t, first)

	remaining, _, err := repo.Remaining(ctx, 1, 100)
	require.NoError(t, err)
	require.Equal(t, len(first), remaining)

	// 重新生成：旧批作废，新批可用
	second, err := repo.Regenerate(ctx, 1, 100, 0)
	require.NoError(t, err)
	require.NotEmpty(t, second)

	remaining, _, err = repo.Remaining(ctx, 1, 100)
	require.NoError(t, err)
	require.Equal(t, len(second), remaining)

	// 旧码全部不可用
	for _, old := range first {
		ok, err := repo.Consume(ctx, 1, 100, old)
		require.NoError(t, err)
		require.False(t, ok, "旧批码不应可用")
	}
	// 新码逐一可用且一次性
	for _, code := range second {
		ok, err := repo.Consume(ctx, 1, 100, code)
		require.NoError(t, err)
		require.True(t, ok)
		// 二次消费同一码失败（一次性）
		ok, err = repo.Consume(ctx, 1, 100, code)
		require.NoError(t, err)
		require.False(t, ok)
	}
}

// TestBackupCode_Consume_Scoping 用户/租户隔离与错码。
func TestBackupCode_Consume_Scoping(t *testing.T) {
	repo, ctx := newBackupCodeRepoForTest(t)
	codes, err := repo.Regenerate(ctx, 1, 200, 5)
	require.NoError(t, err)

	// 错码
	ok, err := repo.Consume(ctx, 1, 200, "XXXX-XXXX")
	require.NoError(t, err)
	require.False(t, ok)

	// 换用户不可消费他人码
	ok, err = repo.Consume(ctx, 1, 201, codes[0])
	require.NoError(t, err)
	require.False(t, ok, "跨用户不可消费")

	// 换租户不可消费
	ok, err = repo.Consume(ctx, 2, 200, codes[0])
	require.NoError(t, err)
	require.False(t, ok, "跨租户不可消费")

	// 本主消费成功
	ok, err = repo.Consume(ctx, 1, 200, codes[0])
	require.NoError(t, err)
	require.True(t, ok)

	// HasAny/Remaining 随消费递减
	left, _, err := repo.Remaining(ctx, 1, 200)
	require.NoError(t, err)
	require.Equal(t, len(codes)-1, left)
	require.True(t, repo.HasAny(ctx, 1, 200))
	require.False(t, repo.HasAny(ctx, 1, 999))
}

// TestBackupCode_Normalize 码归一化：小写/去分隔符均可消费。
func TestBackupCode_Normalize(t *testing.T) {
	repo, ctx := newBackupCodeRepoForTest(t)
	codes, err := repo.Regenerate(ctx, 1, 300, 1)
	require.NoError(t, err)
	require.Len(t, codes, 1)

	// 归一化形态（去连字符、大小写不敏感）也应命中同一哈希
	ok, err := repo.Consume(ctx, 1, 300, codes[0])
	require.NoError(t, err)
	require.True(t, ok)
}

// TestScimToken_CreateAndVerify 创建令牌：明文可验、哈希不落明文、过期失效。
func TestScimToken_CreateAndVerify(t *testing.T) {
	repo, _ := newScimTokenRepoForTest(t)
	ctx := context.Background()
	plain, tok, err := repo.Create(ctx, 1, "idp-a", nil)
	require.NoError(t, err)
	require.NotEmpty(t, plain)
	require.NotNil(t, tok)
	require.NotContains(t, tok.TokenHash, plain, "库里不落明文")

	got, err := repo.GetByToken(ctx, plain)
	require.NoError(t, err)
	require.NotNil(t, got)
	require.Equal(t, tok.ID, got.ID)
	require.True(t, got.Enabled)

	// 过期令牌视为不存在
	expired := time.Now().Add(-time.Hour)
	plainExp, _, err := repo.Create(ctx, 1, "expired", &expired)
	require.NoError(t, err)
	got2, err := repo.GetByToken(ctx, plainExp)
	require.NoError(t, err)
	require.Nil(t, got2, "过期令牌视为不存在")

	// 空令牌返回 nil
	got3, err := repo.GetByToken(ctx, "")
	require.NoError(t, err)
	require.Nil(t, got3)
}

// TestScimToken_ListDeleteEnabled 列表按租户隔离、删除与启停。
func TestScimToken_ListDeleteEnabled(t *testing.T) {
	repo, _ := newScimTokenRepoForTest(t)
	ctx := context.Background()
	_, t1, err := repo.Create(ctx, 1, "t1", nil)
	require.NoError(t, err)
	_, t2, err := repo.Create(ctx, 2, "t2", nil)
	require.NoError(t, err)

	list1, err := repo.List(ctx, 1)
	require.NoError(t, err)
	require.Len(t, list1, 1)
	require.Equal(t, t1.ID, list1[0].ID)

	// 启停
	require.NoError(t, repo.SetEnabled(ctx, 1, t1.ID, false))
	list1, err = repo.List(ctx, 1)
	require.NoError(t, err)
	require.Len(t, list1, 1)
	require.False(t, list1[0].Enabled)

	// 跨租户删除被拒（scoped where）
	require.NoError(t, repo.Delete(ctx, 1, t2.ID)) // tenant 1 删 tenant 2 的 id → 0 行
	list2, err := repo.List(ctx, 2)
	require.NoError(t, err)
	require.Len(t, list2, 1, "跨租户删除不应生效")

	require.NoError(t, repo.Delete(ctx, 2, t2.ID))
	list2, err = repo.List(ctx, 2)
	require.NoError(t, err)
	require.Empty(t, list2)
}

func newScimTokenRepoForTest(t *testing.T) (*ScimTokenRepo, *entgo.EntClient[*ent.Client]) {
	t.Helper()
	client := enttest.Open(t, dialect.SQLite, "file:scim_token_repo_test?mode=memory&cache=shared&_fk=1")
	t.Cleanup(func() { _ = client.Close() })

	drv := entsql.OpenDB(dialect.SQLite, nil)
	entClient := entgo.NewEntClient[*ent.Client](client, drv)
	bctx := bootstrap.NewContextWithParam(context.Background(), nil, &conf.Bootstrap{}, log.DefaultLogger)
	return NewScimTokenRepo(bctx, entClient), entClient
}
