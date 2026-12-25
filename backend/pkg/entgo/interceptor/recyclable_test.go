package interceptor

import (
	"context"
	"testing"

	"entgo.io/ent"
	"entgo.io/ent/dialect/sql"
	"github.com/stretchr/testify/require"
)

type fakePredicate func(*sql.Selector)

type fakeQuery struct {
	ent.Query
	predicates []fakePredicate
}

func (q *fakeQuery) Where(ps ...fakePredicate) *fakeQuery {
	q.predicates = append(q.predicates, ps...)
	return q
}

type noWhereQuery struct{ ent.Query }

type badSigQuery struct{ ent.Query }

func (q *badSigQuery) Where(x string) {}

type badElemQuery struct{ ent.Query }

func (q *badElemQuery) Where(xs ...string) {}

func TestSoftDeletedVisibleFlag(t *testing.T) {
	ctx := context.Background()
	require.False(t, SoftDeletedVisible(ctx))
	require.True(t, SoftDeletedVisible(WithSoftDeletedVisible(ctx)))
}

func TestRecyclableInterceptor(t *testing.T) {
	called := false
	next := ent.QuerierFunc(func(ctx context.Context, q ent.Query) (ent.Value, error) {
		called = true
		return "ok", nil
	})
	inter := RecyclableInterceptor()
	querier := inter.Intercept(next)

	// 默认模式：注入 deleted_at IS NULL 谓词
	q := &fakeQuery{}
	val, err := querier.Query(context.Background(), q)
	require.NoError(t, err)
	require.Equal(t, "ok", val)
	require.True(t, called)
	require.Len(t, q.predicates, 1)

	sel := sql.Select("*").From(sql.Table("sys_users"))
	q.predicates[0](sel)
	stmt, _ := sel.Query()
	require.Contains(t, stmt, "deleted_at")
	require.Contains(t, stmt, "IS NULL")

	// WithSoftDeletedVisible：跳过谓词注入
	q2 := &fakeQuery{}
	_, err = querier.Query(WithSoftDeletedVisible(context.Background()), q2)
	require.NoError(t, err)
	require.Empty(t, q2.predicates)

	// fail-closed：无法注入 Where 时必须报错而不是静默放行
	_, err = querier.Query(context.Background(), &noWhereQuery{})
	require.Error(t, err)
	require.Contains(t, err.Error(), "soft-delete where-injection failed")

	_, err = querier.Query(context.Background(), &badSigQuery{})
	require.Error(t, err)

	_, err = querier.Query(context.Background(), &badElemQuery{})
	require.Error(t, err)
}
