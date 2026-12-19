package data

import (
	"testing"

	"github.com/stretchr/testify/require"

	permissionV1 "go-wind-iam/api/gen/go/permission/service/v1"
)

func tuple(obj, rel, user string) *permissionV1.RelationTuple {
	return &permissionV1.RelationTuple{Object: &obj, Relation: &rel, User: &user}
}

func TestCheckTuples_Direct(t *testing.T) {
	tuples := []*permissionV1.RelationTuple{
		tuple("document:readme", "viewer", "user:42"),
	}
	require.True(t, checkTuples(tuples, "document:readme", "viewer", "user:42"))
	require.False(t, checkTuples(tuples, "document:readme", "viewer", "user:43"))
	require.False(t, checkTuples(tuples, "document:readme", "owner", "user:42"))
	require.False(t, checkTuples(tuples, "document:other", "viewer", "user:42"))
}

func TestCheckTuples_Userset(t *testing.T) {
	tuples := []*permissionV1.RelationTuple{
		tuple("document:readme", "viewer", "group:eng#member"),
		tuple("group:eng", "member", "user:42"),
	}
	require.True(t, checkTuples(tuples, "document:readme", "viewer", "user:42"))
	require.False(t, checkTuples(tuples, "document:readme", "viewer", "user:43"))
}

func TestCheckTuples_Parent(t *testing.T) {
	tuples := []*permissionV1.RelationTuple{
		tuple("document:readme", "parent", "folder:docs"),
		tuple("folder:docs", "viewer", "user:42"),
	}
	require.True(t, checkTuples(tuples, "document:readme", "viewer", "user:42"))
	require.False(t, checkTuples(tuples, "document:readme", "viewer", "user:43"))
}

func TestCheckTuples_ParentChain(t *testing.T) {
	tuples := []*permissionV1.RelationTuple{
		tuple("document:readme", "parent", "folder:docs"),
		tuple("folder:docs", "parent", "folder:root"),
		tuple("folder:root", "viewer", "user:7"),
	}
	require.True(t, checkTuples(tuples, "document:readme", "viewer", "user:7"))
}

func TestCheckTuples_CycleSafe(t *testing.T) {
	tuples := []*permissionV1.RelationTuple{
		tuple("folder:a", "parent", "folder:b"),
		tuple("folder:b", "parent", "folder:a"),
	}
	require.False(t, checkTuples(tuples, "folder:a", "viewer", "user:1"))
}

func TestIndexHash(t *testing.T) {
	require.Equal(t, 9, indexHash("group:eng#member"))
	require.Equal(t, -1, indexHash("user:42"))
}
