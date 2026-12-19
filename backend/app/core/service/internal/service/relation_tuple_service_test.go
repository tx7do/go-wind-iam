package service

import (
	"testing"

	"github.com/stretchr/testify/require"

	permissionV1 "go-wind-iam/api/gen/go/permission/service/v1"
)

func TestRelationTupleService_Validation(t *testing.T) {
	svc := &RelationTupleService{}

	_, err := svc.Get(t.Context(), nil)
	require.True(t, permissionV1.IsBadRequest(err))

	_, err = svc.Create(t.Context(), nil)
	require.True(t, permissionV1.IsBadRequest(err))

	_, err = svc.Create(t.Context(), &permissionV1.CreateRelationTupleRequest{Data: &permissionV1.RelationTuple{}})
	require.True(t, permissionV1.IsBadRequest(err))

	obj, rel := "document:readme", "viewer"
	_, err = svc.Create(t.Context(), &permissionV1.CreateRelationTupleRequest{
		Data: &permissionV1.RelationTuple{Object: &obj, Relation: &rel},
	})
	require.True(t, permissionV1.IsBadRequest(err))

	_, err = svc.Update(t.Context(), &permissionV1.UpdateRelationTupleRequest{})
	require.True(t, permissionV1.IsBadRequest(err))

	_, err = svc.Update(t.Context(), &permissionV1.UpdateRelationTupleRequest{Data: &permissionV1.RelationTuple{}})
	require.True(t, permissionV1.IsBadRequest(err))

	_, err = svc.Delete(t.Context(), nil)
	require.True(t, permissionV1.IsBadRequest(err))

	_, err = svc.Check(t.Context(), nil)
	require.True(t, permissionV1.IsBadRequest(err))
}
