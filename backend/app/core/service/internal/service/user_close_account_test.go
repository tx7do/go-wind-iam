package service

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	paginationV1 "github.com/tx7do/go-crud/api/gen/go/pagination/v1"
	"github.com/tx7do/go-utils/trans"

	identityV1 "go-wind-iam/api/gen/go/identity/service/v1"
	"go-wind-iam/app/core/service/internal/data"
)

func TestUserService_CloseAccount_InvalidRequest(t *testing.T) {
	svc := &UserService{}
	_, err := svc.CloseAccount(context.Background(), &identityV1.CloseAccountRequest{})
	require.Error(t, err)
}

func TestUserService_CloseAccount_RejectsDefaultAdmin(t *testing.T) {
	svc := &UserService{userRepo: &stubUserRepo{user: &identityV1.User{
		Id:     trans.Ptr(int64(1)),
		Status: identityV1.User_NORMAL.Enum(),
	}}}
	_, err := svc.CloseAccount(context.Background(), &identityV1.CloseAccountRequest{UserId: 1})
	require.Error(t, err)
	require.Contains(t, err.Error(), "default admin")
}

func TestUserService_CloseAccount_SetsClosedStatus(t *testing.T) {
	repo := &stubUserRepo{user: &identityV1.User{
		Id:     trans.Ptr(int64(7)),
		Status: identityV1.User_NORMAL.Enum(),
	}}
	svc := &UserService{userRepo: repo}

	_, err := svc.CloseAccount(context.Background(), &identityV1.CloseAccountRequest{
		UserId: 7,
		Remark: trans.Ptr("不再使用"),
	})
	require.NoError(t, err)
	require.NotNil(t, repo.lastUpdate)
	require.Equal(t, int64(7), repo.lastUpdate.GetId())
	require.Equal(t, identityV1.User_CLOSED, repo.lastUpdate.Data.GetStatus())
	require.Equal(t, "不再使用", repo.lastUpdate.Data.GetRemark())
	require.ElementsMatch(t, []string{"id", "status", "remark"}, repo.lastUpdate.GetUpdateMask().GetPaths())
}

func TestUserService_CloseAccount_Idempotent(t *testing.T) {
	repo := &stubUserRepo{user: &identityV1.User{
		Id:     trans.Ptr(int64(9)),
		Status: identityV1.User_CLOSED.Enum(),
	}}
	svc := &UserService{userRepo: repo}

	_, err := svc.CloseAccount(context.Background(), &identityV1.CloseAccountRequest{UserId: 9})
	require.NoError(t, err)
	// 已是 CLOSED 时不再写库
	require.Nil(t, repo.lastUpdate)
}

// stubUserRepo 最小 UserRepo 实现（Get / Update / List），其余方法由内嵌的 nil 接口兜底。
type stubUserRepo struct {
	data.UserRepo
	user       *identityV1.User
	lastUpdate *identityV1.UpdateUserRequest
}

func (s *stubUserRepo) Get(_ context.Context, _ *identityV1.GetUserRequest) (*identityV1.User, error) {
	if s.user == nil {
		return nil, identityV1.ErrorNotFound("user not found")
	}
	return proto.Clone(s.user).(*identityV1.User), nil
}

func (s *stubUserRepo) Update(_ context.Context, req *identityV1.UpdateUserRequest) error {
	s.lastUpdate = req
	return nil
}

func (s *stubUserRepo) List(_ context.Context, _ *paginationV1.PagingRequest) (*identityV1.ListUserResponse, error) {
	return &identityV1.ListUserResponse{}, nil
}
