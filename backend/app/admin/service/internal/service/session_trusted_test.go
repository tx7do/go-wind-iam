package service

import (
	"context"
	"testing"

	"google.golang.org/grpc"

	"github.com/go-kratos/kratos/v2/log"
	"github.com/stretchr/testify/require"
	"github.com/tx7do/go-utils/trans"
	"github.com/tx7do/kratos-bootstrap/bootstrap"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/timestamppb"

	paginationV1 "github.com/tx7do/go-crud/api/gen/go/pagination/v1"

	adminV1 "go-wind-iam/api/gen/go/admin/service/v1"
	authenticationV1 "go-wind-iam/api/gen/go/authentication/service/v1"
	"go-wind-iam/pkg/middleware/auth"
)

// ── SessionService 信任设备代理（stub 客户端只覆写被测方法,其余不触）──

type stubAuthClient struct {
	authenticationV1.AuthenticationServiceClient

	listTrusted    func(ctx context.Context, req *authenticationV1.ListTrustedDevicesRequest) (*authenticationV1.ListTrustedDevicesResponse, error)
	revokeTrusted  func(ctx context.Context, req *authenticationV1.RevokeTrustedDeviceRequest) (*emptypb.Empty, error)
	revokeAllTrust func(ctx context.Context, req *authenticationV1.RevokeAllTrustedDevicesRequest) (*authenticationV1.RevokeTrustedDevicesResponse, error)
	listRiskEvents func(ctx context.Context, req *paginationV1.PagingRequest) (*authenticationV1.ListRiskEventsResponse, error)
}

func (s *stubAuthClient) ListTrustedDevices(ctx context.Context, req *authenticationV1.ListTrustedDevicesRequest, _ ...grpc.CallOption) (*authenticationV1.ListTrustedDevicesResponse, error) {
	return s.listTrusted(ctx, req)
}

func (s *stubAuthClient) RevokeTrustedDevice(ctx context.Context, req *authenticationV1.RevokeTrustedDeviceRequest, _ ...grpc.CallOption) (*emptypb.Empty, error) {
	return s.revokeTrusted(ctx, req)
}

func (s *stubAuthClient) RevokeAllTrustedDevices(ctx context.Context, req *authenticationV1.RevokeAllTrustedDevicesRequest, _ ...grpc.CallOption) (*authenticationV1.RevokeTrustedDevicesResponse, error) {
	return s.revokeAllTrust(ctx, req)
}

func (s *stubAuthClient) ListRiskEvents(ctx context.Context, req *paginationV1.PagingRequest, _ ...grpc.CallOption) (*authenticationV1.ListRiskEventsResponse, error) {
	return s.listRiskEvents(ctx, req)
}

func newSessionServiceForTest(t *testing.T, stub *stubAuthClient) *SessionService {
	t.Helper()
	bctx := bootstrap.NewContextWithParam(context.Background(), nil, nil, log.DefaultLogger)
	return NewSessionService(bctx, stub)
}

func operatorCtx(userID int64) context.Context {
	return auth.NewContext(context.Background(), &authenticationV1.UserTokenPayload{
		UserId: userID,
	})
}

// TestSessionService_ListMyTrustedDevices 自助列表取操作者 ID 并做字段映射。
func TestSessionService_ListMyTrustedDevices(t *testing.T) {
	var gotUID int64
	stub := &stubAuthClient{
		listTrusted: func(_ context.Context, req *authenticationV1.ListTrustedDevicesRequest) (*authenticationV1.ListTrustedDevicesResponse, error) {
			gotUID = req.GetUserId()
			return &authenticationV1.ListTrustedDevicesResponse{
				Items: []*authenticationV1.TrustedDeviceItem{{
					Token:       "tok-full-value-hex",
					TokenPrefix: "tok-full",
					DeviceId:    "phone",
					Ip:          "10.0.0.1",
					IssuedAt:    timestamppb.Now(),
				}},
			}, nil
		},
	}
	svc := newSessionServiceForTest(t, stub)

	resp, err := svc.ListMyTrustedDevices(operatorCtx(77), &emptypb.Empty{})
	require.NoError(t, err)
	require.EqualValues(t, 77, gotUID, "自助视角必须用操作者 ID")
	require.Len(t, resp.GetItems(), 1)
	require.Equal(t, "tok-full-value-hex", resp.GetItems()[0].GetToken())
	require.Equal(t, "phone", resp.GetItems()[0].GetDeviceId())
}

// TestSessionService_RevokeMyTrustedDevice 校验与转发。
func TestSessionService_RevokeMyTrustedDevice(t *testing.T) {
	var gotToken string
	var gotUID int64
	stub := &stubAuthClient{
		revokeTrusted: func(_ context.Context, req *authenticationV1.RevokeTrustedDeviceRequest) (*emptypb.Empty, error) {
			gotToken = req.GetToken()
			gotUID = req.GetUserId()
			return &emptypb.Empty{}, nil
		},
	}
	svc := newSessionServiceForTest(t, stub)

	_, err := svc.RevokeMyTrustedDevice(operatorCtx(77), &adminV1.RevokeMyTrustedDeviceRequest{Token: ""})
	require.Error(t, err, "空 token 应 400")

	_, err = svc.RevokeMyTrustedDevice(operatorCtx(77), &adminV1.RevokeMyTrustedDeviceRequest{Token: "tok"})
	require.NoError(t, err)
	require.Equal(t, "tok", gotToken)
	require.EqualValues(t, 77, gotUID)
}

// TestSessionService_RevokeAllMyTrustedDevices 数量透传。
func TestSessionService_RevokeAllMyTrustedDevices(t *testing.T) {
	stub := &stubAuthClient{
		revokeAllTrust: func(context.Context, *authenticationV1.RevokeAllTrustedDevicesRequest) (*authenticationV1.RevokeTrustedDevicesResponse, error) {
			return &authenticationV1.RevokeTrustedDevicesResponse{Revoked: 3}, nil
		},
	}
	svc := newSessionServiceForTest(t, stub)

	resp, err := svc.RevokeAllMyTrustedDevices(operatorCtx(77), &emptypb.Empty{})
	require.NoError(t, err)
	require.EqualValues(t, 3, resp.GetRevoked())
}

// TestSessionService_UserTrustedDevicesValidation 管理员代管的参数校验。
func TestSessionService_UserTrustedDevicesValidation(t *testing.T) {
	svc := newSessionServiceForTest(t, &stubAuthClient{})

	_, err := svc.ListUserTrustedDevices(operatorCtx(1), &adminV1.ListUserTrustedDevicesRequest{Id: 0})
	require.Error(t, err, "user_id 必填")

	_, err = svc.RevokeUserTrustedDevices(operatorCtx(1), &adminV1.RevokeUserTrustedDevicesRequest{Id: 0})
	require.Error(t, err, "user_id 必填")
}

// ── RiskEventService 代理 ──

// TestRiskEventService_List 透传分页请求。
func TestRiskEventService_List(t *testing.T) {
	var gotReq *paginationV1.PagingRequest
	stub := &stubAuthClient{
		listRiskEvents: func(_ context.Context, req *paginationV1.PagingRequest) (*authenticationV1.ListRiskEventsResponse, error) {
			gotReq = req
			return &authenticationV1.ListRiskEventsResponse{}, nil
		},
	}
	bctx := bootstrap.NewContextWithParam(context.Background(), nil, nil, log.DefaultLogger)
	svc := NewRiskEventService(bctx, stub)

	req := &paginationV1.PagingRequest{Page: trans.Ptr(uint32(2))}
	_, err := svc.List(context.Background(), req)
	require.NoError(t, err)
	require.Equal(t, req, gotReq, "分页请求应原样透传")
}
