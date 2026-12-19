package service

import (
	"context"
	"github.com/go-kratos/kratos/v2/log"

	"google.golang.org/protobuf/types/known/emptypb"

	"github.com/tx7do/kratos-bootstrap/bootstrap"

	adminV1 "go-wind-iam/api/gen/go/admin/service/v1"
	authenticationV1 "go-wind-iam/api/gen/go/authentication/service/v1"

	"go-wind-iam/pkg/middleware/auth"
)

// MfaService MFA 管理/挑战 BFF:转发 core 的 MFAService。
// 闸门口径:管理侧 RPC 走登录态即可(本人 MFA 操作),管理端救援在 DisableMFA
// 的 core 语义里已随 IAM proto 收窄为仅本人;登录挑战侧(VerifyMFAChallenge)
// 免鉴权,在 rest_server 白名单放行。
type MfaService struct {
	adminV1.MfaServiceHTTPServer

	log *log.Helper

	mfaServiceClient authenticationV1.MFAServiceClient
}

func NewMfaService(
	ctx *bootstrap.Context,
	mfaServiceClient authenticationV1.MFAServiceClient,
) *MfaService {
	return &MfaService{
		log:              ctx.NewLoggerHelper("mfa/service/admin-service"),
		mfaServiceClient: mfaServiceClient,
	}
}

func (s *MfaService) GetMFAStatus(ctx context.Context, req *authenticationV1.GetMFAStatusRequest) (*authenticationV1.GetMFAStatusResponse, error) {
	return s.mfaServiceClient.GetMFAStatus(ctx, req)
}

func (s *MfaService) ListEnrolledMethods(ctx context.Context, req *authenticationV1.ListEnrolledMethodsRequest) (*authenticationV1.ListEnrolledMethodsResponse, error) {
	return s.mfaServiceClient.ListEnrolledMethods(ctx, req)
}

func (s *MfaService) StartEnrollMethod(ctx context.Context, req *authenticationV1.StartEnrollMethodRequest) (*authenticationV1.StartEnrollMethodResponse, error) {
	operator, err := auth.FromContext(ctx)
	if err != nil {
		return nil, err
	}
	_ = operator // core 侧按 operator 元数据定位本人
	return s.mfaServiceClient.StartEnrollMethod(ctx, req)
}

func (s *MfaService) ConfirmEnrollMethod(ctx context.Context, req *authenticationV1.ConfirmEnrollMethodRequest) (*authenticationV1.ConfirmEnrollMethodResponse, error) {
	return s.mfaServiceClient.ConfirmEnrollMethod(ctx, req)
}

func (s *MfaService) DisableMFA(ctx context.Context, req *authenticationV1.DisableMFARequest) (*emptypb.Empty, error) {
	return s.mfaServiceClient.DisableMFA(ctx, req)
}

// StartMFAChallenge 发起登录阶段挑战（免鉴权入口，直接转发）。
func (s *MfaService) StartMFAChallenge(ctx context.Context, req *authenticationV1.StartMFAChallengeRequest) (*authenticationV1.StartMFAChallengeResponse, error) {
	return s.mfaServiceClient.StartMFAChallenge(withClientMeta(ctx), req)
}

// VerifyMFAChallenge 登录挑战验证:免鉴权入口(白名单),直接转发。
func (s *MfaService) VerifyMFAChallenge(ctx context.Context, req *authenticationV1.VerifyMFAChallengeRequest) (*authenticationV1.VerifyMFAChallengeResponse, error) {
	// 同 Login：把真实客户端 IP/UA 透传给 core，供设备会话记录 IP/地理位置/UA
	return s.mfaServiceClient.VerifyMFAChallenge(withClientMeta(ctx), req)
}

// GenerateBackupCodes 生成一批备份码（明文仅返回一次）。
func (s *MfaService) GenerateBackupCodes(ctx context.Context, req *authenticationV1.GenerateBackupCodesRequest) (*authenticationV1.GenerateBackupCodesResponse, error) {
	return s.mfaServiceClient.GenerateBackupCodes(ctx, req)
}

func (s *MfaService) ListBackupCodes(ctx context.Context, req *authenticationV1.ListBackupCodesRequest) (*authenticationV1.ListBackupCodesResponse, error) {
	return s.mfaServiceClient.ListBackupCodes(ctx, req)
}

func (s *MfaService) RevokeMFADevice(ctx context.Context, req *authenticationV1.RevokeMFADeviceRequest) (*emptypb.Empty, error) {
	return s.mfaServiceClient.RevokeMFADevice(ctx, req)
}

var _ = adminV1.ErrorBadRequest
