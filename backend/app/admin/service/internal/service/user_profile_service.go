package service

import (
	"context"

	"github.com/go-kratos/kratos/v2/log"

	"github.com/tx7do/go-utils/trans"
	"github.com/tx7do/kratos-bootstrap/bootstrap"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/fieldmaskpb"

	adminV1 "go-wind-iam/api/gen/go/admin/service/v1"
	authenticationV1 "go-wind-iam/api/gen/go/authentication/service/v1"
	identityV1 "go-wind-iam/api/gen/go/identity/service/v1"
	permissionV1 "go-wind-iam/api/gen/go/permission/service/v1"

	"go-wind-iam/pkg/middleware/auth"
)

type UserProfileService struct {
	adminV1.UserProfileServiceHTTPServer

	log *log.Helper

	userServiceClient     identityV1.UserServiceClient
	tenantServiceClient   identityV1.TenantServiceClient
	orgUnitServiceClient  identityV1.OrgUnitServiceClient
	positionServiceClient identityV1.PositionServiceClient

	roleServiceClient permissionV1.RoleServiceClient

	userCredentialServiceClient authenticationV1.UserCredentialServiceClient

	authenticationServiceClient authenticationV1.AuthenticationServiceClient
}

func NewUserProfileService(
	ctx *bootstrap.Context,
	userServiceClient identityV1.UserServiceClient,
	tenantServiceClient identityV1.TenantServiceClient,
	orgUnitServiceClient identityV1.OrgUnitServiceClient,
	positionServiceClient identityV1.PositionServiceClient,
	roleServiceClient permissionV1.RoleServiceClient,
	userCredentialServiceClient authenticationV1.UserCredentialServiceClient,
	authenticationServiceClient authenticationV1.AuthenticationServiceClient,
) *UserProfileService {
	return &UserProfileService{
		log:                         ctx.NewLoggerHelper("user-profile/service/admin-service"),
		userServiceClient:           userServiceClient,
		tenantServiceClient:         tenantServiceClient,
		orgUnitServiceClient:        orgUnitServiceClient,
		positionServiceClient:       positionServiceClient,
		roleServiceClient:           roleServiceClient,
		userCredentialServiceClient: userCredentialServiceClient,
		authenticationServiceClient: authenticationServiceClient,
	}
}

func (s *UserProfileService) GetUser(ctx context.Context, _ *emptypb.Empty) (*identityV1.User, error) {
	operator, err := auth.FromContext(ctx)
	if err != nil {
		return nil, err
	}

	resp, err := s.userServiceClient.Get(ctx, &identityV1.GetUserRequest{
		QueryBy: &identityV1.GetUserRequest_Id{
			Id: operator.UserId,
		},
	})
	if err != nil {
		return nil, err
	}

	return resp, nil
}

func (s *UserProfileService) UpdateUser(ctx context.Context, req *identityV1.UpdateUserRequest) (*emptypb.Empty, error) {
	operator, err := auth.FromContext(ctx)
	if err != nil {
		return nil, err
	}

	req.Data.Id = trans.Ptr(operator.UserId)
	req.Id = operator.UserId

	return s.userServiceClient.Update(ctx, req)
}

func (s *UserProfileService) ChangePassword(ctx context.Context, req *identityV1.ChangePasswordRequest) (*emptypb.Empty, error) {
	// 获取操作人信息
	operator, err := auth.FromContext(ctx)
	if err != nil {
		return nil, err
	}

	if _, err = s.userCredentialServiceClient.ChangeCredential(ctx, &authenticationV1.ChangeCredentialRequest{
		IdentityType:  authenticationV1.UserCredential_USERNAME,
		Identifier:    operator.GetUsername(),
		OldCredential: req.GetOldPassword(),
		NewCredential: req.GetNewPassword(),
	}); err != nil {
		return nil, err
	}

	// 改密成功后吊销本人全部客户端类型的令牌（含当前会话），
	// 防止凭据泄露后旧令牌继续可用；前端在成功回调中引导重新登录。
	for _, clientType := range []authenticationV1.ClientType{
		authenticationV1.ClientType_admin,
		authenticationV1.ClientType_collector,
	} {
		if _, rErr := s.authenticationServiceClient.Logout(ctx, &authenticationV1.LogoutRequest{
			UserId:     operator.GetUserId(),
			ClientType: clientType,
		}); rErr != nil {
			s.log.Errorf("revoke tokens after password change failed for user [%d] [%v]: %v",
				operator.GetUserId(), clientType, rErr)
		}
	}

	return &emptypb.Empty{}, nil
}

// UploadAvatar 上传/设置头像。社区版仅支持外部 URL（对象存储落盘属于存储域，
// 后续按需随 storage 域一起从母本拷贝恢复）。
func (s *UserProfileService) UploadAvatar(ctx context.Context, req *identityV1.UploadAvatarRequest) (*identityV1.UploadAvatarResponse, error) {
	operator, err := auth.FromContext(ctx)
	if err != nil {
		return nil, err
	}
	if req == nil {
		return nil, adminV1.ErrorBadRequest("invalid parameter")
	}

	avatarURL := req.GetImageUrl()
	if avatarURL == "" {
		return nil, adminV1.ErrorBadRequest("image_url is required")
	}

	if err = s.updateAvatar(ctx, operator.GetUserId(), avatarURL); err != nil {
		return nil, err
	}

	return &identityV1.UploadAvatarResponse{Url: avatarURL}, nil
}

// DeleteAvatar 清空头像
func (s *UserProfileService) DeleteAvatar(ctx context.Context, _ *emptypb.Empty) (*emptypb.Empty, error) {
	operator, err := auth.FromContext(ctx)
	if err != nil {
		return nil, err
	}

	if err = s.updateAvatar(ctx, operator.GetUserId(), ""); err != nil {
		return nil, err
	}

	return &emptypb.Empty{}, nil
}

// BindContact 绑定手机号/邮箱。
// 注：短信/邮件验证码的下发与会话校验链路尚未接入，此处只更新账号联系方式；
// 请求中的验证码在验证码服务落地后再补充校验。
func (s *UserProfileService) BindContact(ctx context.Context, req *identityV1.BindContactRequest) (*emptypb.Empty, error) {
	operator, err := auth.FromContext(ctx)
	if err != nil {
		return nil, err
	}
	if req == nil {
		return nil, adminV1.ErrorBadRequest("invalid parameter")
	}

	data := &identityV1.User{
		Id:        trans.Ptr(operator.GetUserId()),
		UpdatedBy: trans.Ptr(operator.GetUserId()),
	}
	var paths []string

	switch contact := req.GetContact().(type) {
	case *identityV1.BindContactRequest_Phone:
		phone := contact.Phone.GetPhone()
		if phone == "" {
			return nil, adminV1.ErrorBadRequest("phone is required")
		}
		data.Mobile = trans.Ptr(phone)
		paths = []string{"id", "mobile", "updated_by"}

	case *identityV1.BindContactRequest_Email:
		email := contact.Email.GetEmail()
		if email == "" {
			return nil, adminV1.ErrorBadRequest("email is required")
		}
		data.Email = trans.Ptr(email)
		paths = []string{"id", "email", "updated_by"}

	default:
		return nil, adminV1.ErrorBadRequest("invalid contact")
	}

	if _, err = s.userServiceClient.Update(ctx, &identityV1.UpdateUserRequest{
		Id:         operator.GetUserId(),
		Data:       data,
		UpdateMask: &fieldmaskpb.FieldMask{Paths: paths},
	}); err != nil {
		return nil, err
	}

	return &emptypb.Empty{}, nil
}

// VerifyContact 校验联系方式是否已绑定到当前账号。
// 注：验证码下发/存储链路尚未接入，当前按"与账号已绑定联系方式一致"判定。
func (s *UserProfileService) VerifyContact(ctx context.Context, req *identityV1.VerifyContactRequest) (*emptypb.Empty, error) {
	operator, err := auth.FromContext(ctx)
	if err != nil {
		return nil, err
	}
	if req == nil {
		return nil, adminV1.ErrorBadRequest("invalid parameter")
	}

	user, err := s.userServiceClient.Get(ctx, &identityV1.GetUserRequest{
		QueryBy: &identityV1.GetUserRequest_Id{Id: operator.GetUserId()},
	})
	if err != nil {
		return nil, err
	}

	switch contact := req.GetContact().(type) {
	case *identityV1.VerifyContactRequest_Phone:
		if contact.Phone.GetPhone() == "" {
			return nil, adminV1.ErrorBadRequest("phone is required")
		}
		if contact.Phone.GetPhone() != user.GetMobile() {
			return nil, adminV1.ErrorBadRequest("phone does not match the bound contact")
		}

	case *identityV1.VerifyContactRequest_Email:
		if contact.Email.GetEmail() == "" {
			return nil, adminV1.ErrorBadRequest("email is required")
		}
		if contact.Email.GetEmail() != user.GetEmail() {
			return nil, adminV1.ErrorBadRequest("email does not match the bound contact")
		}

	default:
		return nil, adminV1.ErrorBadRequest("invalid contact")
	}

	return &emptypb.Empty{}, nil
}

// updateAvatar 更新当前用户头像字段
func (s *UserProfileService) updateAvatar(ctx context.Context, userID int64, avatar string) error {
	_, err := s.userServiceClient.Update(ctx, &identityV1.UpdateUserRequest{
		Id: userID,
		Data: &identityV1.User{
			Id:        trans.Ptr(userID),
			Avatar:    trans.Ptr(avatar),
			UpdatedBy: trans.Ptr(userID),
		},
		UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"id", "avatar", "updated_by"}},
	})
	return err
}
