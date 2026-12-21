package service

import (
	"context"
	"errors"
	"strings"

	"github.com/tx7do/go-utils/mailer"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/fieldmaskpb"

	authenticationV1 "go-wind-iam/api/gen/go/authentication/service/v1"
	identityV1 "go-wind-iam/api/gen/go/identity/service/v1"
	"go-wind-iam/app/core/service/internal/data"
	"go-wind-iam/pkg/constants"
	"go-wind-iam/pkg/mailtext"
	"go-wind-iam/pkg/middleware/auth"
	"go-wind-iam/pkg/netutil"
)

// 自助注册与找回闭环（P12）：
//
//   - 注册：SendRegisterCode → 校验验证码 → RegisterByCode 建号（分配默认角色）
//   - 找回密码：SendPasswordResetCode → 校验验证码 → ResetPasswordByCode 改密 + 全端下线
//   - 邮箱换绑：SendEmailBindCode（发到新邮箱）→ 校验验证码 → ConfirmEmailBind 更新邮箱
//
// 验证码统一走 VerificationCodeCache（Redis，取即删 + 失败计数 + 频控）。
// 邮件发送走 sys_notification_channels 中第一个启用的 EMAIL 渠道（直发，不经通知路由）。

// sendVerificationMail 发送验证码邮件（模板渲染优先，mailtext 回落）。
//
// 发送失败返回 error（调用方决定是否把错误上抛）——验证码已经写入缓存，
// 用户若没收到可以重发（重发节流 60s）。
func (s *AuthenticationService) sendVerificationMail(ctx context.Context, target, scene, code string) error {
	account, err := s.notificationChannelRepo.GetFirstEnabledEmailChannel(ctx)
	if err != nil {
		return err
	}

	var title, content string
	switch scene {
	case data.VerificationSceneRegister:
		title, content = s.renderRegisterCode(ctx, code)
	case data.VerificationSceneResetPassword:
		title, content = s.renderPwdResetCode(ctx, code)
	default:
		title, content = renderContactBindCode(ctx, s.transactionalMailer, code)
	}

	return mailer.SendMail(ctx, mailer.SmtpConfig{
		Host:     account.Host,
		Port:     account.Port,
		Username: account.Username,
		Password: account.Password,
		From:     account.From,
		FromName: account.FromName,
		TlsMode:  account.TlsMode,
	}, []string{target}, title, content)
}

// renderRegisterCode 注册验证码邮件文案。
func (s *AuthenticationService) renderRegisterCode(ctx context.Context, code string) (string, string) {
	return mailtext.RegisterCode(ctx, code)
}

// renderPwdResetCode 找回密码验证码邮件文案（模板 pwd_reset_code 可覆写）。
func (s *AuthenticationService) renderPwdResetCode(ctx context.Context, code string) (string, string) {
	return renderPwdResetCode(ctx, s.transactionalMailer, code)
}

// issueCode 生成并发送验证码；频控/发送失败统一转换错误。
func (s *AuthenticationService) issueCode(ctx context.Context, scene, email string) error {
	ip := netutil.ClientIPFromContext(ctx)
	code, err := s.verificationCodeCache.Issue(ctx, scene, email, ip)
	if err != nil {
		if errors.Is(err, data.ErrVerificationCodeTooFrequent) {
			return authenticationV1.ErrorTooManyRequests("verification code requested too frequently")
		}
		return authenticationV1.ErrorInternalServerError("issue verification code failed")
	}
	if err = s.sendVerificationMail(ctx, email, scene, code); err != nil {
		s.log.Errorf("send verification mail to [%s] failed: %s", email, err.Error())
		return authenticationV1.ErrorServiceUnavailable("send verification mail failed")
	}
	return nil
}

// SendRegisterCode 发送注册验证码。
//
// 邮箱已被占用时同样返回成功（不泄露账号是否存在），但验证码写入缓存；
// 真正注册时 RegisterByCode 会再次校验邮箱占用。
func (s *AuthenticationService) SendRegisterCode(ctx context.Context, req *authenticationV1.SendVerificationCodeRequest) (*emptypb.Empty, error) {
	email := normalizeEmail(req.GetEmail())
	if email == "" {
		return nil, authenticationV1.ErrorBadRequest("email is required")
	}
	if err := s.issueCode(ctx, data.VerificationSceneRegister, email); err != nil {
		return nil, err
	}
	return &emptypb.Empty{}, nil
}

// RegisterByCode 凭验证码自助注册。
func (s *AuthenticationService) RegisterByCode(ctx context.Context, req *authenticationV1.RegisterByCodeRequest) (*authenticationV1.RegisterUserResponse, error) {
	email := normalizeEmail(req.GetEmail())
	if email == "" {
		return nil, authenticationV1.ErrorBadRequest("email is required")
	}
	if req.GetPassword() == "" {
		return nil, authenticationV1.ErrorBadRequest("password is required")
	}

	// 邮箱已被占用 → 拒绝
	if existing, err := s.userRepo.Get(ctx, &identityV1.GetUserRequest{
		QueryBy: &identityV1.GetUserRequest_Email{Email: email},
	}); err == nil && existing != nil {
		return nil, authenticationV1.ErrorBadRequest("email already registered")
	}

	// 校验验证码（失败不消耗，允许用户改错）
	if err := s.verificationCodeCache.Verify(ctx, data.VerificationSceneRegister, email, req.GetCode()); err != nil {
		return nil, codeError(err)
	}

	username := strings.TrimSpace(req.GetUsername())
	if username == "" {
		username = strings.Split(email, "@")[0]
	}
	username = s.uniqueUsername(ctx, username)

	tenantID := int64(0)
	if constants.IsTenantModeEnabled {
		if tenant, err := s.tenantRepo.Get(ctx, &identityV1.GetTenantRequest{
			QueryBy: &identityV1.GetTenantRequest_Code{Code: req.GetTenantCode()},
		}); err == nil && tenant != nil {
			tenantID = tenant.GetId()
		}
	}

	user, err := s.userRepo.Create(ctx, &identityV1.CreateUserRequest{
		Data: &identityV1.User{
			TenantId: &tenantID,
			Username: &username,
			Email:    &email,
			Nickname: &username,
			Status:   identityV1.User_NORMAL.Enum(),
			RoleIds:  s.defaultRegisterRoleIDs(ctx),
		},
	})
	if err != nil {
		s.log.Errorf("create user failed: %s", err.Error())
		return nil, identityV1.ErrorInternalServerError("create user failed")
	}

	if err = s.userCredentialRepo.Create(ctx, &authenticationV1.CreateUserCredentialRequest{
		Data: &authenticationV1.UserCredential{
			UserId:         user.Id,
			TenantId:       &tenantID,
			IdentityType:   authenticationV1.UserCredential_USERNAME.Enum(),
			Identifier:     &username,
			CredentialType: authenticationV1.UserCredential_PASSWORD_HASH.Enum(),
			Credential:     &req.Password,
			IsPrimary:      boolPtr(true),
			Status:         authenticationV1.UserCredential_ENABLED.Enum(),
		},
	}); err != nil {
		s.log.Errorf("create user credential failed: %s", err.Error())
		return nil, identityV1.ErrorInternalServerError("create user credential failed")
	}

	return &authenticationV1.RegisterUserResponse{UserId: user.GetId()}, nil
}

// SendPasswordResetCode 发送找回密码验证码。
//
// 邮箱不存在时也返回成功（防枚举账号），但会记录日志。
func (s *AuthenticationService) SendPasswordResetCode(ctx context.Context, req *authenticationV1.SendVerificationCodeRequest) (*emptypb.Empty, error) {
	email := normalizeEmail(req.GetEmail())
	if email == "" {
		return nil, authenticationV1.ErrorBadRequest("email is required")
	}
	if err := s.issueCode(ctx, data.VerificationSceneResetPassword, email); err != nil {
		return nil, err
	}
	return &emptypb.Empty{}, nil
}

// ResetPasswordByCode 凭验证码重置密码，并让该用户全部会话下线。
func (s *AuthenticationService) ResetPasswordByCode(ctx context.Context, req *authenticationV1.ResetPasswordByCodeRequest) (*emptypb.Empty, error) {
	email := normalizeEmail(req.GetEmail())
	if email == "" {
		return nil, authenticationV1.ErrorBadRequest("email is required")
	}
	if req.GetNewPassword() == "" {
		return nil, authenticationV1.ErrorBadRequest("new password is required")
	}

	user, err := s.userRepo.Get(ctx, &identityV1.GetUserRequest{
		QueryBy: &identityV1.GetUserRequest_Email{Email: email},
	})
	if err != nil || user == nil {
		return nil, authenticationV1.ErrorNotFound("user not found")
	}

	if err = s.verificationCodeCache.Verify(ctx, data.VerificationSceneResetPassword, email, req.GetCode()); err != nil {
		return nil, codeError(err)
	}

	if err = s.userCredentialRepo.UpdatePasswordByUserID(ctx, user.GetId(), req.GetNewPassword()); err != nil {
		s.log.Errorf("reset password failed: %s", err.Error())
		return nil, authenticationV1.ErrorInternalServerError("reset password failed")
	}

	// 自助找回（邮箱验证码已验证身份）：清除强制改密标志。
	if err = s.userRepo.SetMustChangePassword(ctx, user.GetId(), false); err != nil {
		s.log.Errorf("clear must_change_password for user [%d] failed: %s", user.GetId(), err.Error())
	}

	// 全端下线：吊销该用户全部会话（OIDC 授权码流程的 refresh token 随会话一并吊销）
	if s.oidcService != nil {
		s.oidcService.RevokeAllSessions(ctx, user.GetTenantId(), user.GetId(), "")
	}
	// 后台密码登录签发的 access/refresh token 存在 userTokenCache，需另行清空，
	// 否则改密后旧 refresh token 仍可换到新令牌（P12 验收：改密后旧 refresh 全失效）。
	if s.authenticator != nil {
		for _, ct := range []authenticationV1.ClientType{
			authenticationV1.ClientType_admin,
			authenticationV1.ClientType_client,
		} {
			if err = s.authenticator.RevokeUserToken(ctx, ct, user.GetId()); err != nil {
				s.log.Errorf("revoke user [%d] token (clientType=%v) failed: %s", user.GetId(), ct, err.Error())
			}
		}
	}

	return &emptypb.Empty{}, nil
}

// SendEmailBindCode 发送邮箱换绑验证码（发到新邮箱，需已登录）。
func (s *AuthenticationService) SendEmailBindCode(ctx context.Context, req *authenticationV1.SendEmailBindCodeRequest) (*emptypb.Empty, error) {
	email := normalizeEmail(req.GetEmail())
	if email == "" {
		return nil, authenticationV1.ErrorBadRequest("email is required")
	}
	if err := s.issueCode(ctx, data.VerificationSceneEmailBind, email); err != nil {
		return nil, err
	}
	return &emptypb.Empty{}, nil
}

// ConfirmEmailBind 确认邮箱换绑：校验验证码后更新当前用户的邮箱。
func (s *AuthenticationService) ConfirmEmailBind(ctx context.Context, req *authenticationV1.ConfirmEmailBindRequest) (*emptypb.Empty, error) {
	email := normalizeEmail(req.GetEmail())
	if email == "" {
		return nil, authenticationV1.ErrorBadRequest("email is required")
	}

	operator, err := auth.FromContext(ctx)
	if err != nil {
		return nil, err
	}

	if err = s.verificationCodeCache.Verify(ctx, data.VerificationSceneEmailBind, email, req.GetCode()); err != nil {
		return nil, codeError(err)
	}

	// 旧邮箱变更通知（双向确认的「旧地址知情」侧）：
	// 换绑成功后向原邮箱发一封通知，告知新地址与操作时间，便于用户感知非本人操作。
	oldEmail := ""
	if u, uErr := s.userRepo.Get(ctx, &identityV1.GetUserRequest{
		QueryBy: &identityV1.GetUserRequest_Id{Id: operator.UserId},
	}); uErr == nil && u != nil {
		oldEmail = u.GetEmail()
	}

	if err = s.userRepo.Update(ctx, &identityV1.UpdateUserRequest{
		Id: operator.UserId,
		Data: &identityV1.User{
			Email: &email,
		},
		// 只更新 email 列：空 mask 是全量更新语义，会把未设置的列清空
		UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"email"}},
	}); err != nil {
		s.log.Errorf("update user email failed: %s", err.Error())
		return nil, identityV1.ErrorInternalServerError("update user email failed")
	}

	// 通知原邮箱（失败不阻断换绑）
	if oldEmail != "" && oldEmail != email {
		if notifyErr := s.notifyEmailChanged(ctx, oldEmail, email); notifyErr != nil {
			s.log.Errorf("notify old email [%s] about email change failed: %s", oldEmail, notifyErr.Error())
		}
	}

	return &emptypb.Empty{}, nil
}

// SendInvitationMail 发送成员邀请邮件（含接受邀请链接）。
//
// 邀请事实（租户/角色/有效期）由 admin BFF 写在 InvitationCache 里，这里只负责
// 把链接发到受邀人邮箱——发信能力与验证码共用同一套「启用的 EMAIL 渠道 + mailtext 文案」。
func (s *AuthenticationService) SendInvitationMail(ctx context.Context, req *authenticationV1.SendInvitationMailRequest) (*emptypb.Empty, error) {
	if req == nil {
		return nil, authenticationV1.ErrorBadRequest("invalid request")
	}
	email := normalizeEmail(req.GetEmail())
	if email == "" {
		return nil, authenticationV1.ErrorBadRequest("email is required")
	}
	if req.GetInviteUrl() == "" {
		return nil, authenticationV1.ErrorBadRequest("invite_url is required")
	}

	account, err := s.notificationChannelRepo.GetFirstEnabledEmailChannel(ctx)
	if err != nil {
		return nil, authenticationV1.ErrorServiceUnavailable("no enabled email channel")
	}
	title, content := mailtext.Invitation(ctx, req.GetInviterName(), req.GetInviteUrl())
	if err = mailer.SendMail(ctx, mailer.SmtpConfig{
		Host:     account.Host,
		Port:     account.Port,
		Username: account.Username,
		Password: account.Password,
		From:     account.From,
		FromName: account.FromName,
		TlsMode:  account.TlsMode,
	}, []string{email}, title, content); err != nil {
		s.log.Errorf("send invitation mail to [%s] failed: %s", email, err.Error())
		return nil, authenticationV1.ErrorServiceUnavailable("send invitation mail failed")
	}
	return &emptypb.Empty{}, nil
}

// notifyEmailChanged 向原邮箱发送换绑通知（不阻断主流程）。
func (s *AuthenticationService) notifyEmailChanged(ctx context.Context, oldEmail, newEmail string) error {
	account, err := s.notificationChannelRepo.GetFirstEnabledEmailChannel(ctx)
	if err != nil {
		return err
	}
	title, content := mailtext.EmailChangedNotice(ctx, oldEmail, newEmail)
	return mailer.SendMail(ctx, mailer.SmtpConfig{
		Host:     account.Host,
		Port:     account.Port,
		Username: account.Username,
		Password: account.Password,
		From:     account.From,
		FromName: account.FromName,
		TlsMode:  account.TlsMode,
	}, []string{oldEmail}, title, content)
}

// defaultRegisterRoleIDs 自助注册用户的默认角色。
// 与联邦自动建号共用 FEDERATION_DEFAULT_ROLE_CODES（默认 federation:user），
// 保证注册用户能访问后台（否则会因无权限被拒）。
func (s *AuthenticationService) defaultRegisterRoleIDs(ctx context.Context) []int64 {
	codes := strings.TrimSpace(envOrString("REGISTER_DEFAULT_ROLE_CODES", constants.FederationUserRoleCode))
	var codeList []string
	for _, c := range strings.Split(codes, ",") {
		if c = strings.TrimSpace(c); c != "" {
			codeList = append(codeList, c)
		}
	}
	if len(codeList) == 0 || s.roleRepo == nil {
		return nil
	}
	ids, err := s.roleRepo.ListRoleIDsByRoleCodes(ctx, codeList)
	if err != nil {
		s.log.Errorf("list register default role ids failed: %s", err.Error())
		return nil
	}
	return ids
}

// uniqueUsername 保证用户名唯一（冲突时加数字后缀）。
func (s *AuthenticationService) uniqueUsername(ctx context.Context, base string) string {
	if base == "" {
		base = "user"
	}
	candidate := base
	for i := 1; i <= 20; i++ {
		if u, err := s.userRepo.Get(ctx, &identityV1.GetUserRequest{
			QueryBy: &identityV1.GetUserRequest_Username{Username: candidate},
		}); err != nil || u == nil {
			return candidate
		}
		suffix, _ := randomSuffix(4)
		candidate = base + suffix
	}
	suffix, _ := randomSuffix(6)
	return base + suffix
}

// normalizeEmail 邮箱归一化（小写去空格）。
func normalizeEmail(email string) string {
	return strings.ToLower(strings.TrimSpace(email))
}

// codeError 把验证码校验错误翻译成 API 错误。
func codeError(err error) error {
	switch {
	case errors.Is(err, data.ErrVerificationCodeInvalid):
		return authenticationV1.ErrorBadRequest("verification code invalid or expired")
	case errors.Is(err, data.ErrVerificationCodeMismatch):
		return authenticationV1.ErrorBadRequest("verification code mismatch")
	default:
		return authenticationV1.ErrorInternalServerError("verify code failed")
	}
}

func boolPtr(b bool) *bool { return &b }
