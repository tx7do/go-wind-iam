package service

import (
	"context"
	"regexp"
	"strings"

	"google.golang.org/protobuf/types/known/emptypb"

	"github.com/tx7do/go-utils/mailer"

	authenticationV1 "go-wind-iam/api/gen/go/authentication/service/v1"
	identityV1 "go-wind-iam/api/gen/go/identity/service/v1"
	"go-wind-iam/app/core/service/internal/data"
	"go-wind-iam/app/core/service/internal/data/channel"
	"go-wind-iam/pkg/mailtext"
	networkpolicy "go-wind-iam/pkg/networkpolicy"
)

var emailLikeRe = regexp.MustCompile(`^[^@\s]+@[^@\s]+\.[^@\s]+$`)
var mobileLikeRe = regexp.MustCompile(`^\+?[0-9]{5,20}$`)

// SendLoginOtpCode 发送 OTP 登录验证码：account 为邮箱（邮件渠道投递）或
// 手机号（SMS 渠道投递，正文由服务商侧审核模板渲染，仅透传 code）。防枚举：
// 账号不存在同样返回成功，但不写缓存不发码。频控/失败计数由
// VerificationCodeCache 承担。
func (s *AuthenticationService) SendLoginOtpCode(ctx context.Context, req *authenticationV1.SendLoginOtpCodeRequest) (*emptypb.Empty, error) {
	account, isMobile, nerr := normalizeOtpAccount(req.GetAccount())
	if nerr != nil {
		return nil, nerr
	}

	// 找用户（软删行被拦截器过滤——已删账号不可收码登录）。不存在时返回
	// 成功但不写缓存不发码（与注册/找回同款防枚举语义）。
	user, uerr := s.userRepo.Get(ctx, otpAccountQuery(account, isMobile))
	if uerr != nil || user == nil {
		s.log.Warnf("send login otp: account [%s] not found (anti-enum silent)", account)
		return &emptypb.Empty{}, nil
	}

	code, err := s.verificationCodeCache.Issue(ctx, data.VerificationSceneLoginOtp, account, clientIPFromContext(ctx))
	if err != nil {
		if err == data.ErrVerificationCodeTooFrequent {
			return nil, authenticationV1.ErrorTooManyRequests("verification code requested too frequently")
		}
		return nil, authenticationV1.ErrorInternalServerError("issue verification code failed")
	}

	var serr error
	if isMobile {
		serr = s.sendLoginOtpSms(ctx, account, code)
		if serr != nil {
			s.log.Errorf("send login otp sms to [%s] failed: %s", account, serr.Error())
			return nil, authenticationV1.ErrorServiceUnavailable("send verification sms failed")
		}
		return &emptypb.Empty{}, nil
	}

	if serr = s.sendVerificationMailForScene(ctx, account, data.VerificationSceneLoginOtp, code); serr != nil {
		s.log.Errorf("send login otp mail to [%s] failed: %s", account, serr.Error())
		return nil, authenticationV1.ErrorServiceUnavailable("send verification mail failed")
	}
	return &emptypb.Empty{}, nil
}

// LoginByOtp OTP 登录：校验验证码（缓存自带失败计数，暴力枚举受限）→
// 复用登录流程状态机（网络策略/风控/MFA 闸门/令牌签发/成功钩子与密码登录
// 同路径）。不走密码锁定计数——OTP 的暴力防护由验证码缓存的失败计数承担。
func (s *AuthenticationService) LoginByOtp(ctx context.Context, req *authenticationV1.LoginByOtpRequest) (*authenticationV1.LoginResponse, error) {
	if req.GetCode() == "" {
		return nil, authenticationV1.ErrorBadRequest("account and code are required")
	}
	account, isMobile, nerr := normalizeOtpAccount(req.GetAccount())
	if nerr != nil {
		return nil, nerr
	}

	clientIP := clientIPFromContext(ctx)
	if nperr := networkpolicy.CheckLoginIP(clientIP); nperr != nil {
		s.log.Warnf("otp login blocked by network policy: ip=%s account=%s", clientIP, account)
		return nil, authenticationV1.ErrorForbidden("login from this network is not allowed")
	}

	// 校验验证码（失败计数/取即删由缓存承担；缓存键与发码侧同归一，防绕过）
	if err := s.verificationCodeCache.Verify(ctx, data.VerificationSceneLoginOtp, account, req.GetCode()); err != nil {
		return nil, codeError(err)
	}

	user, uerr := s.userRepo.Get(ctx, otpAccountQuery(account, isMobile))
	if uerr != nil || user == nil {
		return nil, authenticationV1.ErrorNotFound("user not found")
	}
	if user.GetStatus() != identityV1.User_NORMAL {
		return nil, authenticationV1.ErrorForbidden("account is disabled")
	}

	// 复用登录流程状态机：风控 → MFA 闸门 → 令牌签发 → 成功钩子
	flow := newLoginFlow(s, ctx, user)
	flow.deviceFingerprint = req.GetDeviceId()
	flow.method = "otp"

	if ferr := flow.evaluateRisk(); ferr != nil {
		return nil, ferr
	}

	return flow.finalize(finalizeParams{
		ClientType:  req.GetClientType(),
		ClientID:    req.GetClientId(),
		DeviceID:    req.GetDeviceId(),
		DeviceToken: req.GetDeviceToken(),
		DpopJkt:     req.GetDpopJkt(),
		MtlsX5TS256: req.GetMtlsX5Ts256(),
		GrantType:   "otp",
		AuthMethod:  "otp",
	})
}

// normalizeOtpAccount 归一 OTP 账号并判别类型：邮箱统一小写；手机号剔除
// 空格/连字符（缓存键两侧同形，防同号多写绕过频控）。其余形态报参数错误。
func normalizeOtpAccount(raw string) (account string, isMobile bool, err error) {
	account = strings.TrimSpace(raw)
	if account == "" {
		return "", false, authenticationV1.ErrorBadRequest("account is required")
	}
	switch {
	case emailLikeRe.MatchString(account):
		return strings.ToLower(account), false, nil
	default:
		// 手机号先剔除分隔符再校验（缓存键两侧同形，防同号多写绕过频控）
		normalized := strings.ReplaceAll(strings.ReplaceAll(strings.TrimSpace(account), " ", ""), "-", "")
		if mobileLikeRe.MatchString(normalized) {
			return normalized, true, nil
		}
		return "", false, authenticationV1.ErrorBadRequest("account must be an email or mobile number")
	}
}

// otpAccountQuery 按账号类型构造用户查询（邮箱/手机号）。
func otpAccountQuery(account string, isMobile bool) *identityV1.GetUserRequest {
	if isMobile {
		return &identityV1.GetUserRequest{
			QueryBy: &identityV1.GetUserRequest_Mobile{Mobile: account},
		}
	}
	return &identityV1.GetUserRequest{
		QueryBy: &identityV1.GetUserRequest_Email{Email: account},
	}
}

// sendLoginOtpSms 发送 OTP 登录验证码短信：走 SMS 渠道（ChannelID=0 自选
// 第一个启用的渠道），正文由服务商侧模板渲染，系统侧只透传 code——与邮件
// 路径同款直发语义（不入通知台账，登录验证码不需要审计回查）。
func (s *AuthenticationService) sendLoginOtpSms(ctx context.Context, target, code string) error {
	sender := channel.NewSmsSender(s.notificationChannelRepo)
	_, err := sender.Send(ctx, &channel.SendRequest{
		Target: target,
		Params: map[string]string{"code": code},
	})
	return err
}

// sendVerificationMailForScene 发码（scene→文案分派含 login_otp）。
func (s *AuthenticationService) sendVerificationMailForScene(ctx context.Context, target, scene, code string) error {
	if scene == data.VerificationSceneLoginOtp {
		return s.sendLoginOtpMail(ctx, target, code)
	}
	return s.sendVerificationMail(ctx, target, scene, code)
}

// sendLoginOtpMail 发送 OTP 登录验证码邮件（mailtext.LoginCode 文案）。
func (s *AuthenticationService) sendLoginOtpMail(ctx context.Context, target, code string) error {
	account, err := s.notificationChannelRepo.GetFirstEnabledEmailChannel(ctx)
	if err != nil {
		return err
	}
	title, content := mailtextLoginCode(ctx, code)
	return mailtextSendMail(ctx, account, target, title, content)
}

// mailtextLoginCode OTP 登录验证码文案（mailtext.LoginCode 包装）。
func mailtextLoginCode(ctx context.Context, code string) (string, string) {
	return mailtext.LoginCode(ctx, code)
}

// mailtextSendMail 经第一个启用的邮件渠道直发（与 sendVerificationMail 同通道）。
func mailtextSendMail(ctx context.Context, account *data.SmtpAccount, target, title, content string) error {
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
