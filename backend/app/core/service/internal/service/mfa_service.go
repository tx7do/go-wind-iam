package service

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"github.com/go-kratos/kratos/v2/log"
	"github.com/tx7do/go-utils/trans"
	"image/png"
	"strconv"
	"strings"
	"time"

	"github.com/tx7do/kratos-bootstrap/bootstrap"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/timestamppb"

	ktransport "github.com/go-kratos/kratos/v2/transport"
	khttp "github.com/go-kratos/kratos/v2/transport/http"
	"go-wind-iam/app/core/service/internal/data"
	"go-wind-iam/app/core/service/internal/data/channel"
	"go-wind-iam/app/core/service/internal/data/ent/privacy"
	"go-wind-iam/app/core/service/internal/data/ent/usermfafactor"

	"go-wind-iam/pkg/middleware/auth"
	"go-wind-iam/pkg/netutil"

	"github.com/tx7do/go-crud/viewer"

	"github.com/pquerna/otp"
	otpTotp "github.com/pquerna/otp/totp"

	authenticationV1 "go-wind-iam/api/gen/go/authentication/service/v1"
	identityV1 "go-wind-iam/api/gen/go/identity/service/v1"
)

const (
	// mfaTotpIssuer TOTP otpauth URI 中的发行方标识（认证器 App 内展示归属）。
	mfaTotpIssuer = "GoWindAdmin"
	// mfaTotpSkew 允许的时间窗口偏移（±1 个 30s 周期），防客户端/服务端时钟小幅漂移。
	mfaTotpSkew = 1
)

// MfaService 实现 adminV1.MfaServiceHTTPServer。
//
// 本轮仅落地 TOTP：
//   - 管理面（GetMFAStatus/ListEnrolledMethods/StartEnrollMethod/ConfirmEnrollMethod/DisableMFA/RevokeMFADevice）
//     需登录态，operator 从 auth.FromContext(ctx) 取得，强制只能操作本人因子。
//   - 登录挑战面（VerifyMFAChallenge）免鉴权，operation_id 由登录流程签发并存入
//     MfaChallengeCache（含 UserTokenPayload + ClientType），验证通过后用 authenticator 签发真 token。
//
// 非 TOTP 方法、StartMFAChallenge、备份码相关 RPC 本轮返回 UNIMPLEMENTED。
type MfaService struct {
	authenticationV1.UnimplementedMFAServiceServer

	log *log.Helper

	mfaFactorRepo     *data.UserMfaFactorRepo
	mfaChallengeCache *data.MfaChallengeCache
	authenticator     *data.Authenticator
	rateLimiter       loginRateLimiter
	userRepo          data.UserRepo
	// oidcService 用于登录成功后的设备会话落库(「我的登录设备」可见)
	oidcService *OidcService
	// backupCodeRepo 备份码:作为 TOTP 丢失后的兜底登录方式
	backupCodeRepo *data.UserBackupCodeRepo
	// webauthnService Passkey 注册/断言;未配置时为 nil,相关端点返回明确错误
	webauthnService *WebauthnService
	// webauthnCredRepo 凭据仓储:登录断言时校验凭据归属
	webauthnCredRepo *data.UserWebauthnCredentialRepo
	// notificationChannelRepo SMS 渠道直发（SMS MFA 绑定/登录挑战发码）
	notificationChannelRepo *data.NotificationChannelRepo
	// verificationCodeCache 短信验证码缓存（发码频控/失败计数/取即删）
	verificationCodeCache *data.VerificationCodeCache
	// userCredRepo 口令校验（DisableMFA 的 SMS-only 口令 step-up）
	userCredRepo *data.UserCredentialRepo
}

// loginRateLimiter 登录限流器接口（MFA 挑战错码的在线爆破防线）。
type loginRateLimiter interface {
	CheckAndIncr(ctx context.Context, ip, username string) (bool, bool, int, error)
	Reset(ctx context.Context, ip, username string)
}

// mfaRateLimiter 把登录锁定缓存（LoginLockoutCache）适配为 MFA 挑战限流器。
//
// 审计修复：此前 wiring 传 nil,限流守卫全部短路——已拿到 operation_id 的
// 攻击者（只偷到密码）可对 6 位 TOTP 在线无限试错。适配后错码计入
// 账号+IP 双维度锁定（复用密码登录同一套策略与阈值,配置热更随取）；
// 挑战通过后调用方 Reset 清零账号维度。
// MfaRateLimiter 导出的限流器（wiring 构造注入;字段公开便于装配）。
type MfaRateLimiter struct {
	Cache  *data.LoginLockoutCache
	Policy func() data.LockoutPolicy // 现取现用（锁定策略可被管理面热更）
}

func (a *MfaRateLimiter) CheckAndIncr(ctx context.Context, ip, username string) (bool, bool, int, error) {
	if a == nil || a.Cache == nil {
		return false, false, 0, nil
	}
	policy := a.Policy()

	// 已在锁定期内：快速失败,不再累加计数（锁定 TTL 不被试错续期）
	if remain, locked := a.Cache.Locked(ctx, 0, username, ip); locked {
		_ = remain
		return true, true, 0, nil
	}

	locked := a.Cache.RecordFailure(ctx, 0, username, ip, policy)
	count := a.Cache.FailureCount(ctx, 0, username)
	remaining := 0
	if policy.MaxFailures > uint32(count) {
		remaining = int(policy.MaxFailures) - count
	}
	return locked, locked, remaining, nil
}

func (a *MfaRateLimiter) Reset(ctx context.Context, ip, username string) {
	if a == nil || a.Cache == nil {
		return
	}
	a.Cache.Reset(ctx, 0, username)
}

func NewMfaService(
	ctx *bootstrap.Context,
	mfaFactorRepo *data.UserMfaFactorRepo,
	mfaChallengeCache *data.MfaChallengeCache,
	authenticator *data.Authenticator,
	rateLimiter loginRateLimiter,
	userRepo data.UserRepo,
	oidcService *OidcService,
	backupCodeRepo *data.UserBackupCodeRepo,
	webauthnService *WebauthnService,
	webauthnCredRepo *data.UserWebauthnCredentialRepo,
	notificationChannelRepo *data.NotificationChannelRepo,
	verificationCodeCache *data.VerificationCodeCache,
	userCredRepo *data.UserCredentialRepo,
) *MfaService {
	return &MfaService{
		log:                     ctx.NewLoggerHelper("mfa/service/admin-service"),
		mfaFactorRepo:           mfaFactorRepo,
		mfaChallengeCache:       mfaChallengeCache,
		authenticator:           authenticator,
		rateLimiter:             rateLimiter,
		userRepo:                userRepo,
		oidcService:             oidcService,
		backupCodeRepo:          backupCodeRepo,
		webauthnService:         webauthnService,
		webauthnCredRepo:        webauthnCredRepo,
		notificationChannelRepo: notificationChannelRepo,
		verificationCodeCache:   verificationCodeCache,
		userCredRepo:            userCredRepo,
	}
}

// GetMFAStatus 查询当前登录用户 MFA 总览。
func (s *MfaService) GetMFAStatus(ctx context.Context, _ *authenticationV1.GetMFAStatusRequest) (*authenticationV1.GetMFAStatusResponse, error) {
	operator, err := auth.FromContext(ctx)
	if err != nil {
		return nil, err
	}
	uid := operator.GetUserId()
	tid := operator.GetTenantId()
	infos, err := s.mfaFactorRepo.ListByUser(ctx, tid, uid)
	if err != nil {
		return nil, authenticationV1.ErrorInternalServerError("query mfa status failed")
	}
	hasTotp := false
	for _, i := range infos {
		if i.Method == authenticationV1.MFAMethod_TOTP && i.Enabled {
			hasTotp = true
			break
		}
	}
	resp := &authenticationV1.GetMFAStatusResponse{
		Enabled:     hasTotp,
		Enforcement: authenticationV1.MFAEnforcement_MFA_NOT_REQUIRED,
		// 因子清单恒填充（SMS-only 用户没有 TOTP，之前被 hasTotp 门槛挡成空列表——
		// 前端 SMS 卡的「已启用」判定依赖 enrolled 里的 SMS 行）。
		Enrolled: buildEnrolledProto(infos),
	}
	if hasTotp {
		resp.Enforcement = authenticationV1.MFAEnforcement_MFA_REQUIRED
	}
	return resp, nil
}

// ListEnrolledMethods 列出当前登录用户的 MFA 因子（不含 secret）。
func (s *MfaService) ListEnrolledMethods(ctx context.Context, _ *authenticationV1.ListEnrolledMethodsRequest) (*authenticationV1.ListEnrolledMethodsResponse, error) {
	operator, err := auth.FromContext(ctx)
	if err != nil {
		return nil, err
	}
	infos, err := s.mfaFactorRepo.ListByUser(ctx, operator.GetTenantId(), operator.GetUserId())
	if err != nil {
		return nil, authenticationV1.ErrorInternalServerError("list mfa methods failed")
	}
	items := buildEnrolledProto(infos)

	// Passkey 凭据独立建表，不体现在因子表里：这里补一条 WEBAUTHN 汇总，
	// 否则前端「已绑定方式」看不到它，用户会以为没绑成功。
	if n := s.webauthnCredRepo.Count(ctx, operator.GetTenantId(), operator.GetUserId()); n > 0 {
		items = append(items, &authenticationV1.EnrolledMethod{
			Method:  authenticationV1.MFAMethod_WEBAUTHN,
			Display: fmt.Sprintf("Passkey × %d", n),
			Enabled: true,
		})
	}
	return &authenticationV1.ListEnrolledMethodsResponse{Items: items}, nil
}

// StartEnrollMethod 开始注册 MFA 方法。支持 TOTP 与 WEBAUTHN。
func (s *MfaService) StartEnrollMethod(ctx context.Context, req *authenticationV1.StartEnrollMethodRequest) (*authenticationV1.StartEnrollMethodResponse, error) {
	operator, err := auth.FromContext(ctx)
	if err != nil {
		return nil, err
	}

	switch req.GetMethod() {
	case authenticationV1.MFAMethod_TOTP:
		return s.startEnrollTotp(ctx, operator)
	case authenticationV1.MFAMethod_SMS:
		return s.startEnrollSms(ctx, operator, req.GetPhone(), req.GetDisplay())
	case authenticationV1.MFAMethod_WEBAUTHN:
		return s.startEnrollWebauthn(ctx, operator, req.GetDisplay())
	default:
		return nil, authenticationV1.ErrorBadRequest("unsupported mfa method")
	}
}

// startEnrollTotp TOTP 注册：生成 secret 并返回二维码。
func (s *MfaService) startEnrollTotp(ctx context.Context, operator *authenticationV1.UserTokenPayload) (*authenticationV1.StartEnrollMethodResponse, error) {

	// 频控：同一用户 30s 冷却期内只允许发起一次注册（防循环 Start 塞 Redis）
	if !s.mfaChallengeCache.TryAcquireEnrollCooldown(ctx, operator.GetTenantId(), operator.GetUserId()) {
		return nil, authenticationV1.ErrorBadRequest("enroll request too frequent, retry later")
	}

	// 预检：已绑定 TOTP 时拒绝重复注册（(tenant,user,method) 唯一约束兜底，
	// 但提前返回友好错误，避免 Confirm 阶段撞唯一索引报笼统 500）。
	// 重新绑定需先 DisableMFA 解绑。
	if has, herr := s.mfaFactorRepo.HasEnabledTotp(ctx, operator.GetTenantId(), operator.GetUserId()); herr != nil {
		return nil, authenticationV1.ErrorInternalServerError("check mfa status failed")
	} else if has {
		return nil, authenticationV1.ErrorBadRequest("totp already enrolled, disable it first")
	}

	// 生成 TOTP key：issuer 标识发行方，account 用 userId 防 App 内同名冲突。
	key, err := otpTotp.Generate(otpTotp.GenerateOpts{
		Issuer:      mfaTotpIssuer,
		AccountName: fmt.Sprintf("uid:%d", operator.GetUserId()),
	})
	if err != nil {
		s.log.Errorf("generate totp key failed: %s", err.Error())
		return nil, authenticationV1.ErrorInternalServerError("generate totp key failed")
	}

	opId, err := s.mfaChallengeCache.SetEnrollChallenge(ctx, key.Secret(), operator.GetTenantId(), operator.GetUserId())
	if err != nil {
		s.log.Errorf("set enroll challenge failed: %s", err.Error())
		return nil, authenticationV1.ErrorInternalServerError("start enroll failed")
	}

	qrUri, err := totpQrDataUri(key)
	if err != nil {
		s.log.Errorf("encode totp qr failed: %s", err.Error())
		return nil, authenticationV1.ErrorInternalServerError("encode totp qr failed")
	}

	return &authenticationV1.StartEnrollMethodResponse{
		Result: &authenticationV1.StartEnrollMethodResponse_Totp{
			Totp: &authenticationV1.TOTPResult{
				Secret:        key.Secret(),
				OtpAuthUrl:    key.URL(),
				QrCodeDataUri: qrUri,
			},
		},
		OperationId: opId,
		ExpiresAt:   timestamppb.New(time.Now().Add(data.MfaChallengeTTL)),
	}, nil
}

// startEnrollWebauthn WebAuthn/Passkey 注册：返回浏览器可用的 options JSON。
// 与 TOTP 不同，这里不做「已绑定则拒绝」——一人可绑多台设备。
func (s *MfaService) startEnrollWebauthn(ctx context.Context, operator *authenticationV1.UserTokenPayload, display string) (*authenticationV1.StartEnrollMethodResponse, error) {
	if s.webauthnService == nil {
		return nil, authenticationV1.ErrorBadRequest("webauthn is not configured")
	}

	// 频控与 TOTP 共用同一个冷却键，防止来回切换方法绕过
	if !s.mfaChallengeCache.TryAcquireEnrollCooldown(ctx, operator.GetTenantId(), operator.GetUserId()) {
		return nil, authenticationV1.ErrorBadRequest("enroll request too frequent, retry later")
	}

	user, err := s.userRepo.Get(ctx, &identityV1.GetUserRequest{QueryBy: &identityV1.GetUserRequest_Id{Id: operator.GetUserId()}})
	if err != nil {
		return nil, authenticationV1.ErrorInternalServerError("query user failed")
	}

	opId, optionsJSON, err := s.webauthnService.BeginRegistration(
		ctx, operator.GetTenantId(), operator.GetUserId(),
		user.GetUsername(), displayNameOr(user.GetNickname(), user.GetUsername()),
	)
	if err != nil {
		return nil, authenticationV1.ErrorInternalServerError("start webauthn registration failed")
	}

	return &authenticationV1.StartEnrollMethodResponse{
		Result: &authenticationV1.StartEnrollMethodResponse_Webauthn{
			Webauthn: &authenticationV1.WebAuthnResult{
				OptionsJson: optionsJSON,
				RpId:        s.webauthnService.RPID(),
			},
		},
		OperationId: opId,
		ExpiresAt:   timestamppb.New(time.Now().Add(data.MfaChallengeTTL)),
	}, nil
}

// displayNameOr 取首个非空值，避免展示名空着。
func displayNameOr(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

// ═══════════ SMS 因子（绑定=验证收码手机号；挑战=向绑定号发码） ═══════════
// 绑定链：startEnrollSms 向待绑手机号发码并缓存手机号上下文 → confirmEnrollSms
// 校验码通过落库（secret_hash 存加密手机号）。挑战链：StartMFAChallenge(SMS)
// 向绑定号发码 → VerifyMFAChallenge 带 sms 校验（与 TOTP 分派并列）。

// maskedPhone 手机号脱敏展示（保留前 3 与后 4 位）。
func maskedPhone(phone string) string {
	digits := strings.TrimSpace(phone)
	if len(digits) < 8 {
		return "***"
	}
	return digits[:3] + "****" + digits[len(digits)-4:]
}

// sendSmsMfaCode 走 SMS 渠道直发验证码（与 OTP 登录的 sendLoginOtpSms 同款：
// ChannelID=0 自选启用渠道，服务商模板渲染仅透传 code，不入通知台账）。
func (s *MfaService) sendSmsMfaCode(ctx context.Context, phone, code string) error {
	if s.notificationChannelRepo == nil {
		return fmt.Errorf("sms channel not configured")
	}
	sender := channel.NewSmsSender(s.notificationChannelRepo)
	_, err := sender.Send(ctx, &channel.SendRequest{
		Target: phone,
		Params: map[string]string{"code": code},
	})
	return err
}

// enrollSmsPhone 归一绑定手机号（复用 OTP 登录的同款语义：剥空格/连字符 + 形态校验）。
func enrollSmsPhone(raw string) (string, error) {
	normalized := strings.ReplaceAll(strings.ReplaceAll(strings.TrimSpace(raw), " ", ""), "-", "")
	if normalized == "" {
		return "", authenticationV1.ErrorBadRequest("phone is required")
	}
	if !mobileLikeRe.MatchString(normalized) {
		return "", authenticationV1.ErrorBadRequest("phone must be a mobile number")
	}
	return normalized, nil
}

// startEnrollSms SMS 绑定第一步：向待绑手机号发验证码，缓存绑定上下文。
// 展示名默认取脱敏号；绑定成功后可在凭据列表改名。
func (s *MfaService) startEnrollSms(ctx context.Context, operator *authenticationV1.UserTokenPayload, phone, display string) (*authenticationV1.StartEnrollMethodResponse, error) {
	// 频控：与 TOTP/WebAuthn 共用冷却键，防来回切换方法绕过
	if !s.mfaChallengeCache.TryAcquireEnrollCooldown(ctx, operator.GetTenantId(), operator.GetUserId()) {
		return nil, authenticationV1.ErrorBadRequest("enroll request too frequent, retry later")
	}

	// 预检：已绑定 SMS 因子拒绝重复绑定（(tenant,user,method) 唯一约束兜底）
	if has, herr := s.mfaFactorRepo.HasEnabledSms(ctx, operator.GetTenantId(), operator.GetUserId()); herr != nil {
		return nil, authenticationV1.ErrorInternalServerError("check mfa status failed")
	} else if has {
		return nil, authenticationV1.ErrorBadRequest("sms mfa already enrolled, disable it first")
	}

	normalized, perr := enrollSmsPhone(phone)
	if perr != nil {
		return nil, perr
	}

	// 发码：绑定场景独立（与登录挑战/OTP 登录的码互不通用）；频控/失败计数由
	// VerificationCodeCache 承担（重发间隔 60s + IP 小时上限）。
	// 顺序：先 Issue + 建立绑定上下文，再投递——投递失败（如演示环境假凭据）
	// 返回 503，但码与上下文仍在（客户端凭 operationId 换用可靠投递后重试提交）。
	code, err := s.verificationCodeCache.Issue(ctx, data.VerificationSceneMfaSmsBind, normalized, clientIPFromContext(ctx))
	if err != nil {
		if err == data.ErrVerificationCodeTooFrequent {
			return nil, authenticationV1.ErrorBadRequest("verification code sent too frequently, retry later")
		}
		s.log.Errorf("issue sms mfa bind code failed: %s", err.Error())
		return nil, authenticationV1.ErrorInternalServerError("issue verification code failed")
	}

	opId, err := s.mfaChallengeCache.SetEnrollChallenge(ctx, normalized, operator.GetTenantId(), operator.GetUserId())
	if err != nil {
		s.log.Errorf("set sms enroll challenge failed: %s", err.Error())
		return nil, authenticationV1.ErrorInternalServerError("start enroll failed")
	}

	if serr := s.sendSmsMfaCode(ctx, normalized, code); serr != nil {
		s.log.Errorf("send sms mfa bind code to [%s] failed: %s", maskedPhone(normalized), serr.Error())
		return nil, authenticationV1.ErrorServiceUnavailable("send verification sms failed")
	}

	if display == "" {
		display = maskedPhone(normalized)
	}
	_ = display // 展示名落库在 Confirm 阶段（Confirm.display 可覆盖脱敏号默认值）

	return &authenticationV1.StartEnrollMethodResponse{
		Result: &authenticationV1.StartEnrollMethodResponse_Sms{
			Sms: &authenticationV1.SMSResult{
				VerificationId: opId,
				SmsSent:        true,
				MaskedPhone:    maskedPhone(normalized),
			},
		},
		OperationId: opId,
		ExpiresAt:   timestamppb.New(time.Now().Add(data.MfaChallengeTTL)),
	}, nil
}

// confirmEnrollSms SMS 绑定第二步：校验验证码通过则落库因子。
// 验证码校验失败计数/取即删由 VerificationCodeCache 承担（peek 语义 = Verify）。
func (s *MfaService) confirmEnrollSms(ctx context.Context, operator *authenticationV1.UserTokenPayload, req *authenticationV1.ConfirmEnrollMethodRequest) (*authenticationV1.ConfirmEnrollMethodResponse, error) {
	sms := req.GetSms()
	if sms == nil || sms.GetCode() == "" {
		return nil, authenticationV1.ErrorBadRequest("sms code is required")
	}

	// 取绑定上下文（peek 不消耗：允许输错重试，成功落库才删——与 TOTP 同语义）
	enrollCtx, err := s.mfaChallengeCache.PeekEnrollChallenge(ctx, req.GetOperationId())
	if err != nil {
		return nil, authenticationV1.ErrorBadRequest("invalid or expired enroll operation")
	}
	// 防 operation_id 跨用户劫持：绑定上下文必须属于当前 operator
	if enrollCtx.TenantID != operator.GetTenantId() || enrollCtx.UserID != operator.GetUserId() {
		return nil, authenticationV1.ErrorForbidden("enroll operation user mismatch")
	}
	// verification_id 必须与 operation_id 一致（防跨场景串码）
	if sms.GetVerificationId() != "" && sms.GetVerificationId() != req.GetOperationId() {
		return nil, authenticationV1.ErrorBadRequest("verification id mismatch")
	}

	// 校验验证码（缓存键 target=绑定号，失败计数/取即删由缓存承担）
	normalized, perr := enrollSmsPhone(enrollCtx.Secret)
	if perr != nil {
		return nil, perr
	}
	if verr := s.verificationCodeCache.Verify(ctx, data.VerificationSceneMfaSmsBind, normalized, sms.GetCode()); verr != nil {
		// 错码/过期统一返回 Success=false（错误计数与作废由缓存承担）
		return &authenticationV1.ConfirmEnrollMethodResponse{Success: false}, nil
	}

	display := req.GetDisplay()
	if display == "" {
		display = maskedPhone(normalized)
	}
	factorId, ferr := s.mfaFactorRepo.CreateSmsFactor(ctx, enrollCtx.TenantID, enrollCtx.UserID, normalized, display)
	if ferr != nil {
		return nil, authenticationV1.ErrorInternalServerError("create mfa factor failed")
	}
	s.mfaChallengeCache.DeleteEnrollChallenge(ctx, req.GetOperationId())
	return &authenticationV1.ConfirmEnrollMethodResponse{
		Success:      true,
		CredentialId: fmt.Sprintf("%d", factorId),
	}, nil
}

// ConfirmEnrollMethod 确认注册：校验首码通过则落库因子。
func (s *MfaService) ConfirmEnrollMethod(ctx context.Context, req *authenticationV1.ConfirmEnrollMethodRequest) (*authenticationV1.ConfirmEnrollMethodResponse, error) {
	operator, err := auth.FromContext(ctx)
	if err != nil {
		return nil, err
	}

	switch req.GetMethod() {
	case authenticationV1.MFAMethod_TOTP:
		return s.confirmEnrollTotp(ctx, operator, req)
	case authenticationV1.MFAMethod_SMS:
		return s.confirmEnrollSms(ctx, operator, req)
	case authenticationV1.MFAMethod_WEBAUTHN:
		return s.confirmEnrollWebauthn(ctx, operator, req)
	default:
		return nil, authenticationV1.ErrorBadRequest("unsupported mfa method")
	}
}

// confirmEnrollTotp 确认 TOTP 注册：校验首码通过则落库。
func (s *MfaService) confirmEnrollTotp(ctx context.Context, operator *authenticationV1.UserTokenPayload, req *authenticationV1.ConfirmEnrollMethodRequest) (*authenticationV1.ConfirmEnrollMethodResponse, error) {

	// 注册流程允许首码输错重试：peek 不消耗，落库成功才删（与登录挑战的
	// 取出即删不同——登录挑战失败必须作废防暴破，注册有登录态且首码空间同样 10^6，
	// 重试面由 operation TTL + 已绑定预检 + 唯一索引共同约束）
	enrollCtx, err := s.mfaChallengeCache.PeekEnrollChallenge(ctx, req.GetOperationId())
	if err != nil {
		return nil, authenticationV1.ErrorBadRequest("invalid or expired enroll operation")
	}
	// 防 operation_id 跨用户劫持：注册上下文绑定的人必须等于当前 operator
	if enrollCtx.TenantID != operator.GetTenantId() || enrollCtx.UserID != operator.GetUserId() {
		return nil, authenticationV1.ErrorForbidden("enroll operation user mismatch")
	}

	// 校验首码：用默认 Validate（±1 窗口，等同 ValidateCustom 的默认参数语义）
	if !otpTotp.Validate(req.GetTotpCode(), enrollCtx.Secret) {
		return &authenticationV1.ConfirmEnrollMethodResponse{Success: false}, nil
	}

	factorId, err := s.mfaFactorRepo.CreateTotpFactor(ctx, enrollCtx.TenantID, enrollCtx.UserID, enrollCtx.Secret, req.GetDisplay())
	if err != nil {
		return nil, authenticationV1.ErrorInternalServerError("create mfa factor failed")
	}
	s.mfaChallengeCache.DeleteEnrollChallenge(ctx, req.GetOperationId())
	return &authenticationV1.ConfirmEnrollMethodResponse{
		Success:      true,
		CredentialId: fmt.Sprintf("%d", factorId),
	}, nil
}

// confirmEnrollWebauthn 确认 WebAuthn 注册：验签通过后落库凭据。
// ceremony 状态取即删，与 TOTP 的「可重试」不同——断言响应是一次性的，
// 重试需前端重新 Begin。
func (s *MfaService) confirmEnrollWebauthn(ctx context.Context, operator *authenticationV1.UserTokenPayload, req *authenticationV1.ConfirmEnrollMethodRequest) (*authenticationV1.ConfirmEnrollMethodResponse, error) {
	if s.webauthnService == nil {
		return nil, authenticationV1.ErrorBadRequest("webauthn is not configured")
	}
	assertion := req.GetWebauthn()
	if assertion == nil {
		return nil, authenticationV1.ErrorBadRequest("webauthn assertion is required")
	}

	user, err := s.userRepo.Get(ctx, &identityV1.GetUserRequest{QueryBy: &identityV1.GetUserRequest_Id{Id: operator.GetUserId()}})
	if err != nil {
		return nil, authenticationV1.ErrorInternalServerError("query user failed")
	}

	display := req.GetDisplay()
	if display == "" {
		display = "Passkey"
	}
	credId, err := s.webauthnService.FinishRegistration(
		ctx, operator.GetTenantId(), operator.GetUserId(),
		user.GetUsername(), displayNameOr(user.GetNickname(), user.GetUsername()),
		display, req.GetOperationId(), webauthnAssertionJSON(assertion),
	)
	if err != nil {
		return nil, authenticationV1.ErrorForbidden("%s", err.Error())
	}

	return &authenticationV1.ConfirmEnrollMethodResponse{
		Success:      true,
		CredentialId: credId,
	}, nil
}

// StartMFAChallenge 发起登录阶段的 MFA 挑战。
// 免鉴权：用户由 operation_id 指向的登录挑战确定，不信任请求体里的 user_id。
func (s *MfaService) StartMFAChallenge(ctx context.Context, req *authenticationV1.StartMFAChallengeRequest) (*authenticationV1.StartMFAChallengeResponse, error) {
	// SMS：向绑定号发码（verification_id 复用登录挑战 operation_id，验证时校验一致）
	if req.GetMethod() == authenticationV1.MFAMethod_SMS {
		return s.startSmsLoginChallenge(ctx, req.GetOperationId())
	}
	if req.GetMethod() != authenticationV1.MFAMethod_WEBAUTHN {
		// TOTP/备份码都无需服务端下发挑战，前端直接展示输入框
		return nil, authenticationV1.ErrorBadRequest("method requires no server challenge")
	}
	if s.webauthnService == nil {
		return nil, authenticationV1.ErrorBadRequest("webauthn is not configured")
	}

	challengeCtx, err := s.mfaChallengeCache.PeekLoginChallenge(ctx, req.GetOperationId())
	if err != nil || challengeCtx.Payload == nil {
		return nil, authenticationV1.ErrorBadRequest("invalid or expired mfa operation")
	}
	payload := challengeCtx.Payload

	// 断言校验要读用户表，而本接口无 auth 中间件注入 viewer（同 VerifyMFAChallenge）
	opCtx := viewer.WithContext(ctx, viewer.NewNoopContext())
	opCtx = privacy.DecisionContext(opCtx, privacy.Allow)

	user, err := s.userRepo.Get(opCtx, &identityV1.GetUserRequest{
		QueryBy: &identityV1.GetUserRequest_Id{Id: payload.GetUserId()},
	})
	if err != nil {
		return nil, authenticationV1.ErrorInternalServerError("query user failed")
	}

	opId, optionsJSON, err := s.webauthnService.BeginLogin(
		opCtx, payload.GetTenantId(), payload.GetUserId(),
		user.GetUsername(), displayNameOr(user.GetNickname(), user.GetUsername()),
	)
	if err != nil {
		return nil, authenticationV1.ErrorBadRequest("%s", err.Error())
	}

	return &authenticationV1.StartMFAChallengeResponse{
		Challenge: &authenticationV1.StartMFAChallengeResponse_Webauthn{
			Webauthn: &authenticationV1.WebAuthnResult{
				OptionsJson: optionsJSON,
				RpId:        s.webauthnService.RPID(),
			},
		},
		OperationId: opId,
		ExpiresAt:   timestamppb.New(time.Now().Add(data.MfaChallengeTTL)),
	}, nil
}

// startSmsLoginChallenge SMS 登录挑战：向用户绑定的收码手机号发验证码。
// 重发频控由 VerificationCodeCache（60s 重发间隔 + IP 小时上限）承担。
func (s *MfaService) startSmsLoginChallenge(ctx context.Context, opId string) (*authenticationV1.StartMFAChallengeResponse, error) {
	challengeCtx, err := s.mfaChallengeCache.PeekLoginChallenge(ctx, opId)
	if err != nil || challengeCtx.Payload == nil {
		return nil, authenticationV1.ErrorBadRequest("invalid or expired mfa operation")
	}
	payload := challengeCtx.Payload

	// 读绑定手机号需要查因子表；本接口免鉴权无 viewer（同下方 WebAuthn 分支）
	opCtx := viewer.WithContext(ctx, viewer.NewNoopContext())
	opCtx = privacy.DecisionContext(opCtx, privacy.Allow)

	_, phone, ferr := s.mfaFactorRepo.FindEnabledSmsForUser(opCtx, payload.GetTenantId(), payload.GetUserId())
	if ferr != nil {
		// 未绑定 SMS 因子：拒绝该方法的挑战（前端回退 TOTP 输码）
		return nil, authenticationV1.ErrorBadRequest("sms mfa not enrolled")
	}

	code, ierr := s.verificationCodeCache.Issue(opCtx, data.VerificationSceneMfaSmsLogin, phone, clientIPFromContext(ctx))
	if ierr != nil {
		if ierr == data.ErrVerificationCodeTooFrequent {
			return nil, authenticationV1.ErrorBadRequest("verification code sent too frequently, retry later")
		}
		s.log.Errorf("issue sms mfa login code failed: %s", ierr.Error())
		return nil, authenticationV1.ErrorInternalServerError("issue verification code failed")
	}
	if serr := s.sendSmsMfaCode(opCtx, phone, code); serr != nil {
		s.log.Errorf("send sms mfa login code to [%s] failed: %s", maskedPhone(phone), serr.Error())
		return nil, authenticationV1.ErrorServiceUnavailable("send verification sms failed")
	}

	return &authenticationV1.StartMFAChallengeResponse{
		Challenge: &authenticationV1.StartMFAChallengeResponse_Sms{
			Sms: &authenticationV1.SMSResult{
				VerificationId: opId,
				SmsSent:        true,
				MaskedPhone:    maskedPhone(phone),
			},
		},
		OperationId: opId,
		ExpiresAt:   timestamppb.New(time.Now().Add(data.MfaChallengeTTL)),
	}, nil
}

// verifyLoginSmsCode 校验登录阶段的 SMS 验证码。verification_id 必须与登录挑战
// operation_id 一致（防跨场景串码）；验证码取即删（错码计数/作废由缓存承担）。
// 返回 (smsFactorId, 是否通过)。
func (s *MfaService) verifyLoginSmsCode(ctx context.Context, tenantID, userID int64, opId string, sms *authenticationV1.SMSVerification) (int64, bool) {
	if sms.GetVerificationId() != "" && sms.GetVerificationId() != opId {
		return 0, false
	}
	factorId, phone, ferr := s.mfaFactorRepo.FindEnabledSmsForUser(ctx, tenantID, userID)
	if ferr != nil {
		// 绑定号因子缺失（验证期间被解绑）：按错码处理，挑战失败计数兜底
		s.log.Warnf("find sms factor for login mfa failed uid=%d: %s", userID, ferr.Error())
		return 0, false
	}
	if verr := s.verificationCodeCache.Verify(ctx, data.VerificationSceneMfaSmsLogin, phone, sms.GetCode()); verr != nil {
		return 0, false
	}
	return factorId, true
}

// verifyLoginWebauthn 校验登录阶段的 WebAuthn 断言。
// 登录阶段没有 begin 的 operation（挑战里已带 payload），因此这里用
// 断言自带的 clientDataJSON 反推挑战，直接走 ValidateLogin。
func (s *MfaService) verifyLoginWebauthn(ctx context.Context, payload *authenticationV1.UserTokenPayload, req *authenticationV1.VerifyMFAChallengeRequest) error {
	assertion := req.GetWebauthn()

	// 断言里的凭据必须属于本次登录的用户，否则可用自己的凭据替他人登录
	_, ownerID, _, err := s.webauthnCredRepo.GetByCredentialID(ctx, assertion.GetId())
	if err != nil {
		return err
	}
	if ownerID != 0 && ownerID != payload.GetUserId() {
		return fmt.Errorf("credential does not belong to user")
	}

	user, err := s.userRepo.Get(ctx, &identityV1.GetUserRequest{
		QueryBy: &identityV1.GetUserRequest_Id{Id: payload.GetUserId()},
	})
	if err != nil {
		return err
	}

	_, err = s.webauthnService.FinishLogin(
		ctx, payload.GetTenantId(), payload.GetUserId(),
		user.GetUsername(), displayNameOr(user.GetNickname(), user.GetUsername()),
		req.GetWebauthnOperationId(), webauthnAssertionJSON(assertion),
	)
	return err
}

// webauthnCredPrefix Passkey 凭据 id 前缀，与因子表的数字 id 区分
const webauthnCredPrefix = "passkey."

// VerifyMFAChallenge 验证登录 MFA 挑战。通过则签发真 token 并返回 LoginResponse。
// 免鉴权：operation_id 由登录流程在密码校验通过、待二次验证阶段签发。
func (s *MfaService) VerifyMFAChallenge(ctx context.Context, req *authenticationV1.VerifyMFAChallengeRequest) (*authenticationV1.VerifyMFAChallengeResponse, error) {
	// 本接口在鉴权白名单内、无 auth 中间件注入 viewer，而 ent 隐私层
	// （TenantPrivacy mixin）要求 ViewerContext 存在——与登录流程的
	// resetContextForLogin 同款处理：Noop viewer + privacy.Allow。
	// 挑战上下文绑定的 userId/tenantId 来自密码校验通过后的 tokenPayload，
	// 越权面由 operation_id 单次有效 + 归属校验兜住。
	ctx = viewer.WithContext(ctx, viewer.NewNoopContext())
	ctx = privacy.DecisionContext(ctx, privacy.Allow)

	// Peek 不消耗：允许失败重试（上限见 RecordLoginFailure），通过或超限才 Consume
	challengeCtx, err := s.mfaChallengeCache.PeekLoginChallenge(ctx, req.GetOperationId())
	if err != nil {
		return nil, authenticationV1.ErrorBadRequest("invalid or expired mfa operation")
	}

	payload := challengeCtx.Payload
	if payload == nil {
		return nil, authenticationV1.ErrorInternalServerError("mfa challenge payload missing")
	}

	// 审计贯通：本接口请求体无 username（中间件解析不到），无论成功失败
	// 都通过响应头把挑战上下文中的用户名回传给登录审计中间件（兜底填充）。
	// 非 ASCII 用户名会构成非法 HTTP 头值（kratos 会丢弃整个响应头），过滤之。
	if tr, tok := ktransport.FromServerContext(ctx); tok {
		if htr, hok := tr.(*khttp.Transport); hok && isASCII(payload.GetUsername()) {
			htr.ReplyHeader().Set("X-Audit-Username", payload.GetUsername())
		}
	}
	uid := payload.GetUserId()
	tid := payload.GetTenantId()

	// ── SMS 分派：req 带 sms oneof 时走验证码校验链。用户可能只绑了 SMS（未绑
	// TOTP），TOTP 因子读取必须跳过；验证码取即删，重放由缓存语义天然封死。
	if req.GetSms() != nil {
		smsFactorId, ok := s.verifyLoginSmsCode(ctx, tid, uid, req.GetOperationId(), req.GetSms())
		if !ok {
			// 错码：记失败计数，达上限作废挑战；同时计入登录限流（与 TOTP 同款防线）
			exceeded := s.mfaChallengeCache.RecordLoginFailure(ctx, req.GetOperationId())
			if s.rateLimiter != nil {
				if _, _, _, cerr := s.rateLimiter.CheckAndIncr(ctx, netutil.ClientIPFromContext(ctx), payload.GetUsername()); cerr != nil {
					s.log.Errorf("mfa rate limiter incr failed: %s", cerr.Error())
				}
			}
			if exceeded {
				return nil, authenticationV1.ErrorForbidden("too many invalid mfa attempts, please login again")
			}
			return nil, authenticationV1.ErrorForbidden("invalid mfa code")
		}
		if !s.mfaChallengeCache.TakeLoginChallengeAtomic(ctx, req.GetOperationId()) {
			return nil, authenticationV1.ErrorForbidden("mfa challenge already consumed")
		}
		return s.finalizeMfaLogin(ctx, challengeCtx, payload, smsFactorId, "password+sms")
	}

	// 取该用户 ENABLED 的 TOTP 因子并解密 secret
	factorId, plainSecret, err := s.mfaFactorRepo.FindEnabledTotpForUser(ctx, tid, uid)
	if err != nil {
		// 因子缺失（如验证期间被解绑/被管理员重置）：作废挑战走重新登录
		s.log.Errorf("find totp factor for login mfa failed uid=%d: %s", uid, err.Error())
		s.mfaChallengeCache.ConsumeLoginChallenge(ctx, req.GetOperationId())
		return nil, authenticationV1.ErrorForbidden("mfa verification failed")
	}

	// 校验 TOTP 码：±1 窗口（防时钟漂移），默认周期 30s、6 位、SHA1。
	// digits/algorithm 用常量：totp.Generate 产出的 key 恒为 6 位 SHA1，这里与之对齐。
	ok, verr := otpTotp.ValidateCustom(req.GetTotpCode(), plainSecret, time.Now(), otpTotp.ValidateOpts{
		Period:    30,
		Skew:      mfaTotpSkew,
		Digits:    otp.DigitsSix,
		Algorithm: otp.AlgorithmSHA1,
	})
	// TOTP 未通过时回退备份码：用户丢了认证器也能登进来。
	// 备份码走同一失败计数/限流，避免成为绕过点。
	usedBackupCode := false
	if verr != nil || !ok {
		if req.GetTotpCode() != "" {
			consumed, cerr := s.backupCodeRepo.Consume(ctx, tid, uid, req.GetTotpCode())
			if cerr != nil {
				s.log.Errorf("consume backup code failed uid=%d: %s", uid, cerr.Error())
			}
			usedBackupCode = consumed
		}
	}

	// 再回退 WebAuthn 断言：前端走系统弹窗，命中则同样放行
	usedWebauthn := false
	if !ok && !usedBackupCode && req.GetWebauthn() != nil && s.webauthnService != nil {
		if uerr := s.verifyLoginWebauthn(ctx, payload, req); uerr == nil {
			usedWebauthn = true
		} else {
			s.log.Warnf("webauthn assertion failed uid=%d: %s", uid, uerr.Error())
		}
	}

	if !ok && !usedBackupCode && !usedWebauthn {
		// 错码：记失败计数，达上限作废挑战；同时计入登录限流（IP+用户名双维度）
		exceeded := s.mfaChallengeCache.RecordLoginFailure(ctx, req.GetOperationId())
		if s.rateLimiter != nil {
			if _, _, _, cerr := s.rateLimiter.CheckAndIncr(ctx, netutil.ClientIPFromContext(ctx), payload.GetUsername()); cerr != nil {
				s.log.Errorf("mfa rate limiter incr failed: %s", cerr.Error())
			}
		}
		if exceeded {
			return nil, authenticationV1.ErrorForbidden("too many invalid mfa attempts, please login again")
		}
		return nil, authenticationV1.ErrorForbidden("invalid mfa code")
	}

	// 通过：原子消耗挑战做最终裁决（并发同 opId 仅先抢到者发 token，防双花）
	if !s.mfaChallengeCache.TakeLoginChallengeAtomic(ctx, req.GetOperationId()) {
		return nil, authenticationV1.ErrorForbidden("mfa challenge already consumed")
	}

	// P3 加固：同码重放防线——TOTP 在 ±skew 窗口内同一码值有效 ~90s，攻击者
	// 截获一次提交可在窗口内对多个 operation_id 重放同码。SETNX 记录
	// (uid, code)，已存在即拒绝。挑战消耗后码值不再可用，窗口期天然封死。
	// （SMS 验证码取即删，重放由缓存语义天然封死，无需此防线。）
	if s.mfaChallengeCache != nil {
		if !s.mfaChallengeCache.TryAcquireUsedTotpCode(ctx, uid, req.GetTotpCode()) {
			return nil, authenticationV1.ErrorForbidden("mfa code already used")
		}
	}

	authMethod := "password+totp"
	if usedBackupCode {
		authMethod = "password+backup_code"
	} else if usedWebauthn {
		authMethod = "password+webauthn"
	}
	return s.finalizeMfaLogin(ctx, challengeCtx, payload, factorId, authMethod)
}

// finalizeMfaLogin MFA 校验通过后的公共收敛段（TOTP/备份码/WebAuthn/SMS 共用）：
// 复核用户状态 → last_used → 限流清零 → 签发真 token → 设备会话/审计/cookie。
func (s *MfaService) finalizeMfaLogin(
	ctx context.Context,
	challengeCtx *data.MfaLoginChallengeContext,
	payload *authenticationV1.UserTokenPayload,
	factorId int64,
	authMethod string,
) (*authenticationV1.VerifyMFAChallengeResponse, error) {
	uid := payload.GetUserId()
	tid := payload.GetTenantId()

	// P3 加固：挑战通过后复核用户状态——密码验证到 MFA 通过存在时间窗，
	// 冻结/禁用发生在窗口内时此轮登录不应签发令牌。
	if s.userRepo != nil {
		if u, uerr := s.userRepo.Get(ctx, &identityV1.GetUserRequest{
			QueryBy: &identityV1.GetUserRequest_Id{Id: uid},
		}); uerr == nil && u != nil && u.GetStatus() != identityV1.User_NORMAL {
			s.log.Warnf("mfa challenge passed but user [%d] status is %s, denying token", uid, u.GetStatus().String())
			return nil, authenticationV1.ErrorForbidden("account is frozen")
		}
	}

	_ = s.mfaFactorRepo.UpdateLastUsed(ctx, tid, uid, factorId, time.Now())

	// 兑现登录 MFA 闸门的承诺："限流清零在 VerifyMFAChallenge 通过后"。
	// 不清零会导致绑定 MFA 的用户失败计数只增不减（密码错误与 MFA 登录成功
	// 都不 Reset），比未绑定用户更容易触发限流锁定。
	if s.rateLimiter != nil {
		s.rateLimiter.Reset(ctx, netutil.ClientIPFromContext(ctx), payload.GetUsername())
	}

	accessToken, refreshToken, err := s.authenticator.CreateUserToken(ctx, challengeCtx.ClientType, payload)
	if err != nil {
		return nil, err
	}

	// 记录设备会话（在线会话列表展示用）；失败不阻断登录
	sessID := ""
	if s.oidcService != nil {
		// IP 优先取网关透传的元数据：本接口经 admin 的 gRPC 代理进来，无 HTTP 头
		meta := SessionMeta{AuthMethod: authMethod}
		meta.UserAgent = clientUserAgentFromContext(ctx)
		meta.IP = clientIPFromContext(ctx)
		if id, err := s.oidcService.CreateSession(ctx, payload.GetUserId(), payload.GetTenantId(), payload.GetUsername(), meta); err == nil {
			sessID = id
		} else {
			s.log.Warnf("create mfa session failed: %v", err)
		}
	}

	// MFA 通过即登录成功，记录最后登录时间与 IP；失败不阻断登录
	recordUserLastLogin(ctx, s.log, s.userRepo, payload.GetUserId(), netutil.ClientIPFromContext(ctx))

	// refresh token 经 HttpOnly Cookie 下发，与 doGrantTypePassword 一致。
	// 此前本路径把 refresh token 放在响应体里返回（前端只认 Cookie，
	// MFA 用户会话的静默续期从未生效，且 token 暴露在 JS 可读面）。
	refreshExpiresIn := int64(s.authenticator.GetRefreshTokenExpires(challengeCtx.ClientType).Seconds())
	setRefreshCookies(ctx, refreshToken, refreshExpiresIn)

	// IAM proto 语义：challenge 通过返回 success + session_token（承载 access
	// token，供 BFF 兑换控制台会话）；refresh 仍经 HttpOnly Cookie 下发。
	return &authenticationV1.VerifyMFAChallengeResponse{
		Success:      true,
		SessionToken: trans.Ptr(accessToken),
		SessionId:    trans.Ptr(sessID),
	}, nil
}

// GenerateBackupCodes 生成一批备份码并作废旧批。
//
// 明文只在此返回一次，前端须提示用户立刻保存；库内只留 HMAC 摘要。
// 要求已绑定 TOTP 才有意义（没绑 TOTP 的用户本来就不需要兜底）。
func (s *MfaService) GenerateBackupCodes(ctx context.Context, req *authenticationV1.GenerateBackupCodesRequest) (*authenticationV1.GenerateBackupCodesResponse, error) {
	operator, err := auth.FromContext(ctx)
	if err != nil {
		return nil, err
	}
	uid := operator.GetUserId()
	tid := operator.GetTenantId()

	hasTotp, err := s.mfaFactorRepo.HasEnabledTotp(ctx, tid, uid)
	if err != nil {
		return nil, authenticationV1.ErrorInternalServerError("query mfa status failed")
	}
	if !hasTotp {
		return nil, authenticationV1.ErrorBadRequest("bind TOTP before generating backup codes")
	}

	codes, err := s.backupCodeRepo.Regenerate(ctx, tid, uid, int(req.GetCount()))
	if err != nil {
		return nil, authenticationV1.ErrorInternalServerError("generate backup codes failed")
	}

	return &authenticationV1.GenerateBackupCodesResponse{
		Codes:       codes,
		GeneratedAt: timestamppb.Now(),
	}, nil
}

// ListBackupCodes 返回剩余可用数量与最近生成时间（不返回明文）。
func (s *MfaService) ListBackupCodes(ctx context.Context, _ *authenticationV1.ListBackupCodesRequest) (*authenticationV1.ListBackupCodesResponse, error) {
	operator, err := auth.FromContext(ctx)
	if err != nil {
		return nil, err
	}
	remaining, generatedAt, err := s.backupCodeRepo.Remaining(ctx, operator.GetTenantId(), operator.GetUserId())
	if err != nil {
		return nil, authenticationV1.ErrorInternalServerError("query backup codes failed")
	}
	resp := &authenticationV1.ListBackupCodesResponse{Remaining: int32(remaining)}
	if generatedAt != nil {
		resp.GeneratedAt = timestamppb.New(*generatedAt)
	}
	return resp, nil
}

// DisableMFA 禁用/移除 MFA 凭证。
//   - 不传 user_id：操作当前登录用户本人（解绑自己的因子）。
//   - 传 user_id 指定他人：仅平台管理员允许，用于用户认证器丢失时的救援重置
//     （按 method 清空该用户该方法全部因子），记告警日志留痕。
func (s *MfaService) DisableMFA(ctx context.Context, req *authenticationV1.DisableMFARequest) (*emptypb.Empty, error) {
	operator, err := auth.FromContext(ctx)
	if err != nil {
		return nil, err
	}

	// 本人路径 step-up（P3-1 修复）：拆掉第二因子是高价值目标——会话被劫持的
	// 攻击者可先 Disable 再绑定自己的 TOTP 持久化。proto 的 verifier oneof
	// 此前从未被消费：现强制要求当前有效 TOTP 码（劫持会话不含 TOTP secret，
	// 无法生成有效码）或登录口令二选一。管理端救援路径不受限（场景即
	// "认证器丢失"，且已有平台管理员闸门）。
	if req.GetTotpCode() != "" {
		factorId, plainSecret, serr := s.mfaFactorRepo.FindEnabledTotpForUser(ctx, operator.GetTenantId(), operator.GetUserId())
		if serr != nil || factorId == 0 {
			return nil, authenticationV1.ErrorForbidden("no enabled totp factor to verify")
		}
		ok, verr := otpTotp.ValidateCustom(req.GetTotpCode(), plainSecret, time.Now(), otpTotp.ValidateOpts{
			Period:    30,
			Skew:      mfaTotpSkew,
			Digits:    otp.DigitsSix,
			Algorithm: otp.AlgorithmSHA1,
		})
		// 同码重放防线与登录挑战同款
		if ok && s.mfaChallengeCache != nil {
			ok = s.mfaChallengeCache.TryAcquireUsedTotpCode(ctx, operator.GetUserId(), req.GetTotpCode())
		}
		if verr != nil || !ok {
			return nil, authenticationV1.ErrorForbidden("invalid mfa code")
		}
	} else if req.GetPassword() != "" {
		// 口令 step-up：仅限未绑定 TOTP 的用户（SMS-only 卡死豁免）——绑定 TOTP
		// 的用户仍强制 TOTP 码（口令可能已随会话被劫持者掌握，TOTP 码才是劫持者
		// 缺失的一环）；SMS-only 用户没有可校验的 TOTP，退而要求口令重验并留下审计。
		hasTotp, herr := s.mfaFactorRepo.HasEnabledTotp(ctx, operator.GetTenantId(), operator.GetUserId())
		if herr == nil && hasTotp {
			return nil, authenticationV1.ErrorForbidden("totp enrolled: totp_code is required to disable mfa")
		}
		if s.userCredRepo == nil {
			return nil, authenticationV1.ErrorInternalServerError("credential verifier unavailable")
		}
		// 标识符按 uid 反查用户行——token claims 里 username 字段不保证回填
		// （MFA verify 签发的 token 在 core 侧解析后 username 可能为空），uid 恒在。
		var identifier string
		if u, uerr := s.userRepo.Get(ctx, &identityV1.GetUserRequest{
			QueryBy: &identityV1.GetUserRequest_Id{Id: operator.GetUserId()},
		}); uerr == nil && u != nil {
			identifier = u.GetUsername()
		}
		if _, verr := s.userCredRepo.VerifyCredential(ctx, &authenticationV1.VerifyCredentialRequest{
			IdentityType: authenticationV1.UserCredential_USERNAME,
			Identifier:   identifier,
			Credential:   req.GetPassword(),
			NeedDecrypt:  false,
		}); verr != nil {
			s.log.Warnf("disable mfa password step-up verify failed uid=%d username=%q: %s", operator.GetUserId(), identifier, verr.Error())
			return nil, authenticationV1.ErrorForbidden("invalid password")
		}
	} else {
		// 刻意只接受 TOTP 码（有 TOTP 时）或口令（SMS-only）。
		return nil, authenticationV1.ErrorBadRequest(
			"step-up verification required: current totp_code (or password for sms-only users) is required to disable mfa")
	}

	// 本人路径：按 credential_id 精确解绑；未传 credential_id 时按 method 清空
	// 本人该方法全部因子（兑现 proto 注释"指定凭证 id 或仅按方法禁用全部"的契约）
	if req.GetCredentialId() == "" {
		method, merr := methodToEntity(req.GetMethod())
		if merr != nil {
			return nil, authenticationV1.ErrorBadRequest("credential_id or method required")
		}
		n, derr := s.mfaFactorRepo.DeleteAllByUserMethod(ctx, operator.GetTenantId(), operator.GetUserId(), method)
		if derr != nil {
			return nil, authenticationV1.ErrorInternalServerError("disable mfa failed")
		}
		if n == 0 {
			return nil, authenticationV1.ErrorNotFound("mfa credential not found")
		}
		return &emptypb.Empty{}, nil
	}
	factorId, err := parseFactorId(req.GetCredentialId())
	if err != nil {
		return nil, authenticationV1.ErrorBadRequest("invalid credential id")
	}
	ok, err := s.mfaFactorRepo.DeleteForUser(ctx, operator.GetTenantId(), operator.GetUserId(), factorId)
	if err != nil {
		return nil, authenticationV1.ErrorInternalServerError("disable mfa failed")
	}
	if !ok {
		return nil, authenticationV1.ErrorNotFound("mfa credential not found")
	}
	return &emptypb.Empty{}, nil
}

// RevokeMFADevice 撤销指定 MFA 凭证（按 id），强制归属校验。
func (s *MfaService) RevokeMFADevice(ctx context.Context, req *authenticationV1.RevokeMFADeviceRequest) (*emptypb.Empty, error) {
	operator, err := auth.FromContext(ctx)
	if err != nil {
		return nil, err
	}
	// Passkey 凭据以 passkey. 前缀区分（见 ListEnrolledMethods），走独立仓储
	if raw, found := strings.CutPrefix(req.GetId(), webauthnCredPrefix); found {
		var ok bool
		var derr error
		if raw == "all" {
			// 汇总行：删掉该用户全部 Passkey
			ok, derr = s.webauthnCredRepo.DeleteAllForUser(ctx, operator.GetTenantId(), operator.GetUserId())
		} else {
			ok, derr = s.webauthnCredRepo.Delete(ctx, operator.GetTenantId(), operator.GetUserId(), raw)
		}
		if derr != nil {
			return nil, authenticationV1.ErrorInternalServerError("revoke passkey failed")
		}
		if !ok {
			return nil, authenticationV1.ErrorNotFound("passkey credential not found")
		}
		return &emptypb.Empty{}, nil
	}

	factorId, err := parseFactorId(req.GetId())
	if err != nil {
		return nil, authenticationV1.ErrorBadRequest("invalid credential id")
	}
	ok, err := s.mfaFactorRepo.DeleteForUser(ctx, operator.GetTenantId(), operator.GetUserId(), factorId)
	if err != nil {
		return nil, authenticationV1.ErrorInternalServerError("revoke mfa device failed")
	}
	if !ok {
		return nil, authenticationV1.ErrorNotFound("mfa credential not found")
	}
	return &emptypb.Empty{}, nil
}

// buildEnrolledProto 将仓储返回的因子元信息列表转为 proto EnrolledMethod 列表。
// 不含 secret。
func buildEnrolledProto(infos []data.EnrolledFactorInfo) []*authenticationV1.EnrolledMethod {
	out := make([]*authenticationV1.EnrolledMethod, 0, len(infos))
	for _, i := range infos {
		em := &authenticationV1.EnrolledMethod{
			Id:         fmt.Sprintf("%d", i.ID),
			Method:     i.Method,
			Display:    i.DisplayName,
			Enabled:    i.Enabled,
			CreatedAt:  nil,
			LastUsedAt: nil,
		}
		if i.CreatedAt != nil {
			em.CreatedAt = timestamppb.New(*i.CreatedAt)
		}
		if i.LastUsedAt != nil {
			em.LastUsedAt = timestamppb.New(*i.LastUsedAt)
		}
		out = append(out, em)
	}
	return out
}

// methodToEntity 将 proto MFAMethod 映射为 ent 因子方法枚举（仅 TOTP 本轮支持）。
func methodToEntity(m authenticationV1.MFAMethod) (usermfafactor.Method, error) {
	switch m {
	case authenticationV1.MFAMethod_TOTP:
		return usermfafactor.MethodTotp, nil
	}
	return "", fmt.Errorf("unsupported mfa method: %v", m)
}

// isASCII 判断字符串是否全为 ASCII（HTTP 头值合法性）。
func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] > 0x7f {
			return false
		}
	}
	return s != ""
}

// parseFactorId 将 proto 返回的字符串形式 credential_id 解析为 int64 主键。
func parseFactorId(s string) (int64, error) {
	v, err := strconv.ParseUint(s, 10, 32)
	if err != nil {
		return 0, err
	}
	return int64(v), nil
}

// totpQrDataUri 将 otp.Key 的二维码图渲染为 PNG data URI，供前端 <img> 展示。
// 生成器（totp.Generate）产生的 key 是标准 otpauth URI，编码为二维码后可被
// Google Authenticator 等认证器 App 扫码导入。
func totpQrDataUri(key *otp.Key) (string, error) {
	if key == nil {
		return "", fmt.Errorf("nil totp key")
	}
	img, err := key.Image(240, 240)
	if err != nil {
		return "", fmt.Errorf("render qr failed: %w", err)
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return "", fmt.Errorf("encode qr png failed: %w", err)
	}
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(buf.Bytes()), nil
}
