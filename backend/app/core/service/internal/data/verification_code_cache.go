package data

import (
	"context"
	"crypto/rand"
	"fmt"
	"math/big"
	"time"

	"github.com/go-kratos/kratos/v2/log"
	"github.com/redis/go-redis/v9"
	"github.com/tx7do/kratos-bootstrap/bootstrap"
)

// 验证码场景（scene）：不同场景的验证码互相独立，不能串用。
const (
	// VerificationSceneRegister 自助注册
	VerificationSceneRegister = "register"
	// VerificationSceneResetPassword 找回密码
	VerificationSceneResetPassword = "reset_password"
	// VerificationSceneEmailBind 邮箱换绑
	VerificationSceneEmailBind = "email_bind"
	// VerificationSceneLoginOtp OTP 登录（邮箱或手机号收码）
	VerificationSceneLoginOtp = "login_otp"
	// VerificationSceneMfaSmsBind SMS MFA 绑定：验证待绑定的收码手机号
	VerificationSceneMfaSmsBind = "mfa_sms_bind"
	// VerificationSceneMfaSmsLogin SMS MFA 登录挑战：向已绑定的收码手机号发码
	VerificationSceneMfaSmsLogin = "mfa_sms_login"
)

const (
	// VerificationCodeTTL 验证码有效期。
	VerificationCodeTTL = 10 * time.Minute
	// VerificationCodeLength 验证码位数。
	VerificationCodeLength = 6
	// VerificationCodeMaxAttempts 同一验证码允许的最大校验失败次数，超过即作废。
	VerificationCodeMaxAttempts = 5
	// VerificationCodeResendInterval 同一目标的重发间隔（防刷）。
	VerificationCodeResendInterval = 60 * time.Second
	// VerificationCodeIPHourlyLimit 同一 IP 每小时的发送上限（防刷）。
	VerificationCodeIPHourlyLimit = 20

	// verificationCodeKeyFmt 验证码本体：verify:code:<scene>:<target>
	verificationCodeKeyFmt = "verify:code:%s:%s"
	// verificationCodeAttemptKeyFmt 校验失败计数：verify:attempt:<scene>:<target>
	verificationCodeAttemptKeyFmt = "verify:attempt:%s:%s"
	// verificationCodeResendKeyFmt 重发节流：verify:resend:<scene>:<target>
	verificationCodeResendKeyFmt = "verify:resend:%s:%s"
	// verificationCodeIPLimitKeyFmt IP 频控：verify:ip:<scene>:<ip>
	verificationCodeIPLimitKeyFmt = "verify:ip:%s:%s"
)

// ErrVerificationCodeInvalid 验证码不存在/已过期/已作废。
var ErrVerificationCodeInvalid = fmt.Errorf("verification code invalid or expired")

// ErrVerificationCodeMismatch 验证码不匹配（剩余可尝试次数见返回值）。
var ErrVerificationCodeMismatch = fmt.Errorf("verification code mismatch")

// ErrVerificationCodeTooFrequent 发送过于频繁。
var ErrVerificationCodeTooFrequent = fmt.Errorf("verification code requested too frequently")

// VerificationCodeCache 通用验证码缓存（注册 / 找回密码 / 邮箱换绑共用）。
//
// 与 MFA 挑战一致：验证码取即删（Lua 原子 GET+DEL），校验失败按次数扣减，
// 超过上限直接作废，防暴力枚举。
type VerificationCodeCache struct {
	log *log.Helper
	rdb *redis.Client
}

func NewVerificationCodeCache(ctx *bootstrap.Context, rdb *redis.Client) *VerificationCodeCache {
	return &VerificationCodeCache{
		rdb: rdb,
		log: ctx.NewLoggerHelper("verification-code/cache"),
	}
}

// Issue 生成并写入验证码，返回明文验证码。
//
// 频控：同一目标 VerificationCodeResendInterval 内只允许发一次（由 SETNX 实现，
// 并发请求只有一个能成功）；同一 IP 每小时最多 VerificationCodeIPHourlyLimit 次。
func (c *VerificationCodeCache) Issue(ctx context.Context, scene, target, ip string) (string, error) {
	if c.rdb == nil {
		return "", fmt.Errorf("redis not configured")
	}

	// IP 频控（先计数，失败则整体拒绝）
	if ip != "" {
		ipKey := fmt.Sprintf(verificationCodeIPLimitKeyFmt, scene, ip)
		n, err := c.rdb.Incr(ctx, ipKey).Result()
		if err != nil {
			c.log.Errorf("incr verification ip counter failed: %s", err.Error())
			return "", fmt.Errorf("issue verification code failed")
		}
		if n == 1 {
			_ = c.rdb.Expire(ctx, ipKey, time.Hour).Err()
		}
		if n > VerificationCodeIPHourlyLimit {
			return "", ErrVerificationCodeTooFrequent
		}
	}

	// 同一目标重发节流（SETNX：并发只有一个能拿到）
	resendKey := fmt.Sprintf(verificationCodeResendKeyFmt, scene, target)
	ok, err := c.rdb.SetNX(ctx, resendKey, "1", VerificationCodeResendInterval).Result()
	if err != nil {
		c.log.Errorf("set verification resend key failed: %s", err.Error())
		return "", fmt.Errorf("issue verification code failed")
	}
	if !ok {
		return "", ErrVerificationCodeTooFrequent
	}

	code, err := randomVerificationCode()
	if err != nil {
		return "", err
	}

	key := fmt.Sprintf(verificationCodeKeyFmt, scene, target)
	if err = c.rdb.Set(ctx, key, code, VerificationCodeTTL).Err(); err != nil {
		c.log.Errorf("set verification code failed: %s", err.Error())
		return "", fmt.Errorf("issue verification code failed")
	}
	// 新验证码重新开始计数
	_ = c.rdb.Del(ctx, fmt.Sprintf(verificationCodeAttemptKeyFmt, scene, target)).Err()

	return code, nil
}

// Verify 校验验证码。成功即消耗（原子 GET+DEL，防重放）；
// 失败按次数累加，超过 VerificationCodeMaxAttempts 直接作废。
func (c *VerificationCodeCache) Verify(ctx context.Context, scene, target, code string) error {
	if c.rdb == nil {
		return ErrVerificationCodeInvalid
	}
	if code == "" {
		return ErrVerificationCodeMismatch
	}

	key := fmt.Sprintf(verificationCodeKeyFmt, scene, target)
	// 原子校验+消耗：Lua 里比较，相等才 DEL，避免"校验通过后并发双花"
	res, err := verifyAndConsumeScript.Run(ctx, c.rdb, []string{key}, code).Int()
	if err != nil {
		c.log.Errorf("verify code script failed: %s", err.Error())
		return fmt.Errorf("verify code failed")
	}
	switch res {
	case 1:
		return nil
	case 0:
		// 不匹配：累加失败次数，超过上限作废
		attemptKey := fmt.Sprintf(verificationCodeAttemptKeyFmt, scene, target)
		attempts, incrErr := c.rdb.Incr(ctx, attemptKey).Result()
		if incrErr == nil && attempts == 1 {
			_ = c.rdb.Expire(ctx, attemptKey, VerificationCodeTTL).Err()
		}
		if incrErr == nil && attempts >= VerificationCodeMaxAttempts {
			_ = c.rdb.Del(ctx, key).Err()
			_ = c.rdb.Del(ctx, attemptKey).Err()
		}
		return ErrVerificationCodeMismatch
	default:
		// 验证码不存在/已过期/已消耗
		return ErrVerificationCodeInvalid
	}
}

// verifyAndConsumeScript 原子比较并消耗验证码：
//
//	KEYS[1] = 验证码 key，ARGV[1] = 待校验的明文验证码
//	返回 1 = 匹配且已删除；0 = 不匹配；-1 = 不存在
var verifyAndConsumeScript = redis.NewScript(`
	local stored = redis.call('GET', KEYS[1])
	if not stored then
		return -1
	end
	if stored == ARGV[1] then
		redis.call('DEL', KEYS[1])
		return 1
	end
	return 0
`)

// randomVerificationCode 生成 VerificationCodeLength 位数字验证码。
// 使用 crypto/rand（不能用 math/rand：验证码是安全凭据）。
func randomVerificationCode() (string, error) {
	max := big.NewInt(10)
	buf := make([]byte, VerificationCodeLength)
	for i := 0; i < VerificationCodeLength; i++ {
		n, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", fmt.Errorf("generate verification code: %w", err)
		}
		buf[i] = byte('0' + n.Int64())
	}
	return string(buf), nil
}
