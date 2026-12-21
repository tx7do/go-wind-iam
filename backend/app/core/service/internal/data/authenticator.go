package data

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"time"

	"github.com/go-kratos/kratos/v2/log"

	"github.com/tx7do/go-utils/jwtutil"
	"github.com/tx7do/go-utils/trans"

	authnEngine "github.com/tx7do/kratos-authn/engine"
	authnJwt "github.com/tx7do/kratos-authn/engine/jwt"

	"github.com/tx7do/kratos-bootstrap/bootstrap"

	authenticationV1 "go-wind-iam/api/gen/go/authentication/service/v1"

	"go-wind-iam/pkg/jwt"
	oidcLib "go-wind-iam/pkg/oidc"
	"go-wind-iam/pkg/risk"
)

const (
	// DefaultAccessTokenExpires  默认访问令牌过期时间
	DefaultAccessTokenExpires = time.Minute * 15

	// DefaultRefreshTokenExpires 默认刷新令牌过期时间
	DefaultRefreshTokenExpires = time.Hour * 24 * 7

	// devSampleJwtKey 是 configs/authenticator.yaml 内置开发示例 HS 签名密钥，
	// 用于检测示例密钥是否仍在线上生效。替换 yaml 或用 env 注入后即不再命中。
	devSampleJwtKey = "some_api_key"
)

// applyJwtKeyOverrides 环境变量密钥覆盖 + 开发示例密钥安全检查。
//
// 密钥优先取 configs/authenticator.yaml 的 admin.key / client.key；
// 环境变量 IAM_AUTH_JWT_ADMIN_KEY / IAM_AUTH_JWT_CLIENT_KEY 仅作兜底（未配置 yaml 时生效）。
// strict_keys（yaml 的 authenticator.strict_keys）为 true 时示例密钥拒绝启动。
func applyJwtKeyOverrides(logHelper *log.Helper, cfg *authenticationV1.AuthenticatorOption) *authenticationV1.AuthenticatorOption {
	if cfg == nil {
		return cfg
	}
	if cfg.Admin != nil && (cfg.Admin.Key == "" || cfg.Admin.Key == devSampleJwtKey) {
		if v := os.Getenv("IAM_AUTH_JWT_ADMIN_KEY"); v != "" {
			cfg.Admin.Key = v
		}
	}
	if cfg.Client != nil && (cfg.Client.Key == "" || cfg.Client.Key == devSampleJwtKey) {
		if v := os.Getenv("IAM_AUTH_JWT_CLIENT_KEY"); v != "" {
			cfg.Client.Key = v
		}
	}

	if cfg.Admin.GetKey() == devSampleJwtKey || cfg.Client.GetKey() == devSampleJwtKey {
		msg := "configs/authenticator.yaml 中的开发示例 JWT 签名密钥仍在生效，生产环境必须更换：" +
			"修改 yaml 的 authenticator.admin.key / authenticator.client.key，" +
			"或设置环境变量 IAM_AUTH_JWT_ADMIN_KEY / IAM_AUTH_JWT_CLIENT_KEY；" +
			"设置 authenticator.strict_keys: true 可强制拒绝示例密钥启动"
		if cfg.GetStrictKeys() || os.Getenv("IAM_AUTH_STRICT_KEYS") == "1" {
			panic(msg)
		}
		logHelper.Warnf("⚠️ %s", msg)
	}
	return cfg
}

func NewAuthenticatorConfig(ctx *bootstrap.Context) *authenticationV1.AuthenticatorOption {
	var cfg *authenticationV1.AuthenticatorOptionWrapper
	rawCfg, ok := ctx.GetCustomConfig("Authenticator")
	if ok {
		cfg = rawCfg.(*authenticationV1.AuthenticatorOptionWrapper)
	}
	if cfg == nil {
		return nil
	}
	return cfg.Authenticator
}

// LockoutPolicy 从认证配置读取登录失败锁定策略。
// 未配置 lockout 时返回关闭策略（MaxFailures=0），保持既有登录行为不变。
func (a *Authenticator) LockoutPolicy() LockoutPolicy {
	if a == nil || a.cfg == nil {
		return LockoutPolicy{}
	}
	l := a.cfg.GetLockout()
	if l == nil {
		return LockoutPolicy{}
	}
	return LockoutPolicy{
		MaxFailures: l.GetMaxFailures(),
		Duration:    l.GetDuration().AsDuration(),
		Window:      l.GetWindow().AsDuration(),
	}
}

// RiskPolicy 从认证配置读取自适应风控策略。
// 未配置 risk 时返回关闭策略（Enabled=false），保持既有登录行为不变。
func (a *Authenticator) RiskPolicy() risk.ScoringPolicy {
	if a == nil || a.cfg == nil {
		return risk.ScoringPolicy{}
	}
	r := a.cfg.GetRisk()
	if r == nil {
		return risk.ScoringPolicy{}
	}
	return risk.ScoringPolicy{
		Enabled:                       r.GetEnabled(),
		ThresholdMFA:                  int(r.GetThresholdMfa()),
		ThresholdDeny:                 int(r.GetThresholdDeny()),
		FailWeight:                    int(r.GetFailWeight()),
		FailCap:                       int(r.GetFailCap()),
		DistinctIPWeight:              int(r.GetDistinctIpWeight()),
		NewDeviceWeight:               int(r.GetNewDeviceWeight()),
		NewIPWeight:                   int(r.GetNewIpWeight()),
		ImpossibleTravelWeight:        int(r.GetImpossibleTravelWeight()),
		ImpossibleTravelWindowMinutes: int(r.GetImpossibleTravelWindowMinutes()),
	}
}

type Authenticator struct {
	log *log.Helper

	AdminAuthenticator  authnEngine.Authenticator
	ClientAuthenticator authnEngine.Authenticator

	userTokenCache *UserTokenCache
	cfg            *authenticationV1.AuthenticatorOption
}

func NewAuthenticator(
	ctx *bootstrap.Context,
	cfg *authenticationV1.AuthenticatorOption,
	userTokenCache *UserTokenCache,
) *Authenticator {
	cfg = applyJwtKeyOverrides(ctx.NewLoggerHelper("authenticator/data/core-service"), cfg)
	if cfg == nil {
		return nil
	}

	//log.Infof("Authenticator Config: %+v", cfg)

	a := Authenticator{
		log:            ctx.NewLoggerHelper("authenticator/data/core-service"),
		userTokenCache: userTokenCache,
		cfg:            cfg,
	}

	a.AdminAuthenticator, _ = authnJwt.NewAuthenticator(
		authnJwt.WithKey([]byte(cfg.Admin.GetKey())),
		authnJwt.WithSigningMethod(cfg.Admin.GetMethod()),
	)
	a.ClientAuthenticator, _ = authnJwt.NewAuthenticator(
		authnJwt.WithKey([]byte(cfg.Client.GetKey())),
		authnJwt.WithSigningMethod(cfg.Client.GetMethod()),
	)

	return &a
}

// GetAccessTokenExpires 获取访问令牌过期时间
func (a *Authenticator) GetAccessTokenExpires(clientType authenticationV1.ClientType) time.Duration {
	switch clientType {
	case authenticationV1.ClientType_admin:
		return a.cfg.Admin.GetAccessTokenExpires().AsDuration()
	case authenticationV1.ClientType_client:
		return a.cfg.Client.GetAccessTokenExpires().AsDuration()
	default:
		return DefaultAccessTokenExpires
	}
}

// GetRefreshTokenExpires 获取刷新令牌过期时间
func (a *Authenticator) GetRefreshTokenExpires(clientType authenticationV1.ClientType) time.Duration {
	switch clientType {
	case authenticationV1.ClientType_admin:
		return a.cfg.Admin.GetRefreshTokenExpires().AsDuration()
	case authenticationV1.ClientType_client:
		return a.cfg.Client.GetRefreshTokenExpires().AsDuration()
	default:
		return DefaultRefreshTokenExpires
	}
}

// Authenticate 根据不同的客户端类型验证 Token
func (a *Authenticator) Authenticate(ctx context.Context, req *authenticationV1.ValidateTokenRequest) (*authenticationV1.ValidateTokenResponse, error) {
	if req == nil {
		return nil, authenticationV1.ErrorBadRequest("validate token request is nil")
	}

	if req.GetToken() == "" {
		return nil, authenticationV1.ErrorBadRequest("token is empty")
	}

	authenticator, err := a.getAuthenticator(req.GetClientType())
	if err != nil {
		return nil, err
	}

	switch req.GetTokenCategory() {
	case authenticationV1.TokenCategory_ACCESS:
		// Authenticate Token
		var claims *authnEngine.AuthClaims
		claims, err = authenticator.AuthenticateToken(req.GetToken())
		if err != nil {
			return nil, authenticationV1.ErrorUnauthorized("authenticate token failed: [%v]", err)
		}

		// Check Token Expiration
		if jwt.IsTokenExpired(claims) {
			return &authenticationV1.ValidateTokenResponse{
				IsValid: false,
			}, authenticationV1.ErrorUnauthorized("access token is expired")
		}

		// Check Token Validity
		//if !jwt.IsTokenNotValidYet(claims) {
		//	return &authenticationV1.ValidateTokenResponse{
		//		IsValid: false,
		//	}, authenticationV1.ErrorUnauthorized("access token is not valid yet")
		//}

		// Parse Token Payload
		var payload *authenticationV1.UserTokenPayload
		payload, err = jwt.NewUserTokenPayloadWithClaims(claims)
		if err != nil {
			return &authenticationV1.ValidateTokenResponse{
				IsValid: false,
			}, err
		}

		// DPoP 持有者绑定校验（RFC 9449 §4.3）：令牌带 cnf.jkt 时，
		// 必须提供匹配的 DPoP 证明，否则拒绝。
		if payload.GetDpopJkt() != "" {
			proof := req.GetDpopProof()
			if proof == "" {
				return &authenticationV1.ValidateTokenResponse{
					IsValid: false,
				}, authenticationV1.ErrorUnauthorized("dpop proof is required for bound token")
			}
			parsed, perr := oidcLib.ParseDPoPProof(proof, req.GetDpopHtm(), req.GetDpopHtu(), time.Now())
			if perr != nil {
				return &authenticationV1.ValidateTokenResponse{
					IsValid: false,
				}, authenticationV1.ErrorUnauthorized("invalid dpop proof: [%v]", perr)
			}
			if parsed.JKT != payload.GetDpopJkt() {
				return &authenticationV1.ValidateTokenResponse{
					IsValid: false,
				}, authenticationV1.ErrorUnauthorized("dpop proof key does not match token binding")
			}
			// 若调用方传入了访问令牌，证明必须用 ath 绑定到该令牌（RFC 9449 §4.3）。
			if req.GetToken() != "" && parsed.ATH != "" && !oidcLib.VerifyAccessTokenHash(parsed, req.GetToken()) {
				return &authenticationV1.ValidateTokenResponse{
					IsValid: false,
				}, authenticationV1.ErrorUnauthorized("dpop proof ath does not match access token")
			}
			// 重放防护（RFC 9449 §4.3）：同一 jti 的证明只能用一次。
			if !req.GetSkipRedis() && a.userTokenCache != nil {
				if !a.userTokenCache.ConsumeDPoPProof(ctx, parsed.JTI, oidcLib.DPoPProofLifetime) {
					return &authenticationV1.ValidateTokenResponse{
						IsValid: false,
					}, authenticationV1.ErrorUnauthorized("dpop proof replay detected")
				}
			}
		}

		// mTLS 证书绑定校验（RFC 8705 §3）：令牌带 cnf.x5t#S256 时，
		// 请求必须携带指纹一致的客户端证书（经网关转发头提供）。
		if payload.GetMtlsX5TS256() != "" {
			presented := req.GetMtlsX5TS256()
			if presented == "" {
				return &authenticationV1.ValidateTokenResponse{
					IsValid: false,
				}, authenticationV1.ErrorUnauthorized("client certificate is required for bound token")
			}
			if !oidcLib.VerifyCertThumbprint(payload.GetMtlsX5TS256(), presented) {
				return &authenticationV1.ValidateTokenResponse{
					IsValid: false,
				}, authenticationV1.ErrorUnauthorized("client certificate thumbprint does not match token binding")
			}
		}

		// Check token validity in cache
		if !req.GetSkipRedis() {
			var valid bool
			if valid, err = a.userTokenCache.IsValidAccessToken(ctx, req.GetClientType(), payload.GetUserId(), payload.GetJti(), req.GetToken()); err != nil {
				return &authenticationV1.ValidateTokenResponse{
					IsValid: false,
				}, authenticationV1.ErrorUnauthorized("invalid access token: [%v]", err)
			}
			if !valid {
				return &authenticationV1.ValidateTokenResponse{
					IsValid: false,
				}, authenticationV1.ErrorUnauthorized("access token is revoked or expired")
			}
		}

		// Check if token is blocked
		if !req.GetSkipBlacklist() {
			if a.userTokenCache.IsBlockedAccessToken(ctx, payload.GetJti()) {
				return &authenticationV1.ValidateTokenResponse{
					IsValid: false,
				}, authenticationV1.ErrorUnauthorized("access token is blocked")
			}
		}

		return &authenticationV1.ValidateTokenResponse{
			IsValid: true,
			Payload: payload,
		}, nil

	case authenticationV1.TokenCategory_REFRESH:
		var exist bool
		if exist, _, err = a.userTokenCache.IsExistRefreshToken(ctx, req.GetClientType(), req.GetUserId(), req.GetToken()); !exist {
			return &authenticationV1.ValidateTokenResponse{
				IsValid: false,
			}, authenticationV1.ErrorUnauthorized("refresh token not found for user")
		}

		return &authenticationV1.ValidateTokenResponse{
			IsValid: true,
		}, nil

	default:
		return nil, authenticationV1.ErrorBadRequest("invalid token category")
	}
}

// CreateUserToken 创建用户令牌对（访问令牌和刷新令牌）
func (a *Authenticator) CreateUserToken(
	ctx context.Context,
	clientType authenticationV1.ClientType,
	tokenPayload *authenticationV1.UserTokenPayload,
) (accessToken, refreshToken string, err error) {
	if tokenPayload == nil {
		return "", "", authenticationV1.ErrorBadRequest("token payload is nil")
	}

	var jti string
	if jti = a.newJwtId(); jti == "" {
		return "", "", authenticationV1.ErrorServiceUnavailable("create jwt id failed")
	}

	tokenPayload.Jti = trans.Ptr(jti)

	// CreateTranslation Access Token
	if accessToken, err = a.newAccessToken(clientType, tokenPayload); accessToken == "" || err != nil {
		return "", "", authenticationV1.ErrorServiceUnavailable("create access token failed")
	}

	// CreateTranslation Refresh Token
	if refreshToken, err = a.newRefreshToken(); refreshToken == "" || err != nil {
		return "", "", authenticationV1.ErrorServiceUnavailable("create refresh token failed")
	}

	// Store tokens in cache
	if err = a.userTokenCache.AddTokenPair(
		ctx,
		clientType,
		tokenPayload.GetUserId(),
		jti,
		accessToken,
		refreshToken,
		a.GetAccessTokenExpires(clientType),
		a.GetRefreshTokenExpires(clientType),
	); err != nil {
		return "", "", err
	}

	return
}

// RevokeUserToken 撤销用户令牌
func (a *Authenticator) RevokeUserToken(ctx context.Context, clientType authenticationV1.ClientType, userId int64) error {
	if a.userTokenCache == nil {
		a.log.Error("userTokenCache is nil")
		return authenticationV1.ErrorServiceUnavailable("token cache unavailable")
	}

	if userId == 0 {
		return authenticationV1.ErrorBadRequest("invalid user id")
	}

	if _, err := a.getAuthenticator(clientType); err != nil {
		return err
	}

	if err := a.userTokenCache.RevokeToken(ctx, clientType, userId); err != nil {
		a.log.Errorf("revoke user token failed: %v", err)
		return err
	}

	return nil
}

func (a *Authenticator) RevokeTokenByJti(ctx context.Context, clientType *authenticationV1.ClientType, userId int64, jti string) error {
	if clientType != nil {
		if _, err := a.getAuthenticator(*clientType); err != nil {
			return err
		}
		return a.userTokenCache.RevokeTokenByJti(ctx, *clientType, userId, jti)
	}

	if err := a.userTokenCache.RevokeTokenByJti(ctx, authenticationV1.ClientType_admin, userId, jti); err != nil {
		return err
	}
	return a.userTokenCache.RevokeTokenByJti(ctx, authenticationV1.ClientType_client, userId, jti)
}

// VerifyRefreshToken 验证刷新令牌，并原子地吊销旧令牌对。
// 使用 Lua 脚本保证「验证 RT → 删除 RT → 删除 AT」的原子性，避免 TOCTOU 竞态。
func (a *Authenticator) VerifyRefreshToken(
	ctx context.Context,
	clientType authenticationV1.ClientType,
	userId int64,
	jti string,
	refreshToken string,
) (err error) {
	if a.userTokenCache == nil {
		a.log.Error("userTokenCache is nil")
		return authenticationV1.ErrorServiceUnavailable("token cache unavailable")
	}
	if userId == 0 {
		return authenticationV1.ErrorBadRequest("invalid user id")
	}
	if jti == "" || refreshToken == "" {
		return authenticationV1.ErrorBadRequest("jti or refresh token is empty")
	}
	if _, err = a.getAuthenticator(clientType); err != nil {
		return err
	}

	// 原子验证并吊销旧令牌对（Lua 脚本保证原子性）
	var valid bool
	if valid, err = a.userTokenCache.VerifyAndRevokeTokenPair(ctx, clientType, userId, jti, refreshToken); err != nil {
		a.log.Errorf("verify refresh token failed for user [%d]: [%s]", userId, err)
		return authenticationV1.ErrorServiceUnavailable("verify refresh token failed")
	}
	if !valid {
		// 重放检测：已在「已轮换消费」档案里的 RT 本体指纹再次提交 = 该 RT 曾被
		// 用过 = 泄露信号（合法客户端只持有最新一枚 RT）。撤销该用户该端全部
		// 令牌对，把攻击者与合法客户端一起踢下线重新认证。
		fp := refreshTokenFingerprint(refreshToken)
		consumed, cerr := a.userTokenCache.IsRefreshTokenConsumed(ctx, clientType, userId, fp)
		if cerr == nil && consumed {
			a.log.Warnf("refresh token REUSE detected for user [%d] fp [%s] — revoking all token pairs", userId, fp)
			if rerr := a.userTokenCache.RevokeToken(ctx, clientType, userId); rerr != nil {
				a.log.Errorf("revoke all token pairs after reuse failed for user [%d]: %v", userId, rerr)
			}
			return authenticationV1.ErrorIncorrectRefreshToken("refresh token reuse detected; all sessions revoked")
		}
		a.log.Errorf("invalid refresh token for user [%d]", userId)
		return authenticationV1.ErrorIncorrectRefreshToken("invalid refresh token")
	}

	// 轮换成功：旧 RT 的本体指纹进消费档案（TTL=RT 有效期，与在库 RT 同生命周期）
	if merr := a.userTokenCache.MarkRefreshTokenConsumed(ctx, clientType, userId, refreshTokenFingerprint(refreshToken), a.GetRefreshTokenExpires(clientType)); merr != nil {
		a.log.Warnf("mark consumed refresh token failed for user [%d]: %v（不影响本次刷新）", userId, merr)
	}

	return nil
}

// refreshTokenFingerprint 已消费 RT 的档案指纹（SHA-256 前 24 hex）。
func refreshTokenFingerprint(refreshToken string) string {
	sum := sha256.Sum256([]byte(refreshToken))
	return hex.EncodeToString(sum[:])[:24]
}

// GetAccessTokens 获取用户的所有访问令牌
func (a *Authenticator) GetAccessTokens(
	ctx context.Context,
	clientType authenticationV1.ClientType,
	userId int64,
) []string {
	return a.userTokenCache.GetAccessTokens(ctx, clientType, userId)
}

// BlockToken 封禁访问令牌
func (a *Authenticator) BlockToken(
	ctx context.Context,
	req *authenticationV1.BlockTokenRequest,
) (err error) {
	var jti string
	switch req.Target.(type) {
	case *authenticationV1.BlockTokenRequest_Token:
		var exist bool
		exist, jti, err = a.userTokenCache.IsExistAccessToken(ctx, req.GetClientType(), req.GetUserId(), req.GetToken())
		if err != nil {
			a.log.Errorf("check access token existence failed: [%v]", err)
			return authenticationV1.ErrorServiceUnavailable("check access token existence failed")
		}
		if !exist {
			a.log.Warnf("access token not found for user [%d]", req.GetUserId())
			return authenticationV1.ErrorAccessTokenNotFound("access token not found")
		}

	case *authenticationV1.BlockTokenRequest_Jti:
		var exist bool
		exist, err = a.userTokenCache.IsExistAccessTokenByJti(ctx, req.GetClientType(), req.GetUserId(), req.GetJti())
		if err != nil {
			a.log.Errorf("check access token existence by jti failed: [%v]", err)
			return authenticationV1.ErrorServiceUnavailable("check access token existence failed")
		}
		if !exist {
			a.log.Warnf("access token not found for user [%d] by jti", req.GetUserId())
			return authenticationV1.ErrorAccessTokenNotFound("access token not found")
		}
		jti = req.GetJti()

	default:
		a.log.Error("invalid block token request target")
		return authenticationV1.ErrorBadRequest("invalid block token request target")
	}

	return a.userTokenCache.AddBlockedAccessToken(ctx, jti, req.GetReason(), req.GetDuration().AsDuration())
}

func (a *Authenticator) UnblockToken(
	ctx context.Context,
	req *authenticationV1.UnblockTokenRequest,
) (err error) {
	var jti string
	switch req.Target.(type) {
	case *authenticationV1.UnblockTokenRequest_Token:
		var exist bool
		exist, jti, err = a.userTokenCache.IsExistAccessToken(ctx, req.GetClientType(), req.GetUserId(), req.GetToken())
		if err != nil {
			a.log.Errorf("check access token existence failed: [%v]", err)
			return authenticationV1.ErrorServiceUnavailable("check access token existence failed")
		}
		if !exist {
			a.log.Warnf("access token not found for user [%d]", req.GetUserId())
			return authenticationV1.ErrorAccessTokenNotFound("access token not found")
		}

	case *authenticationV1.UnblockTokenRequest_Jti:
		var exist bool
		exist, err = a.userTokenCache.IsExistAccessTokenByJti(ctx, req.GetClientType(), req.GetUserId(), req.GetJti())
		if err != nil {
			a.log.Errorf("check access token existence by jti failed: [%v]", err)
			return authenticationV1.ErrorServiceUnavailable("check access token existence failed")
		}
		if !exist {
			a.log.Warnf("access token not found for user [%d] by jti", req.GetUserId())
			return authenticationV1.ErrorAccessTokenNotFound("access token not found")
		}
		jti = req.GetJti()

	default:
		a.log.Error("invalid block token request target")
		return authenticationV1.ErrorBadRequest("invalid block token request target")
	}

	return a.userTokenCache.RevokeTokenByJti(ctx, req.GetClientType(), req.GetUserId(), jti)
}

// getAuthenticator 根据客户端类型获取认证器
func (a *Authenticator) getAuthenticator(clientType authenticationV1.ClientType) (authnEngine.Authenticator, error) {
	var authenticator authnEngine.Authenticator
	switch clientType {
	case authenticationV1.ClientType_admin:
		authenticator = a.AdminAuthenticator
	case authenticationV1.ClientType_client:
		authenticator = a.ClientAuthenticator
	default:
		a.log.Error("invalid client type: [%v]", clientType)
		return nil, authenticationV1.ErrorBadRequest("invalid client type")
	}
	return authenticator, nil
}

// newAccessToken 创建访问令牌
func (a *Authenticator) newAccessToken(
	clientType authenticationV1.ClientType,
	tokenPayload *authenticationV1.UserTokenPayload,
) (accessToken string, err error) {
	if tokenPayload == nil {
		a.log.Error("token payload is nil")
		return "", authenticationV1.ErrorBadRequest("token payload is nil")
	}

	expTime := time.Now().Add(a.GetAccessTokenExpires(clientType))
	authClaims := jwt.NewUserTokenAuthClaims(tokenPayload, &expTime)

	authenticator, err := a.getAuthenticator(clientType)
	if err != nil {
		return "", err
	}

	accessToken, err = authenticator.CreateIdentity(*authClaims)
	if err != nil {
		a.log.Error("create access token failed: [%v]", err)
		return "", authenticationV1.ErrorServiceUnavailable("create access token failed")
	}

	return accessToken, nil
}

// newRefreshToken 创建刷新令牌
func (a *Authenticator) newRefreshToken() (refreshToken string, err error) {
	refreshToken, err = jwtutil.NewRefreshToken()
	if err != nil {
		a.log.Error("create refresh token failed: [%v]", err)
		return "", authenticationV1.ErrorServiceUnavailable("create refresh token failed")
	}
	return refreshToken, nil
}

// newJwtId 创建 JWT ID
func (a *Authenticator) newJwtId() string {
	return jwtutil.NewJWTId()
}
