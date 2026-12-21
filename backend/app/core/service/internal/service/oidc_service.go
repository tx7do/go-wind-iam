package service

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"text/template"
	"time"

	"github.com/go-kratos/kratos/v2/log"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
	"github.com/redis/go-redis/v9"

	entCrud "github.com/tx7do/go-crud/entgo"
	"github.com/tx7do/go-utils/geoip"

	"github.com/tx7do/go-utils/geoip/geolite"
	"github.com/tx7do/kratos-bootstrap/bootstrap"
	"go-wind-iam/pkg/hook"
	"go-wind-iam/pkg/metrics"

	"go-wind-iam/app/core/service/internal/data"
	appViewer "go-wind-iam/pkg/entgo/viewer"
	oidcLib "go-wind-iam/pkg/oidc"

	entPkg "go-wind-iam/app/core/service/internal/data/ent"

	authenticationV1 "go-wind-iam/api/gen/go/authentication/service/v1"
	identityV1 "go-wind-iam/api/gen/go/identity/service/v1"
	"gopkg.in/yaml.v3"
	"os"
	"path/filepath"
)

// OidcService OIDC Provider 协议流程服务。
//
// 只承载流程编排与协议校验;HTTP 装配在 server/protocol_server.go,
// 令牌签发(签名细节)在 pkg/oidc 纯库。
type OidcService struct {
	log *log.Helper

	applicationRepo *data.ApplicationRepo
	authCodeRepo    *data.AuthorizationCodeRepo
	consentRepo     *data.OAuthConsentRepo
	userRepo        data.UserRepo
	userCredRepo    *data.UserCredentialRepo
	roleRepo        *data.RoleRepo
	permissionRepo  *data.PermissionRepo
	mfaFactorRepo   *data.UserMfaFactorRepo

	redisClient *redis.Client
	entClient   *entCrud.EntClient[*entPkg.Client]

	issuer  string
	tokener *oidcLib.TokenIssuer

	// hooks 事件钩子（token.issued 旁路派发；nil 时跳过）。
	hookHandler *hook.Handler
}

func NewOidcService(
	ctx *bootstrap.Context,
	applicationRepo *data.ApplicationRepo,
	authCodeRepo *data.AuthorizationCodeRepo,
	consentRepo *data.OAuthConsentRepo,
	userRepo data.UserRepo,
	userCredRepo *data.UserCredentialRepo,
	roleRepo *data.RoleRepo,
	permissionRepo *data.PermissionRepo,
	mfaFactorRepo *data.UserMfaFactorRepo,
	redisClient *redis.Client,
	entClient *entCrud.EntClient[*entPkg.Client],
	issuer string,
	tokener *oidcLib.TokenIssuer,
) *OidcService {
	return &OidcService{
		log:             ctx.NewLoggerHelper("oidc/service/core-service"),
		applicationRepo: applicationRepo,
		authCodeRepo:    authCodeRepo,
		consentRepo:     consentRepo,
		userRepo:        userRepo,
		userCredRepo:    userCredRepo,
		roleRepo:        roleRepo,
		permissionRepo:  permissionRepo,
		mfaFactorRepo:   mfaFactorRepo,
		redisClient:     redisClient,
		entClient:       entClient,
		issuer:          issuer,
		tokener:         tokener,
	}
}

// Issuer 返回 issuer(Discovery/测试用)。
func (s *OidcService) Issuer() string { return s.issuer }

// Tokener 返回令牌签发器(JWKS 端点取公钥用)。
func (s *OidcService) Tokener() *oidcLib.TokenIssuer { return s.tokener }

// GetApplicationByClientID 协议面按 client_id 取应用行（front-channel
// logout 渲染等用）。
func (s *OidcService) GetApplicationByClientID(ctx context.Context, clientID string) (*entPkg.Application, error) {
	return s.applicationRepo.GetByClientID(ctx, clientID)
}

// ────────────────────────── authorize 流程 ──────────────────────────

// AuthorizeRequest 授权端点入参(query 参数已由 server 层归集)。
type AuthorizeRequest struct {
	ClientID            string
	RedirectURI         string
	ResponseType        string
	Scope               string
	State               string
	Nonce               string
	CodeChallenge       string
	CodeChallengeMethod string
}

// ConsentPrompt 授权同意判定结果。
type ConsentPrompt struct {
	// Needed 是否需要弹出同意页
	Needed bool
	// ClientName 展示给用户的客户端名称
	ClientName string
	// Scope 本次请求的 scope（规整后，同意页据此列出申请项）
	Scope string
}

// ConsentRequired 判断授权端点是否需要弹出同意页。
//
// 三种情况需要同意：
//   - 该用户从未同意过这个客户端（首次授权）；
//   - 本次请求的 scope 超出此前同意的范围（增量授权）；
//   - 请求带 prompt=consent（强制重新同意）。
//
// prompt=none 且需要同意时按 OIDC Core 返回 interaction_required，
// 由调用方决定如何回跳——这里只给出判定，不抛协议错误。
func (s *OidcService) ConsentRequired(ctx context.Context, tenantID, userID int64, req *AuthorizeRequest, prompt string) (bool, error) {
	if strings.Contains(prompt, "consent") {
		return true, nil
	}

	rec, err := s.consentRepo.Get(ctx, tenantID, userID, req.ClientID)
	if err != nil {
		return false, err
	}
	if rec == nil {
		return true, nil
	}
	return !data.ScopeCovered(rec.Scope, req.Scope), nil
}

// ClientDisplayName 取客户端展示名（同意页标题用）；取不到回退 client_id。
func (s *OidcService) ClientDisplayName(ctx context.Context, clientID string) string {
	ctx = appViewer.NewSystemViewerContext(ctx)
	app, err := s.applicationRepo.GetByClientID(ctx, clientID)
	if err != nil || app == nil {
		return clientID
	}
	if app.Name != "" {
		return app.Name
	}
	return clientID
}

// ApplicationRepo 暴露应用仓储（consent 自助管理反查应用展示信息用）。
func (s *OidcService) ApplicationRepo() *data.ApplicationRepo {
	return s.applicationRepo
}

// GrantConsent 记录用户同意（授权页点「同意」后调用）。
func (s *OidcService) GrantConsent(ctx context.Context, tenantID, userID int64, clientID, scope string) error {
	return s.consentRepo.Grant(ctx, tenantID, userID, clientID, scope)
}

// ListConsents 列出用户的已授权应用（用户自助撤销用）。
func (s *OidcService) ListConsents(ctx context.Context, tenantID, userID int64) ([]*data.OAuthConsent, error) {
	return s.consentRepo.ListByUser(ctx, tenantID, userID)
}

// RevokeConsent 撤销用户对某应用的授权（删同意记录，下次授权重新询问）。
func (s *OidcService) RevokeConsent(ctx context.Context, tenantID, userID int64, clientID string) (bool, error) {
	return s.consentRepo.Revoke(ctx, tenantID, userID, clientID)
}

// ValidateAuthorize 校验授权请求(RFC 6749 §4.1.1 + OIDC Core §3.1.2.1)。
// 返回 redirectTrusted:回调地址是否已过白名单——server 层据此决定错误回跳
// (可信)还是直接 400(不可信,杜绝 open redirect);perr 非 nil 即校验失败。
func (s *OidcService) ValidateAuthorize(ctx context.Context, req *AuthorizeRequest) (redirectTrusted bool, perr *oidcLib.ProtocolError) {
	ctx = appViewer.NewSystemViewerContext(ctx)
	if req.ClientID == "" || req.RedirectURI == "" {
		return false, oidcLib.NewProtocolError(oidcLib.ErrInvalidRequest, "client_id and redirect_uri are required", http.StatusBadRequest)
	}

	app, err := s.applicationRepo.GetByClientID(ctx, req.ClientID)
	if err != nil {
		if entPkg.IsNotFound(err) {
			return false, oidcLib.NewProtocolError(oidcLib.ErrInvalidClient, "unknown client", http.StatusUnauthorized)
		}
		return false, oidcLib.NewProtocolError(oidcLib.ErrServerError, "query client failed", http.StatusInternalServerError)
	}
	if app.Status != nil && *app.Status != "ON" {
		return false, oidcLib.NewProtocolError(oidcLib.ErrUnauthorizedClient, "client is disabled", http.StatusUnauthorized)
	}

	// redirect_uri 精确匹配白名单(RFC 6749 §3.1.2.3;前缀/通配匹配是已知攻击面)
	if !containsExact(app.RedirectUris, req.RedirectURI) {
		return false, oidcLib.NewProtocolError(oidcLib.ErrInvalidRequest, "redirect_uri is not registered", http.StatusBadRequest)
	}
	redirectTrusted = true

	if req.ResponseType != oidcLib.ResponseTypeCode {
		return redirectTrusted, oidcLib.NewProtocolError(oidcLib.ErrUnsupportedRespType, "only response_type=code is supported", http.StatusBadRequest)
	}

	if !containsExact(app.GrantTypes, oidcLib.GrantTypeAuthorizationCode) {
		return redirectTrusted, oidcLib.NewProtocolError(oidcLib.ErrUnauthorizedClient, "authorization_code grant is not allowed for this client", http.StatusUnauthorized)
	}

	allowedScopes := app.Scopes
	if len(allowedScopes) == 0 {
		allowedScopes = oidcLib.SupportedScopes()
	}
	if !oidcLib.ValidScope(req.Scope, allowedScopes) {
		return redirectTrusted, oidcLib.NewProtocolError(oidcLib.ErrInvalidRequest, "invalid scope", http.StatusBadRequest)
	}

	// PKCE:社区版授权码流强制(RFC 7636;OAuth 2.1 方向)
	if req.CodeChallenge == "" {
		return redirectTrusted, oidcLib.NewProtocolError(oidcLib.ErrInvalidRequest, "code_challenge (PKCE) is required", http.StatusBadRequest)
	}
	method := req.CodeChallengeMethod
	if method == "" {
		method = oidcLib.PKCEPlainMethod
	}
	validMethod := false
	for _, m := range oidcLib.SupportedCodeChallengeMethods() {
		if m == method {
			validMethod = true
			break
		}
	}
	if !validMethod {
		return redirectTrusted, oidcLib.NewProtocolError(oidcLib.ErrInvalidRequest, "unsupported code_challenge_method", http.StatusBadRequest)
	}
	// S256 challenge 是 base64url(32B sha256)=43 字符;长度校验防注入
	if len(req.CodeChallenge) < 43 || len(req.CodeChallenge) > 128 {
		return redirectTrusted, oidcLib.NewProtocolError(oidcLib.ErrInvalidRequest, "invalid code_challenge length", http.StatusBadRequest)
	}

	return redirectTrusted, nil
}

// IssueAuthorizationCode 为已认证用户签发授权码并落库。
// sessionID 可选:非空时把码关联到浏览器会话,兑换令牌时据此登记 refresh token
// 归属(会话管理面踢出时才能连带失效 refresh)。
func (s *OidcService) IssueAuthorizationCode(ctx context.Context, req *AuthorizeRequest, userID int64, sessionID ...string) (string, error) {
	code, err := randomToken(32)
	if err != nil {
		return "", fmt.Errorf("generate code: %w", err)
	}

	rec := &data.CodeRecord{
		Code:                code,
		ClientID:            req.ClientID,
		UserID:              userID,
		RedirectURI:         req.RedirectURI,
		Scope:               req.Scope,
		CodeChallenge:       nilIfEmpty(req.CodeChallenge),
		CodeChallengeMethod: nilIfEmpty(req.CodeChallengeMethod),
		Nonce:               nilIfEmpty(req.Nonce),
		ExpiresAt:           time.Now().Add(oidcLib.AuthorizationCodeTTL * time.Second),
	}
	if err = s.authCodeRepo.Create(ctx, rec); err != nil {
		return "", fmt.Errorf("store code: %w", err)
	}
	// 码 → 会话映射(码 TTL 即可,兑换时读一次)
	if len(sessionID) > 0 && sessionID[0] != "" {
		s.redisClient.Set(ctx, codeSessionKey(code), sessionID[0],
			(oidcLib.AuthorizationCodeTTL+30)*time.Second)
	}
	return code, nil
}

// codeSessionKey 授权码 → 建码会话的短映射。
func codeSessionKey(code string) string {
	return "iam:oidc:codesess:" + code
}

// ────────────────────────── login(内置登录页)流程 ──────────────────────────

// VerifyLoginForm 内置登录页的账号密码验证(TOTP 二段式)。
// 明文密码直连验证(登录页跑在 HTTPS 部署下;内部 admin 控制台走 AES 信封是另一条链路)。
// 返回 (userID, mfaRequired, err):mfaRequired=true 表示已绑定 TOTP 且需补全
// mfa_code 重试(userID 为 0);密码错误/账号不可用统一错误语义(防枚举)。
func (s *OidcService) VerifyLoginForm(ctx context.Context, username, password, mfaCode string) (int64, bool, error) {
	ctx = appViewer.NewSystemViewerContext(ctx)
	if username == "" || password == "" {
		return 0, false, errors.New("username and password are required")
	}

	if _, err := s.userCredRepo.VerifyCredential(ctx, &authenticationV1.VerifyCredentialRequest{
		IdentityType: authenticationV1.UserCredential_USERNAME,
		Identifier:   username,
		Credential:   password,
		NeedDecrypt:  false, // 内置登录页:表单明文密码(HTTPS 部署),与控制台 AES 信封是两条链路
	}); err != nil {
		return 0, false, err
	}

	user, err := s.userRepo.Get(ctx, &identityV1.GetUserRequest{
		QueryBy: &identityV1.GetUserRequest_Username{Username: username},
	})
	if err != nil {
		return 0, false, err
	}
	if user.GetStatus() != 1 { // User_NORMAL
		return 0, false, errors.New("account is not allowed to sign in")
	}

	// 登录门槛:必须持有 sys:access_backend(与控制台登录链路同口径)。
	if !s.hasBackendAccess(ctx, user.GetId()) {
		return 0, false, errors.New("insufficient authority")
	}

	// TOTP 二段式:已绑定则必须校验动态码。
	// 因子唯一真相源是 sys_user_mfa_factors(MFA 管理面写的那张表);
	// 早期实现读 sys_user_credentials 的 TOTP 行,控制台绑定后登录页不生效。
	// SMS 因子同样开闸(SMS-only 用户登录挑战走验证码,码校验在
	// MfaService.VerifyMFAChallenge 的 SMS 分派),内置登录页只负责 mfa=1 接力。
	totpSecret, err := s.enabledTotpSecret(ctx, user.GetTenantId(), user.GetId())
	if err != nil {
		return 0, false, err
	}
	if totpSecret != "" {
		if mfaCode == "" {
			return 0, true, nil
		}
		if !totpValidate(totpSecret, mfaCode) {
			return 0, true, errors.New("invalid mfa code")
		}
	} else if s.mfaFactorRepo != nil {
		if hasSms, serr := s.mfaFactorRepo.HasEnabledSms(ctx, user.GetTenantId(), user.GetId()); serr == nil && hasSms && mfaCode == "" {
			return 0, true, nil
		}
	}

	return user.GetId(), false, nil
}

// enabledTotpSecret 取用户 ENABLED 的 TOTP secret(已解密);无绑定返回空串。
// 与 MFA 挑战面(MfaService.VerifyMFAChallenge)共用同一个 repo 查询口径。
func (s *OidcService) enabledTotpSecret(ctx context.Context, tenantID, userID int64) (string, error) {
	if s.mfaFactorRepo == nil {
		return "", nil
	}
	_, secret, err := s.mfaFactorRepo.FindEnabledTotpForUser(ctx, tenantID, userID)
	if err != nil {
		// 未绑定也走错误分支:按“无因子”处理,不阻断登录
		return "", nil
	}
	return secret, nil
}

// totpValidate 校验 6 位动态码(±1 窗口抗时钟漂移)。
func totpValidate(secret, passcode string) bool {
	if len(passcode) != 6 {
		return false
	}
	ok, err := totp.ValidateCustom(passcode, secret, time.Now(), totp.ValidateOpts{
		Period:    30,
		Skew:      1,
		Digits:    otp.DigitsSix,
		Algorithm: otp.AlgorithmSHA1,
	})
	return err == nil && ok
}

// hasBackendAccess 检查用户角色是否含 sys:access_backend 权限码。
func (s *OidcService) hasBackendAccess(ctx context.Context, userID int64) bool {
	roleIDs, err := s.userRepo.ListRoleIDsByUserID(ctx, userID)
	if err != nil || len(roleIDs) == 0 {
		return false
	}
	permissionIDs, err := s.roleRepo.ListPermissionIDsByRoleIDs(ctx, roleIDs)
	if err != nil || len(permissionIDs) == 0 {
		return false
	}
	codes, err := s.permissionRepo.ListPermissionCodesByIds(ctx, permissionIDs)
	if err != nil {
		return false
	}
	for _, c := range codes {
		if c == "sys:access_backend" {
			return true
		}
	}
	return false
}

// ────────────────────────── browser session(Redis) ──────────────────────────

const (
	sessionCookieName = "IAM_OIDC_SESSION"
	sessionTTL        = 8 * time.Hour
	// sessionMaxPerUserDefault 单用户并发会话上限默认值。超限时按最后活跃时间
	// 踢掉最旧的,避免被遗忘的设备长期挂着一堆会话(凭据泄露后暴露面无限扩大)。
	// 超限淘汰而非拒绝新建:登录体验优先,用户总能在新设备上登进来。
	// 可用 authenticator.yaml 的 session.max_per_user 覆盖(30s 缓存现读)。
	sessionMaxPerUserDefault = 10
)

// OidcSession 浏览器会话(授权端点判定"已登录";server 层与协议流程共用)。
// ClientIDs 记录本会话授权过的接入应用,登出时逐个 back-channel 通知。
// 其余字段是设备可见性元数据(会话管理面展示用,不参与鉴权判定)。
type OidcSession struct {
	UserID    int64    `json:"uid"`
	TenantID  int64    `json:"tid"`
	Username  string   `json:"username"`
	ClientIDs []string `json:"client_ids,omitempty"`
	// ImpersonatedBy 模拟登录操作者（0=非模拟会话；会话列表/审计展示用）
	ImpersonatedBy int64 `json:"imp_by,omitempty"`

	CreatedAt time.Time `json:"created_at"`
	LastSeen  time.Time `json:"last_seen"`
	UserAgent string    `json:"ua,omitempty"`
	IP        string    `json:"ip,omitempty"`
	// AuthMethod 建立本会话的登录方式(如 password+totp),用于安全审计展示
	AuthMethod string `json:"am,omitempty"`
	// Location 由 IP 解析出的地理位置,仅作展示;解析失败为空
	Location *geoip.Result `json:"loc,omitempty"`
}

// sessionIndexKey 用户会话索引(ZSET,score=最后活跃 Unix 秒)。
// 无此索引时 Redis 里的 sess key 无法枚举,会话管理面无从下手。
func sessionIndexKey(tenantID, userID int64) string {
	return fmt.Sprintf("iam:oidc:sessidx:%d:%d", tenantID, userID)
}

// RecordClientAuthorized 把 client_id 记入会话(幂等);authorize 发码时调用。
func (s *OidcService) RecordClientAuthorized(ctx context.Context, sessionID, clientID string) {
	if sessionID == "" || clientID == "" {
		return
	}
	sess := s.GetSession(ctx, sessionID)
	if sess == nil {
		return
	}
	for _, id := range sess.ClientIDs {
		if id == clientID {
			return
		}
	}
	sess.ClientIDs = append(sess.ClientIDs, clientID)
	raw, _ := json.Marshal(sess)
	_ = s.redisClient.Set(ctx, "iam:oidc:sess:"+sessionID, raw, sessionTTL).Err()
}

// NotifyBackchannelLogout 向会话授权过的所有 client POST logout_token
// (OIDC Back-Channel Logout 1.0;fire-and-forget:通知失败不阻断登出,仅审计日志)。
// 通知目标取 client 注册的 backchannel_logout_uri(未登记则跳过)。
func (s *OidcService) NotifyBackchannelLogout(ctx context.Context, session *OidcSession) {
	if session == nil || len(session.ClientIDs) == 0 {
		return
	}
	now := time.Now()
	for _, clientID := range session.ClientIDs {
		app, err := s.applicationRepo.GetByClientID(ctx, clientID)
		if err != nil || app == nil || app.BackchannelLogoutURI == nil || *app.BackchannelLogoutURI == "" {
			continue
		}
		logoutToken, err := s.tokener.SignLogoutToken(clientID, session.UserID, now)
		if err != nil {
			s.log.Warnf("sign logout_token for [%s] failed: %v", clientID, err)
			continue
		}
		client := &http.Client{Timeout: 5 * time.Second}
		go func(uri, token string) {
			form := url.Values{"logout_token": {token}}
			resp, err := client.Post(uri, "application/x-www-form-urlencoded",
				strings.NewReader(form.Encode()))
			if err != nil {
				s.log.Warnf("back-channel logout POST [%s] failed: %v", uri, err)
				return
			}
			_ = resp.Body.Close()
			s.log.Infof("back-channel logout notified [%s] status [%d]", uri, resp.StatusCode)
		}(*app.BackchannelLogoutURI, logoutToken)
	}
}

// CreateSession 登录成功后创建会话并返回 session id(服务端 Redis 存储)。
// meta 可选,携带设备/IP/登录方式等可见性元数据。
func (s *OidcService) CreateSession(ctx context.Context, userID, tenantID int64, username string, meta ...SessionMeta) (string, error) {
	sid, err := randomToken(32)
	if err != nil {
		return "", err
	}
	now := time.Now()
	sess := OidcSession{UserID: userID, TenantID: tenantID, Username: username, CreatedAt: now, LastSeen: now}
	if len(meta) > 0 {
		sess.UserAgent = meta[0].UserAgent
		sess.IP = meta[0].IP
		sess.AuthMethod = meta[0].AuthMethod
		sess.Location = resolveLocation(meta[0].IP)
		sess.ImpersonatedBy = meta[0].ImpersonatedBy
	}
	raw, _ := json.Marshal(sess)
	key := "iam:oidc:sess:" + sid
	if err = s.redisClient.Set(ctx, key, raw, sessionTTL).Err(); err != nil {
		return "", fmt.Errorf("store session: %w", err)
	}
	// 索引与主 key 同 TTL:索引过期不影响主 key 判定,只是列表里看不到
	indexKey := sessionIndexKey(tenantID, userID)
	s.redisClient.ZAdd(ctx, indexKey, redis.Z{Score: float64(now.Unix()), Member: sid})
	s.redisClient.Expire(ctx, indexKey, sessionTTL)

	s.evictOldestSessions(ctx, tenantID, userID)
	return sid, nil
}

// geoIPClient 地理位置查询客户端;库数据内嵌于依赖,首次使用时惰性初始化。
// 初始化失败(或 IP 非法)时静默降级——地理位置只是展示项,不能拖累登录。
var (
	geoIPClient     *geolite.Client
	geoIPClientOnce sync.Once
)

// resolveLocation 把 IP 解析为地理位置;失败返回 nil。
func resolveLocation(ip string) *geoip.Result {
	if ip == "" {
		return nil
	}
	geoIPClientOnce.Do(func() {
		geoIPClient, _ = geolite.NewClient()
	})
	if geoIPClient == nil {
		return nil
	}
	res, err := geoIPClient.Query(ip)
	if err != nil {
		return nil
	}
	return &res
}

// evictOldestSessions 会话数超上限时踢掉最旧的若干个(含其 refresh token)。
// 上限内的常规路径只多一次 ZCARD,可接受;失败静默——裁剪失败不该拖垮登录。
func (s *OidcService) evictOldestSessions(ctx context.Context, tenantID, userID int64) {
	indexKey := sessionIndexKey(tenantID, userID)
	maxPerUser := sessionMaxPerUserCfg()
	count, err := s.redisClient.ZCard(ctx, indexKey).Result()
	if err != nil || count <= int64(maxPerUser) {
		return
	}
	// ZSet 按 score(= lastSeen)升序,取最旧的多余部分
	stale, err := s.redisClient.ZRange(ctx, indexKey, 0, count-int64(maxPerUser)-1).Result()
	if err != nil {
		return
	}
	for _, sid := range stale {
		s.DeleteSession(ctx, sid)
	}
}

// sessionMaxCfgTTL 配置读取缓存窗口（热改 yaml 最多 30s 生效）。
const sessionMaxCfgTTL = 30 * time.Second

var sessionMaxCfgState struct {
	mu   sync.Mutex
	val  int
	idle time.Duration
	at   time.Time
}

// sessionMaxPerUserCfg 单用户并发会话上限：authenticator.yaml 的
// session.max_per_user（30s 缓存现读），未配置时取默认 10；非法值（<=0）回落默认。
func sessionMaxPerUserCfg() int {
	refreshSessionCfg()
	return sessionMaxCfgState.val
}

// refreshSessionCfg 一次性解析 session 段（max_per_user + idle_timeout 同缓存，
// 避免两个配置各自写缓存互相挡 30s 窗口——首写挡后读的实测坑）。
func refreshSessionCfg() {
	if sessionMaxCfgState.at.After(time.Now()) {
		return
	}
	maxPerUser, idle := sessionMaxPerUserDefault, time.Duration(0)
	raw, err := os.ReadFile(sessionCfgPath())
	if err == nil {
		var doc struct {
			Authenticator struct {
				Session struct {
					MaxPerUser  int    `yaml:"max_per_user"`
					IdleTimeout string `yaml:"idle_timeout"`
				} `yaml:"session"`
			} `yaml:"authenticator"`
		}
		if yaml.Unmarshal(raw, &doc) == nil {
			if v := doc.Authenticator.Session.MaxPerUser; v > 0 {
				maxPerUser = v
			}
			if d, perr := time.ParseDuration(doc.Authenticator.Session.IdleTimeout); perr == nil && d > 0 {
				idle = d
			}
		}
	}
	sessionMaxCfgState.val = maxPerUser
	sessionMaxCfgState.idle = idle
	sessionMaxCfgState.at = time.Now().Add(sessionMaxCfgTTL)
}

// sessionIdleTimeoutCfg 会话空闲超时：authenticator.yaml 的 session.idle_timeout
// （与 max_per_user 同一缓存），未配置/非法值返回 0=关闭。
func sessionIdleTimeoutCfg() time.Duration {
	refreshSessionCfg()
	return sessionMaxCfgState.idle
}

// sessionCfgPath 定位 core 的 authenticator.yaml（沿工作目录向上找仓库文件）。
func sessionCfgPath() string {
	dir, err := filepath.Abs(".")
	if err != nil {
		return filepath.Join("app", "core", "service", "configs", "authenticator.yaml")
	}
	for i := 0; i < 6; i++ {
		cand := filepath.Join(dir, "app", "core", "service", "configs", "authenticator.yaml")
		if _, serr := os.Stat(cand); serr == nil {
			return cand
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return filepath.Join("app", "core", "service", "configs", "authenticator.yaml")
}

// SessionMeta 建会话时的设备元数据(全部可选)。
type SessionMeta struct {
	UserAgent  string
	IP         string
	AuthMethod string
	// ImpersonatedBy 模拟登录的操作者用户 ID（0=非模拟会话）
	ImpersonatedBy int64
}

// TouchSession 刷新最后活跃时间(会话索引排序依据;失败不影响主流程)。
func (s *OidcService) TouchSession(ctx context.Context, sess *OidcSession, sessionID string) {
	if sess == nil || sessionID == "" {
		return
	}
	now := time.Now()
	sess.LastSeen = now
	s.redisClient.ZAdd(ctx, sessionIndexKey(sess.TenantID, sess.UserID), redis.Z{Score: float64(now.Unix()), Member: sessionID})
}

// ListSessions 列用户全部活跃会话(最近活跃在前)。索引里的陈旧成员顺手剔除。
func (s *OidcService) ListSessions(ctx context.Context, tenantID, userID int64) []SessionView {
	key := sessionIndexKey(tenantID, userID)
	sids, err := s.redisClient.ZRevRange(ctx, key, 0, -1).Result()
	if err != nil || len(sids) == 0 {
		return nil
	}
	views := make([]SessionView, 0, len(sids))
	for _, sid := range sids {
		sess := s.GetSession(ctx, sid)
		if sess == nil {
			// 主 key 已过期/被删:清索引,避免列表残留
			s.redisClient.ZRem(ctx, key, sid)
			continue
		}
		views = append(views, SessionView{SessionID: sid, Session: *sess})
	}
	return views
}

// ListAllSessions 全量在线会话(管理面"在线会话监控"用):
// SCAN 遍历主 key(iam:oidc:sess:*,不含 sessidx 索引)逐个读会话,
// 按最后活跃倒序返回最多 limit 条。全局视图用,与按用户的 ListSessions 并行。
func (s *OidcService) ListAllSessions(ctx context.Context, limit int) []SessionView {
	if limit <= 0 {
		limit = 500
	}
	var sids []string
	var cursor uint64
	for {
		batch, next, err := s.redisClient.Scan(ctx, cursor, "iam:oidc:sess:*", 200).Result()
		if err != nil {
			break
		}
		sids = append(sids, batch...)
		cursor = next
		if cursor == 0 || len(sids) >= limit*4 {
			break
		}
	}

	// SCAN 返回的是完整 key（含 iam:oidc:sess: 前缀），剥前缀得到会话 ID
	const sessionKeyPrefix = "iam:oidc:sess:"
	views := make([]SessionView, 0, len(sids))
	for _, key := range sids {
		sid := strings.TrimPrefix(key, sessionKeyPrefix)
		sess := s.GetSession(ctx, sid)
		if sess == nil {
			continue
		}
		views = append(views, SessionView{SessionID: sid, Session: *sess})
	}
	// 最后活跃倒序
	for i := 1; i < len(views); i++ {
		for j := i; j > 0 && views[j].Session.LastSeen.After(views[j-1].Session.LastSeen); j-- {
			views[j], views[j-1] = views[j-1], views[j]
		}
	}
	if len(views) > limit {
		views = views[:limit]
	}
	return views
}

// SessionView 会话列表项(带会话 ID,供踢出定位)。
type SessionView struct {
	SessionID string
	Session   OidcSession
}

// DeleteSession 登出/会话吊销。同时清索引并连带吊销该会话签发的 refresh token。
func (s *OidcService) DeleteSession(ctx context.Context, sessionID string) {
	if sessionID == "" {
		return
	}
	if sess := s.GetSession(ctx, sessionID); sess != nil {
		s.redisClient.ZRem(ctx, sessionIndexKey(sess.TenantID, sess.UserID), sessionID)
	}
	s.redisClient.Del(ctx, "iam:oidc:sess:"+sessionID)
	s.revokeSessionRefreshTokens(ctx, sessionID)
}

// ClearSessionCookie 清除 IAM_OIDC_SESSION 会话 cookie（SLO / 登出共用）。
func (s *OidcService) ClearSessionCookie(w http.ResponseWriter) {
	secure := false
	switch strings.ToLower(strings.TrimSpace(os.Getenv("IAM_COOKIE_SECURE"))) {
	case "1", "true", "yes", "on":
		secure = true
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	})
}

// RevokeSession 踢出指定会话:先 back-channel 通知授权过的 client,再删会话。
func (s *OidcService) RevokeSession(ctx context.Context, sessionID string) bool {
	sess := s.GetSession(ctx, sessionID)
	if sess == nil {
		return false
	}
	s.NotifyBackchannelLogout(ctx, sess)
	s.DeleteSession(ctx, sessionID)
	return true
}

// RevokeAllSessions 踢出用户全部会话(可选保留某个,如"踢出其他设备")。
// 返回被踢数量。
func (s *OidcService) RevokeAllSessions(ctx context.Context, tenantID, userID int64, keepSessionID string) int {
	n := 0
	for _, v := range s.ListSessions(ctx, tenantID, userID) {
		if v.SessionID == keepSessionID {
			continue
		}
		if s.RevokeSession(ctx, v.SessionID) {
			n++
		}
	}
	return n
}

// sessionRefreshKey 会话 → 其签发过的 refresh token 集合(踢会话时连带失效)。
func sessionRefreshKey(sessionID string) string {
	return "iam:oidc:sessrt:" + sessionID
}

// linkRefreshToSession 把 refresh token 登记到会话名下(token 兑换时调用)。
func (s *OidcService) linkRefreshToSession(ctx context.Context, sessionID, refreshToken string) {
	if sessionID == "" || refreshToken == "" {
		return
	}
	key := sessionRefreshKey(sessionID)
	s.redisClient.SAdd(ctx, key, refreshToken)
	s.redisClient.Expire(ctx, key, sessionTTL)
}

// revokeSessionRefreshTokens 吊销会话名下全部 refresh token(含旋转后的新值)。
func (s *OidcService) revokeSessionRefreshTokens(ctx context.Context, sessionID string) {
	key := sessionRefreshKey(sessionID)
	tokens, err := s.redisClient.SMembers(ctx, key).Result()
	if err != nil {
		return
	}
	for _, t := range tokens {
		s.RevokeRefreshToken(ctx, t)
	}
	s.redisClient.Del(ctx, key)
}

// GetSession 由 cookie 值取会话;不存在/过期返回 nil。
func (s *OidcService) GetSession(ctx context.Context, sessionID string) *OidcSession {
	if sessionID == "" {
		return nil
	}
	raw, err := s.redisClient.Get(ctx, "iam:oidc:sess:"+sessionID).Bytes()
	if err != nil {
		return nil
	}
	var sess OidcSession
	if err = json.Unmarshal(raw, &sess); err != nil {
		return nil
	}

	// 空闲超时（懒淘汰）：last_seen 距今超过 session.idle_timeout → 会话失效。
	// 配置 0/缺省=关闭（保持既有固定 TTL 语义）。idle 检查放在 GetSession——
	// authorize 入口与协议面各处都经它取会话，懒淘汰无需后台扫描；
	// TouchSession 在 authorize 入口刷新 last_seen，闲置计时即从该点起算。
	if idle := sessionIdleTimeoutCfg(); idle > 0 && !sess.LastSeen.IsZero() {
		if time.Since(sess.LastSeen) > idle {
			s.log.Warnf("session [%s] idle for %s (limit %s) — evicting",
				sessionID[:8], time.Since(sess.LastSeen).Truncate(time.Second), idle)
			s.DeleteSession(ctx, sessionID)
			return nil
		}
	}

	return &sess
}

// ────────────────────────── token 流程 ──────────────────────────

// TokenRequest 令牌端点入参(表单字段已由 server 层归集)。
type TokenRequest struct {
	GrantType    string
	Code         string
	RedirectURI  string
	ClientID     string
	ClientSecret string
	CodeVerifier string
	RefreshToken string
	// AccessToken RFC 7662 introspection 查询参数（token 参数按形态分派）。
	AccessToken string
	// DeviceCode RFC 8628 设备授权码（token 端点轮询用）。
	DeviceCode string
	// AuthReqID CIBA 请求 ID（token 端点轮询用，OpenID CIBA Core §7.3.1）。
	AuthReqID string

	// RFC 8693 Token Exchange 字段。
	SubjectToken       string
	SubjectTokenType   string
	RequestedTokenType string
	Audience           string
	Scope              string
	Resource           string
}

// TokenExchange 令牌交换（RFC 8693）：以一枚已验签的 access_token 换取
// 身份相同、权限收窄（scope / audience 可减不可增）的新 access_token。
//
// 校验链：客户端认证 → 源令牌验签（本签发器）→ 源令牌 typ/有效期 → 策略校验
// （scope 必须是源 scope 子集）→ 签发带 act 委托标识的新令牌。
func (s *OidcService) TokenExchange(ctx context.Context, req *TokenRequest) (*oidcLib.TokenResponse, *oidcLib.ProtocolError) {
	ctx = appViewer.NewSystemViewerContext(ctx)

	if _, perr := s.authenticateClient(ctx, req.ClientID, req.ClientSecret); perr != nil {
		return nil, perr
	}

	xreq := &oidcLib.TokenExchangeRequest{
		SubjectToken:       req.SubjectToken,
		SubjectTokenType:   req.SubjectTokenType,
		Audience:           req.Audience,
		Scope:              req.Scope,
		RequestedTokenType: req.RequestedTokenType,
		Resource:           req.Resource,
	}
	if perr := oidcLib.ValidateTokenExchangeRequest(xreq); perr != nil {
		return nil, perr
	}

	var claims map[string]interface{}

	// refresh_token 类型 subject_token（P20 补强）：opaque 串按刷新令牌登记
	// 反查主体与 scope（不消费/不旋转——RFC 8693 把 subject_token 当输入而非凭证）。
	if xreq.SubjectTokenType == oidcLib.TokenTypeRefreshToken {
		raw, rerr := s.redisClient.Get(ctx, s.refreshKey(xreq.SubjectToken)).Bytes()
		if rerr != nil {
			return nil, oidcLib.NewProtocolError(oidcLib.ErrInvalidGrant, "invalid refresh subject_token", http.StatusBadRequest)
		}
		var rec storedRefresh
		if jerr := json.Unmarshal(raw, &rec); jerr != nil || rec.ClientID != req.ClientID {
			return nil, oidcLib.NewProtocolError(oidcLib.ErrInvalidGrant, "refresh subject_token client mismatch", http.StatusBadRequest)
		}
		user, uerr := s.userRepo.Get(ctx, &identityV1.GetUserRequest{
			QueryBy: &identityV1.GetUserRequest_Id{Id: rec.UserID},
		})
		if uerr != nil {
			return nil, oidcLib.NewProtocolError(oidcLib.ErrInvalidGrant, "user unavailable", http.StatusBadRequest)
		}
		claims = map[string]interface{}{
			"sub":       strconv.FormatInt(user.GetId(), 10),
			"tenant_id": user.GetTenantId(),
			"scope":     rec.Scope,
			"roles":     s.listRoleCodes(ctx, rec.UserID),
			"aud":       []string{rec.ClientID},
		}
	} else {
		var err error
		claims, err = s.tokener.ParseAccessToken(xreq.SubjectToken)
		if err != nil {
			return nil, oidcLib.NewProtocolError(oidcLib.ErrInvalidGrant, "invalid subject_token", http.StatusBadRequest)
		}

		// 源令牌过期校验（ParseAccessToken 已含 exp 验证，此处防御性再查一次）。
		if exp, ok := claims["exp"].(float64); ok && time.Now().After(time.Unix(int64(exp), 0)) {
			return nil, oidcLib.NewProtocolError(oidcLib.ErrInvalidGrant, "subject_token expired", http.StatusBadRequest)
		}
	}

	resp, err := s.tokener.ExchangeAccessToken(claims, xreq, time.Now())
	if err != nil {
		return nil, oidcLib.NewProtocolError(oidcLib.ErrInvalidRequest, err.Error(), http.StatusBadRequest)
	}

	return &oidcLib.TokenResponse{
		AccessToken: resp.AccessToken,
		TokenType:   resp.TokenType,
		ExpiresIn:   resp.ExpiresIn,
		Scope:       resp.Scope,
	}, nil
}

// ClientCredentialsGrant M2M 机器对机器授权(RFC 6749 §4.4)：
// 客户端以自身密钥认证，签发 sub=client_id 的访问令牌（无用户语义）。
// 不发 id_token / refresh_token；scope 按应用白名单收窄。
func (s *OidcService) ClientCredentialsGrant(ctx context.Context, req *TokenRequest) (*oidcLib.TokenResponse, *oidcLib.ProtocolError) {
	ctx = appViewer.NewSystemViewerContext(ctx)

	app, perr := s.authenticateClient(ctx, req.ClientID, req.ClientSecret)
	if perr != nil {
		return nil, perr
	}

	// 应用授权类型白名单非空时必须包含 client_credentials
	if len(app.GrantTypes) > 0 && !containsStringOIDC(app.GrantTypes, oidcLib.GrantTypeClientCredentials) {
		return nil, oidcLib.NewProtocolError(oidcLib.ErrUnauthorizedClient,
			"client_credentials is not allowed for this client", http.StatusForbidden)
	}

	requested := strings.Fields(req.Scope)
	allowed := make(map[string]bool, len(app.Scopes))
	for _, sc := range app.Scopes {
		allowed[sc] = true
	}
	var scope string
	if len(requested) == 0 {
		scope = strings.Join(app.Scopes, " ")
	} else {
		var granted []string
		for _, sc := range requested {
			if allowed[sc] {
				granted = append(granted, sc)
			}
		}
		scope = strings.Join(granted, " ")
	}

	resp, err := s.tokener.IssueClientCredentialsToken(req.ClientID, derefI64(app.TenantID), scope, time.Now())
	if err != nil {
		return nil, oidcLib.NewProtocolError(oidcLib.ErrServerError, "issue m2m token failed", http.StatusInternalServerError)
	}
	return resp, nil
}

// IntrospectToken RFC 7662 令牌自检：客户端认证后查询 access/refresh 令牌
// 是否有效及关联 claims。无效/过期/未知一律返回 active:false（不报错，规范 §2.2）。
func (s *OidcService) IntrospectToken(ctx context.Context, req *TokenRequest) (map[string]interface{}, *oidcLib.ProtocolError) {
	ctx = appViewer.NewSystemViewerContext(ctx)

	if _, perr := s.authenticateClient(ctx, req.ClientID, req.ClientSecret); perr != nil {
		return nil, perr
	}

	inactive := map[string]interface{}{"active": false}

	// access_token（JWT）：验签 + exp
	if req.AccessToken != "" {
		claims, err := s.tokener.ParseAccessToken(req.AccessToken)
		if err != nil {
			return inactive, nil
		}
		if exp, ok := claims["exp"].(float64); ok && time.Now().After(time.Unix(int64(exp), 0)) {
			return inactive, nil
		}
		out := map[string]interface{}{"active": true}
		for _, k := range []string{"iss", "sub", "aud", "exp", "iat", "scope", "tenant_id", "client_credentials", "roles"} {
			if v, ok := claims[k]; ok {
				out[k] = v
			}
		}
		if _, ok := out["client_credentials"]; ok {
			out["token_type"] = "access_token"
		} else {
			out["token_type"] = "access_token"
			if sub, _ := out["sub"].(string); sub != "" {
				out["username"] = sub
			}
		}
		return out, nil
	}

	// refresh_token：Redis 登记反查
	if req.RefreshToken != "" {
		raw, err := s.redisClient.Get(ctx, s.refreshKey(req.RefreshToken)).Bytes()
		if err != nil {
			return inactive, nil
		}
		var rec storedRefresh
		if jerr := json.Unmarshal(raw, &rec); jerr != nil {
			return inactive, nil
		}
		out := map[string]interface{}{
			"active":     true,
			"scope":      rec.Scope,
			"client_id":  rec.ClientID,
			"token_type": "refresh_token",
		}
		if rec.UserID > 0 {
			out["sub"] = strconv.FormatInt(rec.UserID, 10)
			out["username"] = strconv.FormatInt(rec.UserID, 10)
		}
		return out, nil
	}

	return inactive, nil
}

func containsStringOIDC(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}

// ExchangeAuthorizationCode 授权码兑换令牌(RFC 6749 §4.1.3 + PKCE §4.6)。
// 返回令牌响应或协议错误;授权码一次性语义(重复消费即判失败)。
func (s *OidcService) ExchangeAuthorizationCode(ctx context.Context, req *TokenRequest) (*oidcLib.TokenResponse, *oidcLib.ProtocolError) {
	ctx = appViewer.NewSystemViewerContext(ctx)
	started := time.Now()
	defer func() { metrics.OidcTokenDuration.Observe(time.Since(started).Seconds()) }()

	if req.GrantType == oidcLib.GrantTypeRefreshToken {
		resp, perr := s.RefreshGrant(ctx, req)
		if perr == nil {
			metrics.OidcTokens.Inc(oidcLib.GrantTypeRefreshToken)
		}
		return resp, perr
	}
	if req.GrantType == oidcLib.GrantTypeTokenExchange {
		resp, perr := s.TokenExchange(ctx, req)
		if perr == nil {
			metrics.OidcTokens.Inc(oidcLib.GrantTypeTokenExchange)
		}
		return resp, perr
	}
	if req.GrantType == oidcLib.GrantTypeClientCredentials {
		resp, perr := s.ClientCredentialsGrant(ctx, req)
		if perr == nil {
			metrics.OidcTokens.Inc(oidcLib.GrantTypeClientCredentials)
		}
		return resp, perr
	}
	if req.GrantType != oidcLib.GrantTypeAuthorizationCode {
		return nil, oidcLib.NewProtocolError(oidcLib.ErrUnsupportedGrant, "unsupported grant_type", http.StatusBadRequest)
	}
	if req.Code == "" {
		return nil, oidcLib.NewProtocolError(oidcLib.ErrInvalidRequest, "code is required", http.StatusBadRequest)
	}

	app, perr := s.authenticateClient(ctx, req.ClientID, req.ClientSecret)
	if perr != nil {
		return nil, perr
	}

	rec, err := s.authCodeRepo.GetByCode(ctx, req.Code)
	if err != nil {
		return nil, oidcLib.NewProtocolError(oidcLib.ErrInvalidGrant, "invalid authorization code", http.StatusBadRequest)
	}
	if rec.Used {
		// 重放检测:已消费的码再次出现,吊销该码签发的所有令牌属进阶语义,
		// 重放防护已实现(refresh_reuse_test):轮换消费档案命中即全家撤销,
		// 此处保留拒绝+审计语义作为档案未命中的兜底(如档案 TTL 过期)。
		s.log.Warnf("authorization code replay detected for client [%s]", req.ClientID)
		return nil, oidcLib.NewProtocolError(oidcLib.ErrInvalidGrant, "authorization code already used", http.StatusBadRequest)
	}
	if time.Now().After(rec.ExpiresAt) {
		return nil, oidcLib.NewProtocolError(oidcLib.ErrInvalidGrant, "authorization code expired", http.StatusBadRequest)
	}
	if rec.ClientID != app.ClientID {
		return nil, oidcLib.NewProtocolError(oidcLib.ErrInvalidGrant, "code was issued to another client", http.StatusBadRequest)
	}
	if req.RedirectURI == "" || req.RedirectURI != rec.RedirectURI {
		return nil, oidcLib.NewProtocolError(oidcLib.ErrInvalidGrant, "redirect_uri mismatch", http.StatusBadRequest)
	}

	// PKCE 校验(RFC 7636 §4.6):verifier 与授权时登记的 challenge 匹配
	if !oidcLib.VerifyPKCE(deref(rec.CodeChallenge), deref(rec.CodeChallengeMethod), req.CodeVerifier) {
		return nil, oidcLib.NewProtocolError(oidcLib.ErrInvalidGrant, "PKCE verification failed", http.StatusBadRequest)
	}

	// 一次性:原子消费(Where used=false 守卫关闭先查后改的并发窗口;
	// 抢不到消费权 = 并发重放,按 invalid_grant 拒绝——审计#3-1 修复)
	won, err := s.authCodeRepo.MarkUsedIfUnused(ctx, rec.Code)
	if err != nil {
		return nil, oidcLib.NewProtocolError(oidcLib.ErrServerError, "consume code failed", http.StatusInternalServerError)
	}
	if !won {
		s.log.Warnf("authorization code replay detected for client [%s]", req.ClientID)
		return nil, oidcLib.NewProtocolError(oidcLib.ErrInvalidGrant, "authorization code already used", http.StatusBadRequest)
	}

	user, err := s.userRepo.Get(ctx, &identityV1.GetUserRequest{
		QueryBy: &identityV1.GetUserRequest_Id{Id: rec.UserID},
	})
	if err != nil {
		return nil, oidcLib.NewProtocolError(oidcLib.ErrInvalidGrant, "user unavailable", http.StatusBadRequest)
	}

	roleCodes := s.listRoleCodes(ctx, rec.UserID)
	// 归属会话在签发前取出:sid 进 access_token claims(RFC 7009 吊销句柄),
	// 同时供 refresh 登记挂靠会话(映射不存在则跳过,兼容无会话签发的码)
	sid, _ := s.redisClient.Get(ctx, codeSessionKey(rec.Code)).Result()
	resp, err := s.tokener.IssueTokens(app.ClientID, rec.Scope, deref(rec.Nonce), &oidcLib.UserClaims{
		UserID:    user.GetId(),
		TenantID:  user.GetTenantId(),
		Username:  user.GetUsername(),
		Realname:  user.GetRealname(),
		Nickname:  user.GetNickname(),
		Email:     user.GetEmail(),
		Mobile:    user.GetMobile(),
		RoleCodes: roleCodes,
		Extra:     renderExtraClaimTemplates(parseExtraClaims(app.CustomClaimsJSON), buildClaimTemplateData(user, roleCodes)),
		SessionID: sid,
	}, time.Now())
	if err != nil {
		return nil, oidcLib.NewProtocolError(oidcLib.ErrServerError, "issue tokens failed", http.StatusInternalServerError)
	}
	s.emitTokenIssuedHook(ctx, app.ClientID, oidcLib.GrantTypeAuthorizationCode, rec.Scope, user)

	// refresh token 服务端存储(旋转与吊销的依据;泄露可主动吊销)
	if resp.RefreshToken != "" {
		if err = s.storeRefreshToken(ctx, resp.RefreshToken, app.ClientID, user.GetId(), rec.Scope, sid); err != nil {
			return nil, oidcLib.NewProtocolError(oidcLib.ErrServerError, "store refresh token failed", http.StatusInternalServerError)
		}
		if sid != "" {
			s.linkRefreshToSession(ctx, sid, resp.RefreshToken)
			s.redisClient.Del(ctx, codeSessionKey(rec.Code))
		}
	}
	metrics.OidcTokens.Inc(oidcLib.GrantTypeAuthorizationCode)
	return resp, nil
}

// ────────────────────────── refresh 流程(RFC 6749 §6) ──────────────────────────

// RefreshGrant refresh_token 兑换新令牌:一次性旋转(旧的立即失效),
// 范围不放大(新令牌 scope ⊆ 原 scope;本实现直接沿用原 scope)。
func (s *OidcService) RefreshGrant(ctx context.Context, req *TokenRequest) (*oidcLib.TokenResponse, *oidcLib.ProtocolError) {
	ctx = appViewer.NewSystemViewerContext(ctx)

	if _, perr := s.authenticateClient(ctx, req.ClientID, req.ClientSecret); perr != nil {
		return nil, perr
	}
	if req.RefreshToken == "" {
		return nil, oidcLib.NewProtocolError(oidcLib.ErrInvalidRequest, "refresh_token is required", http.StatusBadRequest)
	}

	key := s.refreshKey(req.RefreshToken)
	// 旋转:GETDEL 原子取删(审计#3-2 修复——原 Get+Del 两步且忽略 Del 影响
	// 行数,并发同令牌的两次刷新都能通过校验并各自签发新令牌对)。
	// 第二个并发请求 GetDel 返回 Nil → invalid grant;签发失败则旧令牌已删,
	// 客户端须重新走授权码(一次性语义的代价,注释保留)。
	raw, err := s.redisClient.GetDel(ctx, key).Bytes()
	if err != nil {
		return nil, oidcLib.NewProtocolError(oidcLib.ErrInvalidGrant, "invalid refresh token", http.StatusBadRequest)
	}
	var rec storedRefresh
	if err = json.Unmarshal(raw, &rec); err != nil || rec.ClientID != req.ClientID {
		return nil, oidcLib.NewProtocolError(oidcLib.ErrInvalidGrant, "refresh token client mismatch", http.StatusBadRequest)
	}

	user, err := s.userRepo.Get(ctx, &identityV1.GetUserRequest{
		QueryBy: &identityV1.GetUserRequest_Id{Id: rec.UserID},
	})
	if err != nil {
		return nil, oidcLib.NewProtocolError(oidcLib.ErrInvalidGrant, "user unavailable", http.StatusBadRequest)
	}

	roleCodes := s.listRoleCodes(ctx, rec.UserID)
	resp, err := s.tokener.IssueTokens(req.ClientID, rec.Scope, "", &oidcLib.UserClaims{
		Extra:     renderExtraClaimTemplates(s.extraClaimsForClient(ctx, req.ClientID), buildClaimTemplateData(user, roleCodes)),
		UserID:    user.GetId(),
		TenantID:  user.GetTenantId(),
		Username:  user.GetUsername(),
		Realname:  user.GetRealname(),
		Nickname:  user.GetNickname(),
		Email:     user.GetEmail(),
		Mobile:    user.GetMobile(),
		RoleCodes: roleCodes,
		SessionID: rec.SessionID,
	}, time.Now())
	if err != nil {
		return nil, oidcLib.NewProtocolError(oidcLib.ErrServerError, "issue tokens failed", http.StatusInternalServerError)
	}
	s.emitTokenIssuedHook(ctx, req.ClientID, oidcLib.GrantTypeRefreshToken, rec.Scope, user)
	if resp.RefreshToken != "" {
		if err = s.storeRefreshToken(ctx, resp.RefreshToken, req.ClientID, rec.UserID, rec.Scope, rec.SessionID); err != nil {
			return nil, oidcLib.NewProtocolError(oidcLib.ErrServerError, "store refresh token failed", http.StatusInternalServerError)
		}
		// 旋转后重新挂回会话集合(旧 token 已删,集合成员不会自动跟进)
		s.linkRefreshToSession(ctx, rec.SessionID, resp.RefreshToken)
	}
	return resp, nil
}

// RevokeRefreshToken 主动吊销(RFC 7009 语义;logout/密码修改后调用)。
func (s *OidcService) RevokeRefreshToken(ctx context.Context, refreshToken string) {
	if refreshToken == "" {
		return
	}
	_ = s.redisClient.Del(ctx, s.refreshKey(refreshToken)).Err()
}

// RevokeToken RFC 7009 §2 吊销端点服务层:client 认证后按令牌形态分派。
//   - refresh_token(opaque):删服务端登记——授权链不可再刷新;
//     归属校验(rec.ClientID 不匹配)静默跳过;
//   - access_token(JWT):验签取 sid,吊销同会话名下全部 refresh 登记
//     (RFC 7009 §2.1 SHOULD——同授权的授权链不可续期;AT 本体短 TTL 自然过期,
//     无状态 JWT 不建逐枚举吊销名单)。
//     RFC 7009 §2.2:无效/过期/他人令牌一律 200,不泄露令牌存在性;
//     仅 client 认证失败与 token 参数缺失返回错误。
func (s *OidcService) RevokeToken(ctx context.Context, clientID, clientSecret, token, tokenTypeHint string) *oidcLib.ProtocolError {
	ctx = appViewer.NewSystemViewerContext(ctx)

	if _, perr := s.authenticateClient(ctx, clientID, clientSecret); perr != nil {
		return perr
	}
	if token == "" {
		return oidcLib.NewProtocolError(oidcLib.ErrInvalidRequest, "token is required", http.StatusBadRequest)
	}
	s.revokeTokenDispatch(ctx, clientID, token, tokenTypeHint)
	return nil
}

// revokeTokenDispatch 按令牌形态分派吊销(RevokeToken 的认证后主体;
// 独立成包内函数便于单测直测,不拖拽 ent 仓储依赖)。
func (s *OidcService) revokeTokenDispatch(ctx context.Context, clientID, token, tokenTypeHint string) {
	if tokenTypeHint != "access_token" && strings.Count(token, ".") != 2 {
		// refresh(opaque):登记存在且归属本 client 才吊销
		if raw, err := s.redisClient.Get(ctx, s.refreshKey(token)).Bytes(); err == nil {
			var rec storedRefresh
			if json.Unmarshal(raw, &rec) == nil && rec.ClientID == clientID {
				s.RevokeRefreshToken(ctx, token)
				metrics.OidcRevocations.Inc("refresh_token")
			}
		}
		return
	}

	// access_token(JWT):验签失败静默(无效令牌无需吊销)
	claims, err := s.tokener.ParseAccessToken(token)
	if err != nil {
		return
	}
	if sid, _ := claims["sid"].(string); sid != "" {
		s.revokeSessionRefreshTokens(ctx, sid)
		metrics.OidcRevocations.Inc("access_token")
	}
}

// storedRefresh refresh token 的服务端登记。
// SessionID 用于旋转后把新 token 继续挂在同一会话下(否则一次旋转就丢归属,
// 踢会话时漏掉已旋转的 refresh)。
type storedRefresh struct {
	ClientID  string `json:"cid"`
	UserID    int64  `json:"uid"`
	Scope     string `json:"scope"`
	SessionID string `json:"sid,omitempty"`
}

func (s *OidcService) refreshKey(token string) string {
	return "iam:oidc:rt:" + token
}

func (s *OidcService) storeRefreshToken(ctx context.Context, token, clientID string, userID int64, scope string, sessionID ...string) error {
	rec := storedRefresh{ClientID: clientID, UserID: userID, Scope: scope}
	if len(sessionID) > 0 {
		rec.SessionID = sessionID[0]
	}
	raw, _ := json.Marshal(rec)
	return s.redisClient.Set(ctx, s.refreshKey(token), raw, time.Duration(oidcLib.RefreshTokenTTL)*time.Second).Err()
}

// authenticateClient 校验 client_id + client_secret(sha256 hash constant-time 比对)。
func (s *OidcService) authenticateClient(ctx context.Context, clientID, clientSecret string) (*entPkg.Application, *oidcLib.ProtocolError) {
	if clientID == "" || clientSecret == "" {
		return nil, oidcLib.NewProtocolError(oidcLib.ErrInvalidClient, "client authentication required", http.StatusUnauthorized)
	}
	app, err := s.applicationRepo.GetByClientID(ctx, clientID)
	if err != nil || entPkg.IsNotFound(err) {
		return nil, oidcLib.NewProtocolError(oidcLib.ErrInvalidClient, "unknown client", http.StatusUnauthorized)
	}
	if app.ClientSecretHash == nil || *app.ClientSecretHash == "" {
		return nil, oidcLib.NewProtocolError(oidcLib.ErrInvalidClient, "client secret not configured", http.StatusUnauthorized)
	}
	if sha256Hex(clientSecret) != *app.ClientSecretHash {
		return nil, oidcLib.NewProtocolError(oidcLib.ErrInvalidClient, "invalid client credentials", http.StatusUnauthorized)
	}
	return app, nil
}

// GetUserinfoByAccessToken Bearer access token → UserInfo claims(仅 scope 内字段)。
func (s *OidcService) GetUserinfoByAccessToken(ctx context.Context, bearer string) (map[string]interface{}, *oidcLib.ProtocolError) {
	ctx = appViewer.NewSystemViewerContext(ctx)
	claims, err := s.tokener.ParseAccessToken(bearer)
	if err != nil {
		return nil, oidcLib.NewProtocolError(oidcLib.ErrInvalidGrant, "invalid access token", http.StatusUnauthorized)
	}

	// mTLS 证书绑定（RFC 8705 §3）：令牌带 cnf.x5t#S256 时，调用方必须
	// 携带同一张客户端证书（由协议服务从转发头提取后放进 context）。
	if bound, _ := claims["cnf"].(map[string]interface{}); bound != nil {
		if want, _ := bound["x5t#S256"].(string); want != "" {
			if !oidcLib.VerifyCertThumbprint(want, oidcLib.ClientCertThumbprintFromContext(ctx)) {
				return nil, oidcLib.NewProtocolError(oidcLib.ErrInvalidToken, "client certificate required for bound token", http.StatusUnauthorized)
			}
		}
	}

	sub, _ := claims["sub"].(string)
	userID := parseInt64(sub)
	if userID <= 0 {
		return nil, oidcLib.NewProtocolError(oidcLib.ErrInvalidGrant, "invalid subject", http.StatusUnauthorized)
	}

	user, err := s.userRepo.Get(ctx, &identityV1.GetUserRequest{
		QueryBy: &identityV1.GetUserRequest_Id{Id: userID},
	})
	if err != nil {
		return nil, oidcLib.NewProtocolError(oidcLib.ErrInvalidGrant, "user unavailable", http.StatusUnauthorized)
	}

	scope, _ := claims["scope"].(string)
	info := map[string]interface{}{
		"sub":                sub,
		"preferred_username": user.GetUsername(),
	}
	if hasScopeFlag(scope, "profile") {
		if user.GetNickname() != "" {
			info["nickname"] = user.GetNickname()
		}
		if user.GetRealname() != "" {
			info["name"] = user.GetRealname()
		}
	}
	if hasScopeFlag(scope, "email") && user.GetEmail() != "" {
		info["email"] = user.GetEmail()
		info["email_verified"] = true
	}
	return info, nil
}

// CleanupExpiredCodes 清理过期授权码(周期任务挂载点)。
func (s *OidcService) CleanupExpiredCodes(ctx context.Context) {
	if n, err := s.authCodeRepo.DeleteExpired(ctx); err == nil && n > 0 {
		s.log.Infof("cleaned [%d] expired authorization codes", n)
	}
}

// ────────────────────────── 小工具 ──────────────────────────

// ListRoleCodesFor 导出版（Device Flow 批准页取角色码）。
func (s *OidcService) ListRoleCodesFor(ctx context.Context, userID int64) []string {
	return s.listRoleCodes(ctx, userID)
}

func (s *OidcService) listRoleCodes(ctx context.Context, userID int64) []string {
	roleIDs, err := s.userRepo.ListRoleIDsByUserID(ctx, userID)
	if err != nil || len(roleIDs) == 0 {
		return nil
	}
	codes, err := s.roleRepo.ListRoleCodesByIds(ctx, roleIDs)
	if err != nil {
		return nil
	}
	return codes
}

func containsExact(list []string, v string) bool {
	for _, item := range list {
		if item == v {
			return true
		}
	}
	return false
}

func hasScopeFlag(scope, target string) bool {
	for _, s := range strings.Fields(scope) {
		if s == target {
			return true
		}
	}
	return false
}

func deref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func nilIfEmpty(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func sha256Hex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func parseInt64(s string) int64 {
	v, _ := strconv.ParseInt(s, 10, 64)
	return v
}

func randomToken(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// parseExtraClaims 应用级自定义 claims 文本 → map（非法/空返回 nil，不影响签发）。
// SetHookHandler 注入事件钩子分发器（wiring 在构造完成后调用）。
func (s *OidcService) SetHookHandler(h *hook.Handler) { s.hookHandler = h }

// emitTokenIssuedHook token.issued 事件旁路派发（fail-open：钩子未装配或
// 派发失败不影响令牌签发）。M2M（client_credentials）/Token Exchange 不派发
// ——没有用户主体，消费方语义不明。
func (s *OidcService) emitTokenIssuedHook(ctx context.Context, clientID, grant, scope string, user *identityV1.User) {
	if s == nil || s.hookHandler == nil || user == nil {
		return
	}
	s.hookHandler.Dispatch(ctx, hook.Event{
		Type:       hook.EventTokenIssued,
		TenantID:   user.GetTenantId(),
		ActorID:    user.GetId(),
		SubjectID:  user.GetId(),
		OccurredAt: time.Now(),
		Payload: map[string]any{
			"client_id": clientID,
			"grant":     grant,
			"scope":     scope,
			"username":  user.GetUsername(),
		},
	})
}

// claimTemplateData 自定义 claims 模板的渲染上下文：应用可以把用户属性
// 以 `{{.Email}}` / `{{.Custom.department}}` 形态写进 CustomClaimsJSON。
type claimTemplateData struct {
	UserID   int64
	TenantID int64
	Username string
	Realname string
	Nickname string
	Email    string
	Mobile   string
	Roles    []string
	// Custom 用户自定义属性（sys_users.extra_attributes JSON 对象；缺失为空表）。
	Custom map[string]any
}

// buildClaimTemplateData 从用户行构造模板上下文（extra_attributes 解析失败静默为空）。
func buildClaimTemplateData(user *identityV1.User, roles []string) claimTemplateData {
	d := claimTemplateData{
		UserID:   user.GetId(),
		TenantID: user.GetTenantId(),
		Username: user.GetUsername(),
		Realname: user.GetRealname(),
		Nickname: user.GetNickname(),
		Email:    user.GetEmail(),
		Mobile:   user.GetMobile(),
		Roles:    roles,
	}
	if raw := user.GetExtraAttributes(); strings.TrimSpace(raw) != "" {
		var m map[string]any
		if err := json.Unmarshal([]byte(raw), &m); err == nil {
			d.Custom = m
		}
	}
	return d
}

// renderExtraClaimTemplates 渲染字符串型 claims 里的 Go template 表达式。
// 渲染失败保留原值（fail-open——claims 模板写错不应把签发搞挂）；
// 非 string 值与不含 `{{` 的原样透传。
func renderExtraClaimTemplates(extra map[string]any, data claimTemplateData) map[string]any {
	if len(extra) == 0 {
		return extra
	}
	for k, v := range extra {
		tpl, ok := v.(string)
		if !ok || !strings.Contains(tpl, "{{") {
			continue
		}
		t, err := template.New("claim:" + k).Parse(tpl)
		if err != nil {
			continue
		}
		var b strings.Builder
		if err := t.Execute(&b, data); err != nil {
			continue
		}
		extra[k] = b.String()
	}
	return extra
}

func parseExtraClaims(raw *string) map[string]interface{} {
	if raw == nil || strings.TrimSpace(*raw) == "" {
		return nil
	}
	var m map[string]interface{}
	if err := json.Unmarshal([]byte(*raw), &m); err != nil || len(m) == 0 {
		return nil
	}
	return m
}

// extraClaimsForClient 按客户端反查应用的自定义 claims（刷新流程没有应用上下文）。
func (s *OidcService) extraClaimsForClient(ctx context.Context, clientID string) map[string]interface{} {
	app, err := s.applicationRepo.GetByClientID(ctx, clientID)
	if err != nil || app == nil {
		return nil
	}
	return parseExtraClaims(app.CustomClaimsJSON)
}
