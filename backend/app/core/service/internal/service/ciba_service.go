package service

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"time"

	identityV1 "go-wind-iam/api/gen/go/identity/service/v1"
	appViewer "go-wind-iam/pkg/entgo/viewer"
	oidcLib "go-wind-iam/pkg/oidc"
)

// ═══════════════ CIBA 后通道授权（OpenID CIBA Core 1.0） ═══════════════
//
// 客户端（无浏览器参与）POST /oauth2/v2/bc-authorize（client 认证 + login_hint +
// scope），服务端解析 login_hint 定位用户后发放 auth_req_id；用户在其已登录
// 会话中打开确认页 /oauth2/v2/ciba?auth_req_id= 批准/拒绝；客户端随后以
// grant_type=urn:openid:params:grant-type:ciba 轮询 token 端点直至签发。
//
// 存储：Redis iam:oidc:ciba:<auth_req_id> = cibaRecord(JSON)，TTL 300s。
// 令牌投递模式仅支持 poll（ping/push 需客户端回调端点，社区版不纳入）。

type cibaRecord struct {
	ClientID       string    `json:"client_id"`
	Scope          string    `json:"scope"`
	LoginHint      string    `json:"login_hint"`
	BindingMessage string    `json:"binding_message,omitempty"`
	Status         string    `json:"status"` // pending / approved / denied
	UserID         int64     `json:"user_id"`
	TenantID       int64     `json:"tenant_id"`
	RoleCodes      []string  `json:"role_codes"`
	CreatedAt      time.Time `json:"created_at"`
	Interval       int       `json:"interval"`
	LastPollAt     time.Time `json:"last_poll_at"`
}

const (
	cibaStatusPending  = "pending"
	cibaStatusApproved = "approved"
	cibaStatusDenied   = "denied"
	cibaTTL            = 300 * time.Second
	cibaInterval       = 5 // 秒（推荐轮询间隔，同 device flow）
)

func cibaKey(authReqID string) string { return "iam:oidc:ciba:" + authReqID }

// cibaGrantMarker 应用 grant_types 白名单里的短名标记(管理台候选/存库同短名;
// token 端点的完整 URN 见 oidcLib.GrantTypeCiba,与 cas/device_code 标记策略一致)。
const cibaGrantMarker = "ciba"

// CibaStart bc-authorize 成功响应（CIBA Core §7.3.1）。
type CibaStart struct {
	AuthReqID string `json:"auth_req_id"`
	ExpiresIn int    `json:"expires_in"`
	Interval  int    `json:"interval,omitempty"`
}

// StartCiba CIBA Core §7.3：client 认证 → login_hint 解析用户 → scope 白名单
// 收窄 → 发 auth_req_id。返回的 auth_req_id 是客户端轮询与确认页共用的请求 ID。
func (s *OidcService) StartCiba(
	ctx context.Context,
	clientID, clientSecret string,
	form url.Values,
) (*CibaStart, *oidcLib.ProtocolError) {
	if clientID == "" {
		clientID = form.Get("client_id")
	}
	if clientID == "" {
		return nil, oidcLib.NewProtocolError(oidcLib.ErrInvalidRequest, "client_id is required", 400)
	}
	app, ok := s.authorizeClientApp(ctx, clientID, clientSecret)
	if !ok {
		return nil, oidcLib.NewProtocolError(oidcLib.ErrInvalidClient, "client authentication failed", 401)
	}

	// 应用 grant 白名单：非空且不含 ciba 时拒绝（CIBA Core §7.3.3 unauthorized_client）。
	if len(app.GrantTypes) > 0 && !containsString(app.GrantTypes, cibaGrantMarker) {
		return nil, oidcLib.NewProtocolError(oidcLib.ErrUnauthorizedClient, "client is not authorized for ciba grant", 403)
	}

	// login_hint 定位用户（CIBA Core §7.3.1）：
	// 邮箱形态→email 查询；手机号形态→mobile 查询；其余→username 查询。
	// 解析不到/账号非 NORMAL 统一报 unknown_user_id（防账号枚举）。
	loginHint := strings.TrimSpace(form.Get("login_hint"))
	if loginHint == "" {
		return nil, oidcLib.NewProtocolError(oidcLib.ErrInvalidRequest, "login_hint is required", 400)
	}
	user := s.resolveCibaUser(ctx, loginHint)
	if user == nil || user.GetStatus() != identityV1.User_NORMAL {
		return nil, oidcLib.NewProtocolError(oidcLib.ErrUnknownUserID, "cannot resolve login_hint to a valid user", 400)
	}

	// scope 按应用白名单收窄（与 device flow 同语义）；CIBA 强制 openid。
	scope := form.Get("scope")
	allowed := make(map[string]bool, len(app.Scopes))
	for _, sc := range app.Scopes {
		allowed[sc] = true
	}
	var granted []string
	for _, sc := range strings.Fields(scope) {
		if allowed[sc] {
			granted = append(granted, sc)
		}
	}
	finalScope := strings.Join(granted, " ")
	if !containsString(granted, oidcLib.ScopeOpenID) {
		return nil, oidcLib.NewProtocolError(oidcLib.ErrInvalidRequest, "scope must include openid", 400)
	}

	authReqID, err := randomToken(32)
	if err != nil {
		return nil, oidcLib.NewProtocolError(oidcLib.ErrServerError, "generate auth_req_id failed", 500)
	}
	rec := cibaRecord{
		ClientID:       clientID,
		Scope:          finalScope,
		LoginHint:      loginHint,
		BindingMessage: strings.TrimSpace(form.Get("binding_message")),
		Status:         cibaStatusPending,
		UserID:         user.GetId(),
		CreatedAt:      time.Now(),
		Interval:       cibaInterval,
	}
	if err := s.redisClient.Set(ctx, cibaKey(authReqID), oidcLib.MustJSON(rec), cibaTTL).Err(); err != nil {
		return nil, oidcLib.NewProtocolError(oidcLib.ErrServerError, "store ciba request failed", 500)
	}
	return &CibaStart{
		AuthReqID: authReqID,
		ExpiresIn: int(cibaTTL.Seconds()),
		Interval:  cibaInterval,
	}, nil
}

// resolveCibaUser 按 login_hint 形态分派用户查询（邮箱/手机号/登录名）。
// bc-authorize 是匿名协议入口，仓储访问走系统 viewer（与 VerifyLoginForm
// 同款信任模型——租户隐私拦截器对无 ViewerContext 的查询 fail-closed）。
func (s *OidcService) resolveCibaUser(ctx context.Context, loginHint string) *identityV1.User {
	ctx = appViewer.NewSystemViewerContext(ctx)
	var req *identityV1.GetUserRequest
	switch {
	case emailLikeRe.MatchString(loginHint):
		req = &identityV1.GetUserRequest{
			QueryBy: &identityV1.GetUserRequest_Email{Email: strings.ToLower(loginHint)},
		}
	case mobileLikeRe.MatchString(loginHint):
		mobile := strings.ReplaceAll(strings.ReplaceAll(loginHint, " ", ""), "-", "")
		req = &identityV1.GetUserRequest{
			QueryBy: &identityV1.GetUserRequest_Mobile{Mobile: mobile},
		}
	default:
		req = &identityV1.GetUserRequest{
			QueryBy: &identityV1.GetUserRequest_Username{Username: loginHint},
		}
	}
	user, err := s.userRepo.Get(ctx, req)
	if err != nil {
		return nil
	}
	return user
}

// PollCiba CIBA Core §7.3.1 token 端点轮询：pending → authorization_pending、
// 轮询过快 → slow_down、denied → access_denied、过期 → expired_token、
// approved → 签发令牌并消费记录（一次性，防重放）。
func (s *OidcService) PollCiba(ctx context.Context, authReqID string) (*oidcLib.TokenResponse, *oidcLib.ProtocolError) {
	if authReqID == "" {
		return nil, oidcLib.NewProtocolError(oidcLib.ErrInvalidRequest, "auth_req_id is required", 400)
	}
	raw, err := s.redisClient.Get(ctx, cibaKey(authReqID)).Result()
	if err != nil {
		return nil, oidcLib.NewProtocolError(oidcLib.ErrExpiredToken, "auth_req_id expired", 400)
	}
	var rec cibaRecord
	if err := oidcLib.MustUnmarshalJSON([]byte(raw), &rec); err != nil {
		return nil, oidcLib.NewProtocolError(oidcLib.ErrExpiredToken, "corrupt ciba record", 400)
	}

	// 轮询节流：间隔过短报 slow_down（同 device flow 语义）
	if rec.LastPollAt.Add(time.Duration(rec.Interval-1) * time.Second).After(time.Now()) {
		return nil, oidcLib.NewProtocolError(oidcLib.ErrSlowDown, "slow down", 400)
	}
	remainingTTL := time.Until(rec.CreatedAt.Add(cibaTTL))
	if remainingTTL <= 0 {
		s.redisClient.Del(ctx, cibaKey(authReqID))
		return nil, oidcLib.NewProtocolError(oidcLib.ErrExpiredToken, "auth_req_id expired", 400)
	}

	switch rec.Status {
	case cibaStatusDenied:
		s.redisClient.Del(ctx, cibaKey(authReqID))
		return nil, oidcLib.NewProtocolError(oidcLib.ErrAccessDenied, "user denied the request", 403)
	case cibaStatusPending:
		rec.LastPollAt = time.Now()
		_ = s.redisClient.Set(ctx, cibaKey(authReqID), oidcLib.MustJSON(rec), remainingTTL).Err()
		return nil, oidcLib.NewProtocolError(oidcLib.ErrAuthorizationPending, "authorization pending", 400)
	case cibaStatusApproved:
		// 继续签发令牌
	default:
		s.redisClient.Del(ctx, cibaKey(authReqID))
		return nil, oidcLib.NewProtocolError(oidcLib.ErrExpiredToken, "invalid ciba record status", 400)
	}

	// approved：签发令牌并消费记录（claims 形态与 device flow 一致）
	claims := map[string]interface{}{
		"sub":       fmt.Sprintf("%d", rec.UserID),
		"tenant_id": rec.TenantID,
		"scope":     rec.Scope,
		"roles":     rec.RoleCodes,
		"aud":       []string{rec.ClientID},
	}
	resp, err := s.tokener.ExchangeAccessToken(claims, &oidcLib.TokenExchangeRequest{
		Audience: rec.ClientID,
		Scope:    rec.Scope,
	}, time.Now())
	if err != nil {
		return nil, oidcLib.NewProtocolError(oidcLib.ErrServerError, "issue token failed", 500)
	}
	s.redisClient.Del(ctx, cibaKey(authReqID))

	return &oidcLib.TokenResponse{
		AccessToken: resp.AccessToken,
		TokenType:   resp.TokenType,
		ExpiresIn:   resp.ExpiresIn,
		Scope:       resp.Scope,
	}, nil
}

// ApproveCiba 用户在确认页点「同意」：绑定会话身份。安全关键——仅
// login_hint 指向的本人可批准（他人/管理员会话一律拒绝）。
func (s *OidcService) ApproveCiba(ctx context.Context, authReqID string, userID, tenantID int64, roleCodes []string) error {
	rec, perr := s.loadCibaRecord(ctx, authReqID)
	if perr != nil {
		return perr
	}
	if rec.UserID != userID {
		return fmt.Errorf("ciba request is not addressed to this user")
	}
	if rec.Status != cibaStatusPending {
		return fmt.Errorf("ciba request already processed")
	}
	rec.Status = cibaStatusApproved
	rec.TenantID = tenantID
	rec.RoleCodes = roleCodes
	return s.saveCibaRecord(ctx, authReqID, rec)
}

// DenyCiba 用户在确认页点「拒绝」（同样仅本人可操作）。
func (s *OidcService) DenyCiba(ctx context.Context, authReqID string, userID int64) error {
	rec, perr := s.loadCibaRecord(ctx, authReqID)
	if perr != nil {
		return perr
	}
	if rec.UserID != userID {
		return fmt.Errorf("ciba request is not addressed to this user")
	}
	if rec.Status != cibaStatusPending {
		return fmt.Errorf("ciba request already processed")
	}
	rec.Status = cibaStatusDenied
	return s.saveCibaRecord(ctx, authReqID, rec)
}

// CibaApprovalInfo 确认页展示信息：应用名 + scope + binding_message。
// 记录不存在返回 perr；会话用户不是该请求的接收人返回错误（页面据此拒绝渲染）。
func (s *OidcService) CibaApprovalInfo(ctx context.Context, authReqID string, sessionUserID int64) (appName, scope, bindingMessage string, perr *oidcLib.ProtocolError) {
	rec, perr := s.loadCibaRecord(ctx, authReqID)
	if perr != nil {
		return "", "", "", perr
	}
	if rec.UserID != sessionUserID {
		return "", "", "", oidcLib.NewProtocolError(oidcLib.ErrAccessDenied, "ciba request is not addressed to this user", 403)
	}
	app, err := s.applicationRepo.GetByClientID(ctx, rec.ClientID)
	if err == nil && app != nil {
		appName = app.Name
	}
	return appName, rec.Scope, rec.BindingMessage, nil
}

// loadCibaRecord / saveCibaRecord Redis 记录读写（保存保留原 TTL）。
func (s *OidcService) loadCibaRecord(ctx context.Context, authReqID string) (*cibaRecord, *oidcLib.ProtocolError) {
	raw, err := s.redisClient.Get(ctx, cibaKey(authReqID)).Result()
	if err != nil {
		return nil, oidcLib.NewProtocolError(oidcLib.ErrExpiredToken, "auth_req_id not found or expired", 400)
	}
	var rec cibaRecord
	if err := oidcLib.MustUnmarshalJSON([]byte(raw), &rec); err != nil {
		return nil, oidcLib.NewProtocolError(oidcLib.ErrExpiredToken, "corrupt ciba record", 400)
	}
	return &rec, nil
}

func (s *OidcService) saveCibaRecord(ctx context.Context, authReqID string, rec *cibaRecord) error {
	remainingTTL := time.Until(rec.CreatedAt.Add(cibaTTL))
	if remainingTTL <= 0 {
		s.redisClient.Del(ctx, cibaKey(authReqID))
		return fmt.Errorf("auth_req_id expired")
	}
	return s.redisClient.Set(ctx, cibaKey(authReqID), oidcLib.MustJSON(rec), remainingTTL).Err()
}
