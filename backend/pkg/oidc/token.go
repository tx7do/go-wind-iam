package oidc

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	jwt "github.com/golang-jwt/jwt/v5"
)

// TokenIssuer OIDC 令牌签发器(RS256)。进程内单例,由 protocol_server 装配。
// prevKey/prevKid 为密钥轮换过渡期的上一代密钥(新 kid 签发、新旧双验)。
type TokenIssuer struct {
	key     *rsa.PrivateKey
	kid     string
	issuer  string
	prevKey *rsa.PrivateKey
	prevKid string
}

// NewTokenIssuer 构造签发器。pemData 为 PEM 私钥;kid/issuer 见 Discovery。
func NewTokenIssuer(pemData []byte, kid, issuer string) (*TokenIssuer, error) {
	key, err := ParsePrivateKeyPEM(pemData)
	if err != nil {
		return nil, err
	}
	if kid == "" {
		kid = DefaultKeyID
	}
	return &TokenIssuer{key: key, kid: kid, issuer: issuer}, nil
}

// SetPreviousKey 注入上一代签名密钥（轮换过渡期：主 kid 签发、新旧双验）。
// prevKid 为上一代密钥此前作为主密钥时的 kid；空回落 DefaultKeyID。
func (t *TokenIssuer) SetPreviousKey(pemData []byte, prevKid string) error {
	key, err := ParsePrivateKeyPEM(pemData)
	if err != nil {
		return err
	}
	if prevKid == "" {
		prevKid = DefaultKeyID
	}
	t.prevKey, t.prevKid = key, prevKid
	return nil
}

// PublicKey 返回主公钥(JWKS 构建/测试校验用)。
func (t *TokenIssuer) PublicKey() *rsa.PublicKey { return &t.key.PublicKey }

// KeyID 返回签名密钥 ID。
func (t *TokenIssuer) KeyID() string { return t.kid }

// PublicKeyFor 按kid 取验证公钥；空/未知 kid 回落主公钥。
func (t *TokenIssuer) PublicKeyFor(kid string) *rsa.PublicKey {
	if t.prevKey != nil && kid == t.prevKid {
		return &t.prevKey.PublicKey
	}
	return &t.key.PublicKey
}

// AllKeys 轮换期全部公钥（JWKS 输出：主 + 上一代直至过渡期结束）。
func (t *TokenIssuer) AllKeys() []*rsa.PublicKey {
	if t.prevKey == nil {
		return []*rsa.PublicKey{&t.key.PublicKey}
	}
	return []*rsa.PublicKey{&t.key.PublicKey, &t.prevKey.PublicKey}
}

// AllKids 与 AllKeys 一一对应的 kid 清单。
func (t *TokenIssuer) AllKids() []string {
	if t.prevKey == nil {
		return []string{t.kid}
	}
	return []string{t.kid, t.prevKid}
}

// UserClaims 令牌中的主体信息(service 层从 user 行填充)。
type UserClaims struct {
	UserID   int64
	TenantID int64
	// Username 登录名 → preferred_username/sub 关联展示。
	Username string
	// Realname/Nickname/Email/Mobile 按 scope 裁剪后进入 id_token/access_token。
	Realname string
	Nickname string
	Email    string
	Mobile   string
	// RoleCodes 角色 claim(资源端免回查,Auth0 permission-claim 范式)。
	RoleCodes []string
	// Extra 应用级自定义 claims（集成调试器/claims 映射配置注入；键不得
	// 覆盖保留键——iss/sub/aud/exp/iat/scope 等，合并时跳过保留键）。
	Extra map[string]interface{}
	// SessionID OIDC 会话 ID（RFC 7009 吊销端点用：access_token 凭 sid
	// 反查会话名下的 refresh 登记一并吊销）。仅进 access_token，不进 id_token。
	SessionID string
}

// TokenResponse RFC 6749 §5.1 令牌响应 + OIDC id_token。
type TokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"` // Bearer
	ExpiresIn    int64  `json:"expires_in"` // 秒
	RefreshToken string `json:"refresh_token,omitempty"`
	IDToken      string `json:"id_token,omitempty"`
	Scope        string `json:"scope"`
}

// IssueTokens 为已授权用户签发令牌集。
//   - grant:客户端 ID 与回调(RFC 6749 aud 绑定);
//   - scope:本次授权的 scope(已白名单校验);
//   - nonce:授权请求透传(OIDC Core §3.1.2.1),进 id_token 抵御重放。
func (t *TokenIssuer) IssueTokens(
	clientID, scope, nonce string,
	claims *UserClaims,
	now time.Time,
) (*TokenResponse, error) {
	if t == nil || t.key == nil {
		return nil, errors.New("oidc: token issuer not initialized")
	}
	if claims == nil {
		return nil, errors.New("oidc: nil user claims")
	}

	idToken, err := t.signIDToken(clientID, scope, nonce, claims, now)
	if err != nil {
		return nil, err
	}
	accessToken, err := t.signAccessToken(clientID, scope, claims, now)
	if err != nil {
		return nil, err
	}

	return &TokenResponse{
		AccessToken:  accessToken,
		TokenType:    "Bearer",
		ExpiresIn:    AccessTokenTTL,
		RefreshToken: generateOpaqueToken(),
		IDToken:      idToken,
		Scope:        scope,
	}, nil
}

// signIDToken 签发 id_token(OIDC Core §2 必需 claims + scope 决定的 profile/email claims)。
// sub = 用户 ID 十进制(OIDC 要求 sub 稳定且不超过 255 字符;Casdoor 同款)。
func (t *TokenIssuer) signIDToken(clientID, scope, nonce string, c *UserClaims, now time.Time) (string, error) {
	claims := jwt.MapClaims{
		"iss": t.issuer,
		"sub": fmt.Sprintf("%d", c.UserID),
		"aud": []string{clientID},
		"exp": now.Add(IDTokenTTL * time.Second).Unix(),
		"iat": now.Unix(),
		// auth_time:本实现登录即授权,取签发时刻(RP 可据此判定会话新鲜度)。
		"auth_time":          now.Unix(),
		"preferred_username": c.Username,
		"tenant_id":          c.TenantID,
		"roles":              c.RoleCodes,
	}
	if nonce != "" {
		claims["nonce"] = nonce
	}
	mergeExtraClaims(claims, c.Extra)
	if hasScope(scope, ScopeProfile) {
		if c.Nickname != "" {
			claims["nickname"] = c.Nickname
		}
		if c.Realname != "" {
			claims["name"] = c.Realname
		}
	}
	if hasScope(scope, ScopeEmail) && c.Email != "" {
		claims["email"] = c.Email
		claims["email_verified"] = true // 社区版:邮箱经验证码绑定后视为已验证
	}

	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["kid"] = t.kid
	signed, err := token.SignedString(t.key)
	if err != nil {
		return "", fmt.Errorf("oidc: sign id_token: %w", err)
	}
	return signed, nil
}

// signAccessToken 签发 access_token(JWT 化,资源端 JWKS 自验免回查——结构文档
// 既定决策;sub 与 id_token 一致,附 tenant/roles 供资源端粗粒度判定)。
func (t *TokenIssuer) signAccessToken(clientID, scope string, c *UserClaims, now time.Time) (string, error) {
	claims := jwt.MapClaims{
		"iss":       t.issuer,
		"sub":       fmt.Sprintf("%d", c.UserID),
		"aud":       []string{clientID},
		"exp":       now.Add(AccessTokenTTL * time.Second).Unix(),
		"iat":       now.Unix(),
		"scope":     scope,
		"typ":       "access_token", // 与 id_token 区分(userinfo 只认 typ=access_token)
		"tenant_id": c.TenantID,
		"roles":     c.RoleCodes,
	}
	if c.SessionID != "" {
		claims["sid"] = c.SessionID // RFC 7009 吊销句柄（OP 内部语义，展示面不使用）
	}
	mergeExtraClaims(claims, c.Extra)
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["kid"] = t.kid
	signed, err := token.SignedString(t.key)
	if err != nil {
		return "", fmt.Errorf("oidc: sign access_token: %w", err)
	}
	return signed, nil
}

// mergeExtraClaims 合并应用级自定义 claims；保留键（协议语义）不覆盖。
func mergeExtraClaims(dst jwt.MapClaims, extra map[string]interface{}) {
	if len(extra) == 0 {
		return
	}
	reserved := map[string]bool{
		"iss": true, "sub": true, "aud": true, "exp": true, "iat": true,
		"nbf": true, "jti": true, "scope": true, "typ": true, "nonce": true,
		"auth_time": true, "tenant_id": true, "roles": true, "sid": true,
		"preferred_username": true, "client_credentials": true, "events": true,
	}
	for k, v := range extra {
		if !reserved[k] {
			dst[k] = v
		}
	}
}

// IssueClientCredentialsToken 签发 M2M(client_credentials, RFC 6749 §4.4)
// 访问令牌：sub=client_id(机器身份,无用户语义),不签 id_token、不发
// refresh_token、userinfo 不适用。scope 已由服务层按应用白名单收窄。
func (t *TokenIssuer) IssueClientCredentialsToken(
	clientID string,
	tenantID int64,
	scope string,
	now time.Time,
) (*TokenResponse, error) {
	if t == nil || t.key == nil {
		return nil, errors.New("oidc: token issuer not initialized")
	}
	claims := jwt.MapClaims{
		"iss":                t.issuer,
		"sub":                clientID,
		"aud":                []string{clientID},
		"exp":                now.Add(AccessTokenTTL * time.Second).Unix(),
		"iat":                now.Unix(),
		"scope":              scope,
		"typ":                "access_token",
		"tenant_id":          tenantID,
		"client_credentials": true, // 资源端识别机器身份(无 roles/user claims)
	}
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["kid"] = t.kid
	signed, err := token.SignedString(t.key)
	if err != nil {
		return nil, err
	}
	return &TokenResponse{
		AccessToken: signed,
		TokenType:   "Bearer",
		ExpiresIn:   AccessTokenTTL,
		Scope:       scope,
	}, nil
}

// SignLogoutToken 签发 back-channel logout_token(OIDC Back-Channel Logout 1.0):
// claims 必含 events 标记与 sub/aud;logout_token 不得包含 nonce(规范要求)。
func (t *TokenIssuer) SignLogoutToken(clientID string, userID int64, now time.Time) (string, error) {
	claims := jwt.MapClaims{
		"iss": t.issuer,
		"sub": fmt.Sprintf("%d", userID),
		"aud": []string{clientID},
		"iat": now.Unix(),
		"exp": now.Add(2 * time.Minute).Unix(),
		"events": map[string]interface{}{
			"http://schemas.openid.net/event/backchannel-logout": struct{}{},
		},
	}
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["kid"] = t.kid
	signed, err := token.SignedString(t.key)
	if err != nil {
		return "", fmt.Errorf("oidc: sign logout_token: %w", err)
	}
	return signed, nil
}

// ParseAccessToken 校验并解析本签发器签发的 access_token(UserInfo 端点用)。
// 非 access_token 类型的 JWT(如 id_token 被误当 Bearer)一律拒绝。
func (t *TokenIssuer) ParseAccessToken(tokenString string) (jwt.MapClaims, error) {
	token, err := jwt.Parse(tokenString, func(tk *jwt.Token) (interface{}, error) {
		if _, ok := tk.Method.(*jwt.SigningMethodRSA); !ok {
			return nil, fmt.Errorf("oidc: unexpected signing method %v", tk.Header["alg"])
		}
		// 按 kid 选钥（轮换过渡期旧 kid 的存量令牌在过期前仍可验证）
		kid, _ := tk.Header["kid"].(string)
		return t.PublicKeyFor(kid), nil
	})
	if err != nil || !token.Valid {
		return nil, errors.New("oidc: invalid access token")
	}
	claims, ok := token.Claims.(jwt.MapClaims)
	if !ok {
		return nil, errors.New("oidc: invalid access token claims")
	}
	if typ, _ := claims["typ"].(string); typ != "access_token" {
		return nil, errors.New("oidc: wrong token type for userinfo")
	}
	return claims, nil
}

// hasScope 判断 scope 串是否包含指定项。
func hasScope(scope, target string) bool {
	for _, s := range splitOnSpace(scope) {
		if s == target {
			return true
		}
	}
	return false
}

// generateOpaqueToken 生成 256-bit 随机 opaque 串(refresh token 不做 JWT——
// 旋转与吊销在服务端判定,泄露面与自验价值不匹配)。
func generateOpaqueToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		// crypto/rand 失败属系统级异常,宁可失败不可产出可预测令牌
		panic("oidc: crypto/rand read failed: " + err.Error())
	}
	return base64.RawURLEncoding.EncodeToString(b)
}
