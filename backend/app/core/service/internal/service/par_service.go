package service

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"

	oidcLib "go-wind-iam/pkg/oidc"

	"go-wind-iam/app/core/service/internal/data/ent"
)

// ═══════════════ 推送授权请求 RFC 9126（PAR） ═══════════════
//
// 客户端先 POST /oauth2/v2/par（client 认证 + authorize 参数），服务端校验后
// 发放一次性 request_uri；浏览器随后走 GET /authorize?request_uri=... 续走
// 原授权链——授权参数不再暴露在前端 URL 上（合规审计友好，RFC 9126 §1）。
//
// 存储：Redis iam:oidc:par:<token> = 原始 form（URL 编码），TTL 300s。
// request_uri 在 TTL 内可复用（授权页刷新不失效；RFC §2.2 允许 MAY reuse）。

const (
	parTTL           = 300 * time.Second
	parKeyFmt        = "iam:oidc:par:%s"
	parURIPrefix     = "urn:ietf:params:oauth:request_uri:"
	parExpiresInSec  = int(parTTL / time.Second)
)

// authorizeClientApp PAR/CIBA 共用的客户端认证：返回 (app, 认证通过)。
// 认证语义：带 secret 则比对（basic/post 两形态由调用方解好传入）；不带 secret
// 视为 public client 形态——仅当应用本身无 secret hash 时放行。
func (s *OidcService) authorizeClientApp(ctx context.Context, clientID, clientSecret string) (*ent.Application, bool) {
	app, err := s.applicationRepo.GetByClientID(ctx, clientID)
	if err != nil || app == nil {
		return nil, false
	}
	if app.Status != nil && *app.Status != "ON" {
		return nil, false
	}
	storedHash := ""
	if app.ClientSecretHash != nil {
		storedHash = *app.ClientSecretHash
	}
	trimmed := strings.TrimSpace(clientSecret)
	if trimmed == "" {
		// public client：应用必须本来就没有 secret
		return app, storedHash == ""
	}
	return app, subtle.ConstantTimeCompare([]byte(sha256HexSecret(trimmed)), []byte(storedHash)) == 1
}

// authorizeClientOK PAR 的布尔形态包装（存在且认证通过）。
func (s *OidcService) authorizeClientOK(ctx context.Context, clientID, clientSecret string) bool {
	_, ok := s.authorizeClientApp(ctx, clientID, clientSecret)
	return ok
}

// basicClientCredentials 从 Authorization: Basic 头解 client_id/client_secret。
func basicClientCredentials(header string) (clientID, clientSecret string, ok bool) {
	if !strings.HasPrefix(header, "Basic ") {
		return "", "", false
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(header, "Basic "))
	if err != nil {
		return "", "", false
	}
	idx := strings.Index(string(decoded), ":")
	if idx <= 0 {
		return "", "", false
	}
	return string(decoded[:idx]), string(decoded[idx+1:]), true
}

// PushedAuthorize RFC 9126 §2：校验参数 → 存储 → 发 request_uri。
// form 为客户端 POST 的全部授权参数（client_id 在 form 或 basic 里）。
func (s *OidcService) PushedAuthorize(
	ctx context.Context,
	clientID, clientSecret string,
	form url.Values,
) (requestURI string, expiresIn int, perr *oidcLib.ProtocolError) {
	// client_id 可在 form 或 basic 里（RFC 9126 §2.1）
	if clientID == "" {
		clientID = form.Get("client_id")
	}
	if clientID == "" {
		return "", 0, oidcLib.NewProtocolError(oidcLib.ErrInvalidRequest, "client_id is required", 400)
	}
	if !s.authorizeClientOK(ctx, clientID, clientSecret) {
		return "", 0, oidcLib.NewProtocolError(oidcLib.ErrInvalidClient, "client authentication failed", 401)
	}

	// 前置校验授权参数（RFC §2.3 SHOULD：尽早失败，不等到 authorize 阶段）
	req := &AuthorizeRequest{
		ClientID:            clientID,
		RedirectURI:         form.Get("redirect_uri"),
		ResponseType:        form.Get("response_type"),
		Scope:               form.Get("scope"),
		State:               form.Get("state"),
		Nonce:               form.Get("nonce"),
		CodeChallenge:       form.Get("code_challenge"),
		CodeChallengeMethod: form.Get("code_challenge_method"),
	}
	if _, perr := s.ValidateAuthorize(ctx, req); perr != nil {
		return "", 0, perr
	}

	token, err := randomToken(24)
	if err != nil {
		return "", 0, oidcLib.NewProtocolError(oidcLib.ErrServerError, "generate request_uri failed", 500)
	}
	if err := s.redisClient.Set(ctx, fmt.Sprintf(parKeyFmt, token), form.Encode(), parTTL).Err(); err != nil {
		return "", 0, oidcLib.NewProtocolError(oidcLib.ErrServerError, "store request failed", 500)
	}
	return parURIPrefix + token, parExpiresInSec, nil
}

// ConsumePushedAuthorize authorize 端点换出存储的授权参数（TTL 内可复用；
// 过期/不存在返回错误，由调用方映射协议错误）。
func (s *OidcService) ConsumePushedAuthorize(ctx context.Context, requestURI string) (url.Values, error) {
	if !strings.HasPrefix(requestURI, parURIPrefix) {
		return nil, fmt.Errorf("invalid request_uri scheme")
	}
	token := strings.TrimPrefix(requestURI, parURIPrefix)
	raw, err := s.redisClient.Get(ctx, fmt.Sprintf(parKeyFmt, token)).Result()
	if err != nil {
		if err == redis.Nil {
			return nil, fmt.Errorf("request_uri expired")
		}
		return nil, err
	}
	return url.ParseQuery(raw)
}
