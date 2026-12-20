package service

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/go-kratos/kratos/v2/log"
	"google.golang.org/protobuf/types/known/emptypb"

	paginationV1 "github.com/tx7do/go-crud/api/gen/go/pagination/v1"
	"github.com/tx7do/go-utils/trans"
	"github.com/tx7do/kratos-bootstrap/bootstrap"

	applicationV1 "go-wind-iam/api/gen/go/application/service/v1"

	"go-wind-iam/app/core/service/internal/data"
	"go-wind-iam/pkg/middleware/auth"
	"go-wind-iam/pkg/oidc"
)

// ApplicationService 接入应用(OIDC client 注册表)管理服务。
// 闸门在 admin BFF 边缘(requirePlatformAdmin);core 侧内网信任模型。
type ApplicationService struct {
	applicationV1.UnimplementedApplicationServiceServer

	log  *log.Helper
	repo *data.ApplicationRepo
	// oidc OIDC 协议服务（调试器走真实协议链），wiring 构造后注入。
	oidc *OidcService
}

func NewApplicationService(
	ctx *bootstrap.Context,
	repo *data.ApplicationRepo,
) *ApplicationService {
	return &ApplicationService{
		log:  ctx.NewLoggerHelper("application/service/core-service"),
		repo: repo,
	}
}

// SetOidcService 注入 OIDC 协议服务（wiring 构造完成后调用）。
func (s *ApplicationService) SetOidcService(o *OidcService) {
	s.oidc = o
}

func (s *ApplicationService) List(ctx context.Context, req *paginationV1.PagingRequest) (*applicationV1.ListApplicationResponse, error) {
	return s.repo.List(ctx, req)
}

func (s *ApplicationService) Count(ctx context.Context, req *paginationV1.PagingRequest) (*applicationV1.CountApplicationResponse, error) {
	count, err := s.repo.Count(ctx, req)
	if err != nil {
		return nil, err
	}
	return &applicationV1.CountApplicationResponse{Count: int64(count)}, nil
}

func (s *ApplicationService) Get(ctx context.Context, req *applicationV1.GetApplicationRequest) (*applicationV1.Application, error) {
	return s.repo.Get(ctx, req)
}

// Create 注册接入应用:签发 client_id 与 client_secret(明文仅本次响应返回一次,
// 服务端只存 sha256 hash)。
func (s *ApplicationService) Create(ctx context.Context, req *applicationV1.CreateApplicationRequest) (*applicationV1.CreateApplicationResponse, error) {
	if req == nil || req.Data == nil {
		return nil, applicationV1.ErrorBadRequest("invalid parameter")
	}

	clientID, err := deriveClientID(req.Data.GetName())
	if err != nil {
		return nil, applicationV1.ErrorInternalServerError("generate client id failed")
	}
	clientSecret, err := randomSecret()
	if err != nil {
		return nil, applicationV1.ErrorInternalServerError("generate client secret failed")
	}

	dto := req.Data
	dto.ClientId = trans.Ptr(clientID)
	if op, opErr := auth.FromContext(ctx); opErr == nil && op != nil {
		dto.CreatedBy = trans.Ptr(op.GetUserId())
	}

	created, err := s.repo.Create(ctx, dto, sha256HexSecret(clientSecret))
	if err != nil {
		return nil, err
	}
	created.HasClientSecret = trans.Ptr(true)

	return &applicationV1.CreateApplicationResponse{
		Data:         created,
		ClientSecret: clientSecret,
	}, nil
}

func (s *ApplicationService) Update(ctx context.Context, req *applicationV1.UpdateApplicationRequest) (*emptypb.Empty, error) {
	if req == nil || req.Data == nil {
		return nil, applicationV1.ErrorBadRequest("invalid parameter")
	}
	// client_id 是协议身份键,签发后不可改(改了等于换应用)——UpdateX 不触碰。
	if err := s.repo.Update(ctx, req); err != nil {
		return nil, err
	}
	return &emptypb.Empty{}, nil
}

func (s *ApplicationService) Delete(ctx context.Context, req *applicationV1.DeleteApplicationRequest) (*emptypb.Empty, error) {
	if req == nil {
		return nil, applicationV1.ErrorBadRequest("invalid parameter")
	}
	if err := s.repo.Delete(ctx, req); err != nil {
		return nil, err
	}
	return &emptypb.Empty{}, nil
}

// ResetClientSecret 重置客户端密钥:生成新密钥、覆盖 hash,旧密钥立即失效。
func (s *ApplicationService) ResetClientSecret(ctx context.Context, req *applicationV1.ResetClientSecretRequest) (*applicationV1.ResetClientSecretResponse, error) {
	if req == nil || req.GetId() == 0 {
		return nil, applicationV1.ErrorBadRequest("invalid parameter")
	}

	exist, err := s.repo.IsExist(ctx, req.GetId())
	if err != nil {
		return nil, err
	}
	if !exist {
		return nil, applicationV1.ErrorNotFound("application not found")
	}

	clientSecret, err := randomSecret()
	if err != nil {
		return nil, applicationV1.ErrorInternalServerError("generate client secret failed")
	}
	if err = s.repo.UpdateClientSecretHash(ctx, req.GetId(), sha256HexSecret(clientSecret)); err != nil {
		return nil, applicationV1.ErrorInternalServerError("reset client secret failed")
	}

	return &applicationV1.ResetClientSecretResponse{ClientSecret: clientSecret}, nil
}

// deriveClientID 由应用名派生 client_id:小写 slug + "-" + 6 位随机后缀。
// 撞 unique 约束时由 repo 层映射为友好错误(重试即可)。
func deriveClientID(name string) (string, error) {
	var b strings.Builder
	for _, r := range strings.ToLower(name) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == ' ', r == '-', r == '_':
			b.WriteByte('-')
		}
		// 非 ASCII(中文等)丢弃,slug 只留 ascii
		if b.Len() >= 32 {
			break
		}
	}
	slug := strings.Trim(b.String(), "-")
	if slug == "" {
		slug = "app"
	}

	suffix, err := randomSuffix(6)
	if err != nil {
		return "", err
	}
	return slug + "-" + suffix, nil
}

func randomSuffix(n int) (string, error) {
	raw := make([]byte, n)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
	out := make([]byte, n)
	for i, v := range raw {
		out[i] = alphabet[int(v)%len(alphabet)]
	}
	return string(out), nil
}

// randomSecret 生成 32 字节 base64url 客户端密钥(256-bit 熵)。
func randomSecret() (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

func sha256HexSecret(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// ────────────────────────── OIDC 集成调试器 ──────────────────────────

// DebugOidcFlow 服务端模拟一次授权码流程：建码 → 兑令牌 → userinfo → 解 id_token。
// 走与 HTTP 协议端点完全相同的 OidcService 协议函数（含真实客户端密钥校验），
// 用于「接入应用」页让管理员在不写一行代码的情况下验证应用的 OIDC 配置是否正确。
// 密钥明文仅本次请求使用（校验在 ExchangeAuthorizationCode 内部，不落日志）。
func (s *ApplicationService) DebugOidcFlow(ctx context.Context, req *applicationV1.DebugOidcFlowRequest) (*applicationV1.DebugOidcFlowResponse, error) {
	if s.oidc == nil {
		return nil, applicationV1.ErrorInternalServerError("oidc service is not wired")
	}
	if req.GetClientSecret() == "" {
		return nil, applicationV1.ErrorBadRequest("client_secret is required")
	}

	app, err := s.repo.Get(ctx, &applicationV1.GetApplicationRequest{
		QueryBy: &applicationV1.GetApplicationRequest_Id{Id: req.GetId()},
	})
	if err != nil {
		return nil, err
	}

	clientID := app.GetClientId()
	redirectURI := ""
	if len(app.GetRedirectUris()) > 0 {
		redirectURI = app.GetRedirectUris()[0]
	}
	if redirectURI == "" {
		return nil, applicationV1.ErrorBadRequest("application has no registered redirect_uri")
	}
	// 授权类型白名单非空时必须包含 authorization_code
	if len(app.GetGrantTypes()) > 0 && !containsString(app.GetGrantTypes(), oidc.GrantTypeAuthorizationCode) {
		return nil, applicationV1.ErrorBadRequest(
			"application grant types do not include authorization_code: %s",
			strings.Join(app.GetGrantTypes(), ", "))
	}
	scope := strings.TrimSpace(req.GetScope())
	if scope == "" {
		scope = strings.Join(app.GetScopes(), " ")
	}

	resp := &applicationV1.DebugOidcFlowResponse{
		ClientId:    clientID,
		RedirectUri: redirectURI,
		Scope:       scope,
		Steps:       []*applicationV1.DebugFlowStep{},
	}

	// ── Step 1: 建授权码（真实 IssueAuthorizationCode；本服务 PKCE fail-closed，
	// 每个码都必须带 challenge，调试器自己当一次"客户端"生成 verifier/challenge）──
	verifier, challenge, pkceErr := newPKCEPair()
	if pkceErr != nil {
		return nil, applicationV1.ErrorInternalServerError("generate PKCE pair failed")
	}
	operator := int64(0)
	if op, opErr := auth.FromContext(ctx); opErr == nil && op != nil {
		operator = op.UserId
	}
	step := &applicationV1.DebugFlowStep{Step: "issue_code", Ok: true}
	t0 := time.Now()
	code, issueErr := s.oidc.IssueAuthorizationCode(ctx, &AuthorizeRequest{
		ClientID:            clientID,
		RedirectURI:         redirectURI,
		ResponseType:        "code",
		Scope:               scope,
		Nonce:               req.GetNonce(),
		CodeChallenge:       challenge,
		CodeChallengeMethod: "S256",
	}, operator)
	step.LatencyMs = time.Since(t0).Milliseconds()
	if issueErr != nil {
		step.Ok = false
		step.Summary = fmt.Sprintf("issue authorization code failed: %s", issueErr.Error())
		resp.Steps = append(resp.Steps, step)
		return resp, nil
	}
	step.Summary = fmt.Sprintf("authorization code issued for user #%d (single-use, expires in %ds)",
		operator, int(oidc.AuthorizationCodeTTL))
	step.DataJson = marshalDebugJSON(map[string]any{
		"code":                maskToken(code),
		"redirectUri":         redirectURI,
		"scope":               scope,
		"nonce":               req.GetNonce(),
		"userId":              operator,
		"codeChallenge":       challenge,
		"codeChallengeMethod": "S256",
		"codeVerifier":        verifier,
	})
	resp.Steps = append(resp.Steps, step)

	// ── Step 2: 兑令牌（真实 ExchangeAuthorizationCode，含客户端密钥校验）──
	step = &applicationV1.DebugFlowStep{Step: "token", Ok: true}
	t0 = time.Now()
	tokenResp, perr := s.oidc.ExchangeAuthorizationCode(ctx, &TokenRequest{
		GrantType:    oidc.GrantTypeAuthorizationCode,
		Code:         code,
		RedirectURI:  redirectURI,
		ClientID:     clientID,
		ClientSecret: req.GetClientSecret(),
		CodeVerifier: verifier,
	})
	step.LatencyMs = time.Since(t0).Milliseconds()
	if perr != nil {
		step.Ok = false
		step.Summary = fmt.Sprintf("token exchange rejected: %s — %s", perr.Code, perr.Desc)
		step.ErrorCode = perr.Code
		resp.Steps = append(resp.Steps, step)
		return resp, nil
	}
	step.Summary = fmt.Sprintf("tokens issued: %s (expires in %ds), scope=%s",
		tokenResp.TokenType, tokenResp.ExpiresIn, tokenResp.Scope)
	tokenData := map[string]any{
		"tokenType":   tokenResp.TokenType,
		"expiresIn":   tokenResp.ExpiresIn,
		"scope":       tokenResp.Scope,
		"accessToken": maskToken(tokenResp.AccessToken),
	}
	if tokenResp.RefreshToken != "" {
		tokenData["refreshToken"] = maskToken(tokenResp.RefreshToken)
	}
	tokenData["idToken"] = map[string]any{
		"present": tokenResp.IDToken != "",
		"preview": maskToken(tokenResp.IDToken),
	}
	step.DataJson = marshalDebugJSON(tokenData)
	resp.Steps = append(resp.Steps, step)

	// ── Step 3: userinfo（Bearer 访问令牌真实解析）──
	step = &applicationV1.DebugFlowStep{Step: "userinfo", Ok: true}
	t0 = time.Now()
	info, ierr := s.oidc.GetUserinfoByAccessToken(ctx, tokenResp.AccessToken)
	step.LatencyMs = time.Since(t0).Milliseconds()
	if ierr != nil {
		step.Ok = false
		step.Summary = fmt.Sprintf("userinfo rejected: %s — %s", ierr.Code, ierr.Desc)
		step.ErrorCode = ierr.Code
		resp.Steps = append(resp.Steps, step)
		return resp, nil
	}
	step.Summary = fmt.Sprintf("userinfo returned %d claim(s)", len(info))
	step.DataJson = marshalDebugJSON(info)
	resp.Steps = append(resp.Steps, step)

	// ── Step 4: 解 id_token claims（payload 段 base64url 解码展示）──
	step = &applicationV1.DebugFlowStep{Step: "id_token_claims", Ok: true}
	t0 = time.Now()
	claims, cErr := decodeJWTClaims(tokenResp.IDToken)
	step.LatencyMs = time.Since(t0).Milliseconds()
	if cErr != nil {
		step.Ok = false
		step.Summary = fmt.Sprintf("decode id_token failed: %s", cErr.Error())
		resp.Steps = append(resp.Steps, step)
		return resp, nil
	}
	step.Summary = fmt.Sprintf("id_token claims decoded (%d claim(s))", len(claims))
	step.DataJson = marshalDebugJSON(claims)
	resp.Steps = append(resp.Steps, step)

	return resp, nil
}

// newPKCEPair 生成 RFC 7636 S256 对：verifier（43 字符无保留字符集）与
// challenge = BASE64URL(SHA256(verifier))。调试器扮演客户端走完整 PKCE。
func newPKCEPair() (verifier, challenge string, err error) {
	raw := make([]byte, 32)
	if _, err = rand.Read(raw); err != nil {
		return "", "", err
	}
	verifier = base64.RawURLEncoding.EncodeToString(raw) // 43 字符
	sum := sha256.Sum256([]byte(verifier))
	challenge = base64.RawURLEncoding.EncodeToString(sum[:])
	return verifier, challenge, nil
}

func containsString(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}

// marshalDebugJSON 调试数据的稳定序列化（缩进 2 便于前端直接渲染）。
func marshalDebugJSON(v any) string {
	out, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return "{}"
	}
	return string(out)
}

// maskToken 令牌脱敏展示：前 8 位 + … + 后 4 位。
func maskToken(token string) string {
	if token == "" {
		return ""
	}
	if len(token) <= 16 {
		return "******"
	}
	return token[:8] + "…" + token[len(token)-4:]
}

// decodeJWTClaims 解 JWT payload 段（不验签——签发方是本服务，验签由 JWKS 端点对外承担）。
func decodeJWTClaims(token string) (map[string]any, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("not a JWT (got %d segments)", len(parts))
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("decode payload: %w", err)
	}
	var claims map[string]any
	if err := json.Unmarshal(raw, &claims); err != nil {
		return nil, fmt.Errorf("parse claims: %w", err)
	}
	return claims, nil
}
