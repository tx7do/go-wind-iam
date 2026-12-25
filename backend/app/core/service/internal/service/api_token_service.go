package service

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"time"

	"github.com/go-kratos/kratos/v2/log"
	"github.com/tx7do/kratos-bootstrap/bootstrap"
	"github.com/tx7do/go-utils/trans"
	"google.golang.org/protobuf/types/known/emptypb"

	authenticationV1 "go-wind-iam/api/gen/go/authentication/service/v1"
	"go-wind-iam/app/core/service/internal/data"
	appViewer "go-wind-iam/pkg/entgo/viewer"
	"go-wind-iam/pkg/middleware/auth"
)

// apiTokenPrefixOpaque Scoped 管理 API 令牌的明文前缀（Bearer at_xxx）。
const apiTokenPrefixOpaque = "at_"

// ApiTokenService Scoped 管理 API 令牌服务（core 实现；admin BFF 门面转发）。
type ApiTokenService struct {
	authenticationV1.UnimplementedApiTokenServiceServer

	log        *log.Helper
	apiTokenRepo *data.ApiTokenRepo
}

func NewApiTokenService(ctx *bootstrap.Context, apiTokenRepo *data.ApiTokenRepo) *ApiTokenService {
	return &ApiTokenService{
		log:          ctx.NewLoggerHelper("api-token/service/core-service"),
		apiTokenRepo: apiTokenRepo,
	}
}

// operatorTenantID 从鉴权上下文取操作者租户（平台管理员传 0 可跨租户建，
// 默认落 0/平台——令牌是管理面资产）。
func (s *ApiTokenService) operatorTenantID(ctx context.Context) int64 {
	if op, err := auth.FromContext(ctx); err == nil && op != nil {
		if op.GetTenantId() > 0 {
			return op.GetTenantId()
		}
	}
	return 0
}

// resolveTenantID 解析目标租户并强制租户隔离：租户管理员不得越权操作其他租户令牌；
// 平台管理员（operatorTenantID==0）可指定任意租户，未指定落 0。
func (s *ApiTokenService) resolveTenantID(ctx context.Context, requested int64) (int64, error) {
	opTenantID := s.operatorTenantID(ctx)
	if opTenantID > 0 {
		if requested > 0 && requested != opTenantID {
			return 0, authenticationV1.ErrorForbidden("cannot access api tokens of another tenant")
		}
		return opTenantID, nil
	}
	return requested, nil
}

// Create 创建令牌：生成一次性明文（at_ + 32 字节 base64url），库内只存 SHA-256。
func (s *ApiTokenService) Create(ctx context.Context, req *authenticationV1.CreateApiTokenRequest) (*authenticationV1.CreateApiTokenResponse, error) {
	if req == nil || strings.TrimSpace(req.GetName()) == "" {
		return nil, authenticationV1.ErrorBadRequest("name is required")
	}
	tenantID, err := s.resolveTenantID(ctx, req.GetTenantId())
	if err != nil {
		return nil, err
	}

	plaintext, prefix, tokenHash, err := generateApiToken()
	if err != nil {
		s.log.Errorf("generate api token failed: %s", err.Error())
		return nil, authenticationV1.ErrorInternalServerError("generate api token failed")
	}

	var expiresAt *time.Time
	if req.GetExpiresAt() != "" {
		t, perr := time.Parse(time.RFC3339, req.GetExpiresAt())
		if perr != nil {
			return nil, authenticationV1.ErrorBadRequest("expires_at must be RFC3339")
		}
		expiresAt = &t
	}

	id, cerr := s.apiTokenRepo.Create(ctx, tenantID, strings.TrimSpace(req.GetName()), tokenHash, prefix, req.GetScopes(), expiresAt)
	if cerr != nil {
		return nil, cerr
	}

	view := &authenticationV1.ApiToken{
		Id:          id,
		Name:        req.GetName(),
		TokenPrefix: prefix,
		Scopes:      req.GetScopes(),
		Status:      "ENABLED",
		CreatedAt:   time.Now().UTC().Format(time.RFC3339),
	}
	if expiresAt != nil {
		view.ExpiresAt = trans.Ptr(expiresAt.UTC().Format(time.RFC3339))
	}
	return &authenticationV1.CreateApiTokenResponse{
		Data:  view,
		Token: plaintext,
	}, nil
}

// List 列令牌（不含明文/摘要）。
func (s *ApiTokenService) List(ctx context.Context, req *authenticationV1.ListApiTokensRequest) (*authenticationV1.ListApiTokensResponse, error) {
	tenantID, err := s.resolveTenantID(ctx, req.GetTenantId())
	if err != nil {
		return nil, err
	}
	items, err := s.apiTokenRepo.List(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	out := make([]*authenticationV1.ApiToken, 0, len(items))
	for _, it := range items {
		out = append(out, toApiTokenProto(it))
	}
	return &authenticationV1.ListApiTokensResponse{Items: out}, nil
}

// Delete 删除令牌（立即失效）。
func (s *ApiTokenService) Delete(ctx context.Context, req *authenticationV1.DeleteApiTokenRequest) (*emptypb.Empty, error) {
	if req.GetId() == 0 {
		return nil, authenticationV1.ErrorBadRequest("id is required")
	}
	tenantID := s.operatorTenantID(ctx)
	if _, err := s.apiTokenRepo.Delete(ctx, tenantID, req.GetId()); err != nil {
		return nil, err
	}
	return &emptypb.Empty{}, nil
}

// UpdateStatus 启/停令牌。
func (s *ApiTokenService) UpdateStatus(ctx context.Context, req *authenticationV1.UpdateApiTokenStatusRequest) (*emptypb.Empty, error) {
	if req.GetId() == 0 || req.GetStatus() == "" {
		return nil, authenticationV1.ErrorBadRequest("id and status are required")
	}
	tenantID := s.operatorTenantID(ctx)
	if err := s.apiTokenRepo.UpdateStatus(ctx, tenantID, req.GetId(), req.GetStatus()); err != nil {
		return nil, err
	}
	return &emptypb.Empty{}, nil
}

// ValidateApiToken 校验 at_ 令牌（挂 AuthenticationService；TokenChecker 包装层调用）：
// SHA-256 摘要命中 + ENABLED + 未过期。命中后刷新 last_used（best-effort），
// 返回鉴权载体与 scope 集（scope 即机器身份的全部权限）。
func (s *AuthenticationService) ValidateApiToken(ctx context.Context, req *authenticationV1.ValidateApiTokenRequest) (*authenticationV1.ValidateApiTokenResponse, error) {
	if s.apiTokenRepo == nil || req == nil || !strings.HasPrefix(req.GetToken(), apiTokenPrefixOpaque) {
		return &authenticationV1.ValidateApiTokenResponse{Valid: false}, nil
	}
	sum := sha256.Sum256([]byte(req.GetToken()))
	tokenHash := hex.EncodeToString(sum[:])
	view, err := s.apiTokenRepo.GetByHash(ctx, tokenHash)
	if err != nil || view == nil {
		return &authenticationV1.ValidateApiTokenResponse{Valid: false}, nil
	}
	go func(id int64) {
		bg, cancel := context.WithTimeout(appViewer.NewSystemViewerContext(context.Background()), 5*time.Second)
		defer cancel()
		s.apiTokenRepo.UpdateLastUsed(bg, id, time.Now())
	}(view.ID)

	payload := &authenticationV1.UserTokenPayload{
		TenantId: trans.Ptr(view.TenantID),
		UserId:   0, // 机器身份：无用户行，scope 即全部权限
		Username: trans.Ptr("api-token:" + view.Name),
		// 哨兵角色：authz 中间件的 claims.Subjects 取 payload.Roles——机器身份
		// 无用户行无角色，空值会在进引擎前被 missing subject 拒掉；这里的真实
		// 判定在 scope 包装（apiTokenScopeAuthorizer）里完成，角色值不参与。
		Roles: []string{"api-token"},
	}
	return &authenticationV1.ValidateApiTokenResponse{
		Valid:   true,
		Payload: payload,
		Scopes:  view.Scopes,
	}, nil
}

// generateApiToken 生成一次性明文与摘要：at_<32B base64url>；
// prefix 取明文 at_ 后 8 字符（列表辨认用）。
func generateApiToken() (plaintext, prefix, tokenHash string, err error) {
	raw := make([]byte, 32)
	if _, err = rand.Read(raw); err != nil {
		return "", "", "", err
	}
	body := base64.RawURLEncoding.EncodeToString(raw)
	plaintext = apiTokenPrefixOpaque + body
	prefix = body[:8]
	sum := sha256.Sum256([]byte(plaintext))
	tokenHash = hex.EncodeToString(sum[:])
	return plaintext, prefix, tokenHash, nil
}

func toApiTokenProto(v *data.ApiTokenView) *authenticationV1.ApiToken {
	out := &authenticationV1.ApiToken{
		Id:          v.ID,
		Name:        v.Name,
		TokenPrefix: v.Prefix,
		Scopes:      v.Scopes,
		Status:      v.Status,
	}
	if v.ExpiresAt != nil {
		out.ExpiresAt = trans.Ptr(v.ExpiresAt.UTC().Format(time.RFC3339))
	}
	if v.LastUsedAt != nil {
		out.LastUsedAt = trans.Ptr(v.LastUsedAt.UTC().Format(time.RFC3339))
	}
	if v.CreatedAt != nil {
		out.CreatedAt = v.CreatedAt.UTC().Format(time.RFC3339)
	}
	return out
}
