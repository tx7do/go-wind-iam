package service

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"strings"

	"github.com/go-kratos/kratos/v2/log"
	"google.golang.org/protobuf/types/known/emptypb"

	paginationV1 "github.com/tx7do/go-crud/api/gen/go/pagination/v1"
	"github.com/tx7do/go-utils/trans"
	"github.com/tx7do/kratos-bootstrap/bootstrap"

	applicationV1 "go-wind-iam/api/gen/go/application/service/v1"

	"go-wind-iam/app/core/service/internal/data"
	"go-wind-iam/pkg/middleware/auth"
)

// ApplicationService 接入应用(OIDC client 注册表)管理服务。
// 闸门在 admin BFF 边缘(requirePlatformAdmin);core 侧内网信任模型。
type ApplicationService struct {
	applicationV1.UnimplementedApplicationServiceServer

	log  *log.Helper
	repo *data.ApplicationRepo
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
