package service

import (
	"context"

	"github.com/go-kratos/kratos/v2/log"
	"github.com/tx7do/kratos-bootstrap/bootstrap"
	"google.golang.org/protobuf/types/known/emptypb"

	adminV1 "go-wind-iam/api/gen/go/admin/service/v1"
	"go-wind-iam/pkg/passwordpolicy"
)

// PasswordPolicySource 密码策略存取函数集（wiring 注入，指向同一份 authenticator.yaml）。
type PasswordPolicySource struct {
	Load func() (passwordpolicy.Policy, error)
	Save func(passwordpolicy.Policy) error
}

// PasswordPolicyService 密码策略管理 BFF（平台管理员）。
type PasswordPolicyService struct {
	log    *log.Helper
	source *PasswordPolicySource
}

func NewPasswordPolicyService(ctx *bootstrap.Context, source *PasswordPolicySource) *PasswordPolicyService {
	return &PasswordPolicyService{
		log:    ctx.NewLoggerHelper("password-policy/service/admin-service"),
		source: source,
	}
}

func passwordPolicyToProto(p passwordpolicy.Policy) *adminV1.PasswordPolicy {
	return &adminV1.PasswordPolicy{
		MinLength:        int32(p.MinLength),
		RequireUppercase: p.RequireUppercase,
		RequireLowercase: p.RequireLowercase,
		RequireDigit:     p.RequireDigit,
		RequireSpecial:   p.RequireSpecial,
	}
}

func passwordPolicyFromProto(p *adminV1.PasswordPolicy) passwordpolicy.Policy {
	if p == nil {
		return passwordpolicy.Default()
	}
	return passwordpolicy.Policy{
		MinLength:        int(p.GetMinLength()),
		RequireUppercase: p.GetRequireUppercase(),
		RequireLowercase: p.GetRequireLowercase(),
		RequireDigit:     p.GetRequireDigit(),
		RequireSpecial:   p.GetRequireSpecial(),
	}
}

// Get 读取当前密码策略。
func (s *PasswordPolicyService) Get(ctx context.Context, _ *emptypb.Empty) (*adminV1.GetPasswordPolicyResponse, error) {
	if err := requirePlatformAdmin(ctx, s.log, "password policy"); err != nil {
		return nil, err
	}
	out := &adminV1.GetPasswordPolicyResponse{
		Editable: s.source != nil && s.source.Save != nil,
	}
	if s.source != nil && s.source.Load != nil {
		policy, err := s.source.Load()
		if err != nil {
			s.log.Warnf("load password policy failed: %s", err.Error())
			policy = passwordpolicy.Default()
		}
		out.Policy = passwordPolicyToProto(policy)
	}
	return out, nil
}

// Update 更新密码策略（落盘 authenticator.yaml；core 现读现校验，立即生效）。
func (s *PasswordPolicyService) Update(ctx context.Context, req *adminV1.UpdatePasswordPolicyRequest) (*adminV1.GetPasswordPolicyResponse, error) {
	if err := requirePlatformAdmin(ctx, s.log, "password policy"); err != nil {
		return nil, err
	}
	if req == nil || req.GetPolicy() == nil {
		return nil, adminV1.ErrorBadRequest("invalid parameter")
	}
	if s.source == nil || s.source.Save == nil {
		return nil, adminV1.ErrorBadRequest("PASSWORD_POLICY_READONLY: password policy is read-only")
	}
	policy := passwordPolicyFromProto(req.GetPolicy())
	if policy.MinLength < 6 {
		return nil, adminV1.ErrorBadRequest("PASSWORD_POLICY_ERROR: min_length must be >= 6")
	}
	if policy.MinLength > 128 {
		return nil, adminV1.ErrorBadRequest("PASSWORD_POLICY_ERROR: min_length must be <= 128")
	}
	if err := s.source.Save(policy); err != nil {
		s.log.Errorf("save password policy failed: %s", err.Error())
		return nil, adminV1.ErrorBadRequest("PASSWORD_POLICY_ERROR: %s", err.Error())
	}
	return &adminV1.GetPasswordPolicyResponse{
		Policy:   passwordPolicyToProto(policy),
		Editable: true,
	}, nil
}
