package service

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/go-kratos/kratos/v2/log"
	"github.com/go-kratos/kratos/v2/transport"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/tx7do/go-utils/trans"
	authenticationV1 "go-wind-iam/api/gen/go/authentication/service/v1"
	identityV1 "go-wind-iam/api/gen/go/identity/service/v1"
	"go-wind-iam/app/core/service/internal/data"
	"go-wind-iam/pkg/constants"
	appViewer "go-wind-iam/pkg/entgo/viewer"
	"go-wind-iam/pkg/federation"
)

// FederationService 身份联邦服务：外部身份源登录 + 账号链接。
//
// 流程：
//  1. Authorize：按身份源 name 生成 state（Redis，10 分钟）并返回 IdP 授权地址；
//  2. Callback：取回并消耗 state，换外部身份，按 (provider, external_id) 找链接；
//     无链接时按邮箱自动匹配平台用户，匹配不到则建号并链接；最后签发平台令牌。
type FederationService struct {
	identityV1.UnimplementedFederationServiceServer

	providerRepo *data.IdentityProviderRepo
	identityRepo *data.UserIdentityRepo
	stateCache   *data.FederationStateCache
	userRepo     data.UserRepo
	roleRepo     *data.RoleRepo

	// authenticationService 复用其签发令牌的入口（含 MFA 闸门与权限解析）
	authenticationService *AuthenticationService

	// federationCfg 联邦配置（configs/authenticator.yaml 的 federation 段）。
	// 为 nil 时全部走默认值/环境变量兜底。
	federationCfg *authenticationV1.Federation

	log *log.Helper

	// tenantRepo / orgUnitRepo B2B 组织感知解析（nil 时不过滤）。
	tenantRepo  *data.TenantRepo
	orgUnitRepo *data.OrgUnitRepo
}

func NewFederationService(
	providerRepo *data.IdentityProviderRepo,
	identityRepo *data.UserIdentityRepo,
	stateCache *data.FederationStateCache,
	userRepo data.UserRepo,
	roleRepo *data.RoleRepo,
	authenticationService *AuthenticationService,
	federationCfg *authenticationV1.Federation,
	logger log.Logger,
) *FederationService {
	return &FederationService{
		providerRepo:          providerRepo,
		identityRepo:          identityRepo,
		stateCache:            stateCache,
		userRepo:              userRepo,
		roleRepo:              roleRepo,
		authenticationService: authenticationService,
		federationCfg:         federationCfg,
		log:                   log.NewHelper(logger),
	}
}

// ListEnabledProviders 启用的身份源列表（登录页按钮）。
func (s *FederationService) ListEnabledProviders(ctx context.Context, _ *emptypb.Empty) (*identityV1.ListProvidersResponse, error) {
	tenantID := tenantIDFromContext(ctx)
	providers, err := s.providerRepo.List(ctx, tenantID, true)
	if err != nil {
		s.log.Errorf("list enabled providers failed: %v", err)
		return nil, identityV1.ErrorInternalServerError("list providers failed")
	}
	return s.toListProvidersResponse(providers), nil
}

// EnabledIdentitySources 登录页身份源（B2B 组织感知）：租户下启用的身份源，
// 组织 idp_filter_json（name 数组）非空时按组织过滤。租户不存在返回空表。
func (s *FederationService) EnabledIdentitySources(ctx context.Context, tenantCode, orgCode string) ([]*identityV1.IdentityProvider, error) {
	// 登录页解析是匿名协议面调用（无操作者 viewer）——必须包系统 viewer，
	// 否则租户隐私层按 viewer 租户 0 过滤，组织行永远查不到。
	ctx = appViewer.NewSystemViewerContext(ctx)
	if tenantCode == "" {
		// 无租户编码（平台默认登录页）：沿用全量启用身份源
		providers, err := s.providerRepo.ListAllEnabled(ctx)
		if err != nil {
			return nil, err
		}
		return s.toListProvidersResponse(providers).GetItems(), nil
	}
	tenant, err := s.tenantRepo.GetByCode(ctx, tenantCode)
	if err != nil || tenant == nil {
		return []*identityV1.IdentityProvider{}, nil
	}
	providers, err := s.providerRepo.List(ctx, tenant.GetId(), true)
	if err != nil {
		return nil, err
	}
	raw := ""
	if orgCode != "" && s.orgUnitRepo != nil {
		if org, oerr := s.orgUnitRepo.GetByCode(ctx, tenant.GetId(), orgCode); oerr == nil && org != nil {
			raw = org.GetIdpFilterJson()
		}
	}
	items := s.toListProvidersResponse(providers).GetItems()
	out := make([]*identityV1.IdentityProvider, 0, len(items))
	for _, it := range items {
		if idpFilterAllows(raw, it.GetName()) {
			out = append(out, it)
		}
	}
	return out, nil
}

// idpFilterAllows 组织 idp_filter_json 门控（纯函数内核 idpFilterAllowsRaw）：
// 无组织编码 / 配置空 / 坏 JSON / 名单不含 = 放行（fail-open，白名单语义按配置生效）。
func idpFilterAllows(raw string, providerName string) bool {
	if strings.TrimSpace(raw) == "" {
		return true
	}
	var names []string
	if err := json.Unmarshal([]byte(raw), &names); err != nil {
		return true
	}
	if len(names) == 0 {
		return true
	}
	for _, n := range names {
		if strings.EqualFold(strings.TrimSpace(n), providerName) {
			return true
		}
	}
	return false
}

// ListProviders 全部身份源（管理面）。
func (s *FederationService) ListProviders(ctx context.Context, _ *emptypb.Empty) (*identityV1.ListProvidersResponse, error) {
	tenantID := tenantIDFromContext(ctx)
	providers, err := s.providerRepo.List(ctx, tenantID, false)
	if err != nil {
		s.log.Errorf("list providers failed: %v", err)
		return nil, identityV1.ErrorInternalServerError("list providers failed")
	}
	return s.toListProvidersResponse(providers), nil
}

func (s *FederationService) toListProvidersResponse(providers []*data.IdentityProvider) *identityV1.ListProvidersResponse {
	items := make([]*identityV1.IdentityProvider, 0, len(providers))
	for _, p := range providers {
		items = append(items, toIdentityProviderProto(p))
	}
	return &identityV1.ListProvidersResponse{Items: items, Total: int64(len(items))}
}

func toIdentityProviderProto(p *data.IdentityProvider) *identityV1.IdentityProvider {
	return &identityV1.IdentityProvider{
		Id:           p.ID,
		Name:         p.Name,
		Type:         p.Type,
		DisplayName:  p.DisplayName,
		IconUrl:      p.IconURL,
		Config:       p.Config,
		EmailDomains: p.EmailDomains,
		Enabled:      p.Enabled,
		SortOrder:    p.SortOrder,
		CreatedAt:    timeToTimestamp(p.CreatedAt),
		UpdatedAt:    timeToTimestamp(p.UpdatedAt),
	}
}

// Authorize 发起联邦登录：生成 state 并返回 IdP 授权地址。
func (s *FederationService) Authorize(ctx context.Context, req *identityV1.AuthorizeRequest) (*identityV1.AuthorizeResponse, error) {
	if req == nil || strings.TrimSpace(req.GetProvider()) == "" {
		return nil, identityV1.ErrorBadRequest("provider is required")
	}
	tenantID := req.GetTenantId()
	if tenantID == 0 {
		tenantID = tenantIDFromContext(ctx)
	}

	provider, err := s.providerRepo.GetByName(ctx, tenantID, req.GetProvider())
	if err != nil {
		s.log.Errorf("get provider [%s] failed: %v", req.GetProvider(), err)
		return nil, identityV1.ErrorInternalServerError("get provider failed")
	}
	if provider == nil || !provider.Enabled {
		return nil, identityV1.ErrorNotFound("identity provider not found or disabled")
	}

	state, err := s.stateCache.NewState(ctx, &data.FederationState{
		ProviderID:   provider.ID,
		ProviderName: provider.Name,
		TenantID:     tenantID,
		RedirectURI:  req.GetRedirectUri(),
	})
	if err != nil {
		s.log.Errorf("create federation state failed: %v", err)
		return nil, identityV1.ErrorInternalServerError("create federation state failed")
	}

	// 回调地址：由部署决定（admin BFF 的 /admin/v1/federation/callback/<name>）
	callbackURL := s.federationCallbackURL(provider.Name)
	fp, err := federation.New(federation.Config{
		Type:        federation.ProviderType(provider.Type),
		Name:        provider.Name,
		RawConfig:   provider.Config,
		CallbackURL: callbackURL,
		TenantID:    tenantID,
	})
	if err != nil {
		s.log.Errorf("build provider [%s] failed: %v", provider.Name, err)
		return nil, identityV1.ErrorInternalServerError("build identity provider failed")
	}

	authorizeURL, err := fp.AuthorizeURL(state)
	if err != nil {
		s.log.Errorf("build authorize url for [%s] failed: %v", provider.Name, err)
		return nil, identityV1.ErrorInternalServerError("build authorize url failed")
	}

	return &identityV1.AuthorizeResponse{
		AuthorizeUrl: authorizeURL,
		State:        state,
	}, nil
}

// Callback 处理 IdP 回调：换外部身份、链接账号、签发令牌。
func (s *FederationService) Callback(ctx context.Context, req *identityV1.CallbackRequest) (*identityV1.CallbackResponse, error) {
	if req == nil || strings.TrimSpace(req.GetProvider()) == "" {
		return nil, identityV1.ErrorBadRequest("provider is required")
	}
	params := req.GetParams()
	// OAuth2/OIDC 的 state 与 SAML 的 RelayState 共用「state」语义
	state := params["state"]
	if state == "" {
		state = params["RelayState"]
	}
	if state == "" {
		return nil, identityV1.ErrorBadRequest("state is required")
	}

	st, err := s.stateCache.TakeState(ctx, state)
	if err != nil {
		return nil, identityV1.ErrorBadRequest("invalid or expired state")
	}
	if st.ProviderName != req.GetProvider() {
		return nil, identityV1.ErrorBadRequest("state provider mismatch")
	}

	provider, err := s.providerRepo.Get(ctx, st.ProviderID)
	if err != nil {
		s.log.Errorf("get provider [%d] failed: %v", st.ProviderID, err)
		return nil, identityV1.ErrorInternalServerError("get provider failed")
	}
	if provider == nil {
		return nil, identityV1.ErrorNotFound("identity provider not found")
	}

	callbackURL := req.GetCallbackUrl()
	if callbackURL == "" {
		callbackURL = s.federationCallbackURL(provider.Name)
	}
	fp, err := federation.New(federation.Config{
		Type:        federation.ProviderType(provider.Type),
		Name:        provider.Name,
		RawConfig:   provider.Config,
		CallbackURL: callbackURL,
		TenantID:    st.TenantID,
	})
	if err != nil {
		s.log.Errorf("build provider [%s] failed: %v", provider.Name, err)
		return nil, identityV1.ErrorInternalServerError("build identity provider failed")
	}

	ext, err := fp.Exchange(ctx, params)
	if err != nil {
		s.log.Errorf("exchange identity for provider [%s] failed: %v", provider.Name, err)
		return nil, identityV1.ErrorUnauthorized("federation authentication failed")
	}
	if ext == nil || ext.ExternalID == "" {
		return nil, identityV1.ErrorUnauthorized("federation identity missing id")
	}

	// 1. 先按 (provider, external_id) 找账号链接
	identity, err := s.identityRepo.GetByExternal(ctx, st.TenantID, provider.ID, ext.ExternalID)
	if err != nil {
		s.log.Errorf("get user identity failed: %v", err)
		return nil, identityV1.ErrorInternalServerError("get user identity failed")
	}

	created := false
	var user *identityV1.User
	if identity != nil {
		// 已链接：取用户
		user, err = s.userRepo.Get(ctx, &identityV1.GetUserRequest{
			QueryBy: &identityV1.GetUserRequest_Id{Id: identity.UserID},
		})
		if err != nil {
			s.log.Errorf("get linked user [%d] failed: %v", identity.UserID, err)
			return nil, identityV1.ErrorInternalServerError("get user failed")
		}
	} else {
		// 2. 未链接：按邮箱自动匹配平台用户，匹配不到则建号
		user, created, err = s.resolveOrCreateUser(ctx, st.TenantID, ext)
		if err != nil {
			return nil, err
		}
		// 3. 建立账号链接
		_, err = s.identityRepo.Link(ctx, &data.UserIdentity{
			TenantID:    st.TenantID,
			UserID:      user.GetId(),
			ProviderID:  provider.ID,
			ExternalID:  ext.ExternalID,
			Email:       ext.Email,
			Username:    ext.Username,
			DisplayName: ext.DisplayName,
			Avatar:      ext.Avatar,
			RawClaims:   ext.RawClaims,
		})
		if err != nil {
			s.log.Errorf("link user identity failed: %v", err)
			return nil, identityV1.ErrorInternalServerError("link user identity failed")
		}
	}

	// 刷新最近登录时间与展示字段
	if identity != nil {
		_ = s.identityRepo.TouchLogin(ctx, identity.ID, ext.Email, ext.DisplayName, ext.Avatar, ext.RawClaims)
	}

	// 4. 签发平台令牌（复用认证服务的 MFA 闸门与权限解析）
	clientType := parseClientType(req.GetClientType())
	loginResp, err := s.authenticationService.issueTokensForUser(ctx, user, clientType, trans.Ptr(req.GetClientId()), trans.Ptr(req.GetDeviceId()))
	if err != nil {
		return nil, err
	}

	return &identityV1.CallbackResponse{
		AccessToken:      loginResp.GetAccessToken(),
		RefreshToken:     loginResp.GetRefreshToken(),
		TokenType:        loginResp.GetTokenType().String(),
		ExpiresIn:        loginResp.GetExpiresIn(),
		RefreshExpiresIn: loginResp.GetRefreshExpiresIn(),
		SessionId:        loginResp.GetSessionId(),
		UserId:           user.GetId(),
		Username:         user.GetUsername(),
		MfaRequired:      loginResp.GetMfaOperationId() != "",
		MfaOperationId:   loginResp.GetMfaOperationId(),
		RedirectUri:      st.RedirectURI,
		UserCreated:      created,
	}, nil
}

// resolveOrCreateUser 联邦登录找平台用户：按邮箱匹配，找不到则自动建号。
// 返回 (用户, 是否新建, 错误)。
func (s *FederationService) resolveOrCreateUser(ctx context.Context, tenantID int64, ext *federation.ExternalIdentity) (*identityV1.User, bool, error) {
	if ext.Email != "" {
		existing, err := s.userRepo.Get(ctx, &identityV1.GetUserRequest{
			QueryBy: &identityV1.GetUserRequest_Email{Email: ext.Email},
		})
		if err == nil && existing != nil {
			return existing, false, nil
		}
	}

	// 自动建号：username 用外部用户名（冲突时加后缀），邮箱必填（无邮箱用 external_id 兜底）
	username := sanitizeFederationUsername(ext.Username)
	if username == "" {
		username = sanitizeFederationUsername(ext.ExternalID)
	}
	if username == "" {
		username = "fed_" + ext.ExternalID
	}
	username = s.uniqueUsername(ctx, username)

	user := &identityV1.User{
		TenantId: proto.Int64(tenantID),
		Username: proto.String(username),
		Nickname: proto.String(firstNonEmptyStr(ext.DisplayName, username)),
		Email:    proto.String(ext.Email),
		Avatar:   proto.String(ext.Avatar),
		Status:   identityV1.User_NORMAL.Enum(),
		RoleIds:  s.defaultFederationRoleIDs(ctx),
	}

	created, err := s.userRepo.Create(ctx, &identityV1.CreateUserRequest{Data: user})
	if err != nil {
		s.log.Errorf("create federated user failed: %v", err)
		return nil, false, identityV1.ErrorInternalServerError("create user failed")
	}
	return created, true, nil
}

// defaultFederationRoleIDs 自动建号时分配的默认角色。
// 联邦建号的用户必须至少有一个可访问后台的角色，否则登录后会被
// authorizeAndEnrichUserTokenPayload 判为 insufficient authority。
// 角色 code 列表由 FEDERATION_DEFAULT_ROLE_CODES 配置（逗号分隔），
// 未配置时用 federation:user（非模板角色，见 constants.FederationUserRoleCode；
// template: 前缀的角色不进 OPA 策略装载，联邦用户登录后会 403）。
func (s *FederationService) defaultFederationRoleIDs(ctx context.Context) []int64 {
	codes := s.federationCfg.GetDefaultRoleCodes()
	if codes == "" {
		codes = os.Getenv("FEDERATION_DEFAULT_ROLE_CODES")
	}
	if codes == "" {
		codes = constants.FederationUserRoleCode
	}
	codeList := make([]string, 0, 2)
	for _, c := range strings.Split(codes, ",") {
		if c = strings.TrimSpace(c); c != "" {
			codeList = append(codeList, c)
		}
	}
	if len(codeList) == 0 {
		return nil
	}
	ids, err := s.roleRepo.ListRoleIDsByRoleCodes(ctx, codeList)
	if err != nil {
		s.log.Errorf("list default federation role ids failed: %v", err)
		return nil
	}
	return ids
}

// uniqueUsername 用户名冲突时追加随机后缀。
func (s *FederationService) uniqueUsername(ctx context.Context, base string) string {
	username := base
	for i := 0; i < 5; i++ {
		existing, err := s.userRepo.Get(ctx, &identityV1.GetUserRequest{
			QueryBy: &identityV1.GetUserRequest_Username{Username: username},
		})
		if err != nil || existing == nil {
			return username
		}
		username = base + "_" + fedRandomSuffix()
	}
	return username
}

// CreateProvider 创建身份源。
func (s *FederationService) CreateProvider(ctx context.Context, req *identityV1.CreateProviderRequest) (*identityV1.IdentityProvider, error) {
	if req == nil || strings.TrimSpace(req.GetName()) == "" || strings.TrimSpace(req.GetType()) == "" {
		return nil, identityV1.ErrorBadRequest("name and type are required")
	}
	tenantID := req.GetTenantId()
	if tenantID == 0 {
		tenantID = tenantIDFromContext(ctx)
	}

	// 校验类型合法
	switch federation.ProviderType(req.GetType()) {
	case federation.TypeOIDC, federation.TypeOAuth2, federation.TypeSAML, federation.TypeLDAP:
	default:
		return nil, identityV1.ErrorBadRequest("unsupported provider type: %s", req.GetType())
	}

	// 名称唯一
	if existing, err := s.providerRepo.GetByName(ctx, tenantID, req.GetName()); err != nil {
		return nil, identityV1.ErrorInternalServerError("query provider failed")
	} else if existing != nil {
		return nil, identityV1.ErrorConflict("identity provider name already exists")
	}

	created, err := s.providerRepo.Create(ctx, &data.IdentityProvider{
		TenantID:     tenantID,
		Name:         req.GetName(),
		Type:         req.GetType(),
		DisplayName:  firstNonEmptyStr(req.GetDisplayName(), req.GetName()),
		IconURL:      req.GetIconUrl(),
		Config:       req.GetConfig(),
		EmailDomains: req.GetEmailDomains(),
		Enabled:      req.GetEnabled(),
		SortOrder:    req.GetSortOrder(),
	})
	if err != nil {
		s.log.Errorf("create provider failed: %v", err)
		return nil, identityV1.ErrorInternalServerError("create provider failed")
	}
	return toIdentityProviderProto(created), nil
}

// UpdateProvider 更新身份源。
func (s *FederationService) UpdateProvider(ctx context.Context, req *identityV1.UpdateProviderRequest) (*identityV1.IdentityProvider, error) {
	if req == nil || req.GetId() == 0 {
		return nil, identityV1.ErrorBadRequest("id is required")
	}
	existing, err := s.providerRepo.Get(ctx, req.GetId())
	if err != nil {
		return nil, identityV1.ErrorInternalServerError("query provider failed")
	}
	if existing == nil {
		return nil, identityV1.ErrorNotFound("identity provider not found")
	}

	existing.DisplayName = firstNonEmptyStr(req.GetDisplayName(), existing.DisplayName)
	existing.IconURL = req.GetIconUrl()
	existing.Config = firstNonEmptyStr(req.GetConfig(), existing.Config)
	existing.EmailDomains = req.GetEmailDomains()
	existing.Enabled = req.GetEnabled()
	existing.SortOrder = req.GetSortOrder()

	if err = s.providerRepo.Update(ctx, existing); err != nil {
		s.log.Errorf("update provider failed: %v", err)
		return nil, identityV1.ErrorInternalServerError("update provider failed")
	}
	return toIdentityProviderProto(existing), nil
}

// DeleteProvider 删除身份源（连带清理其下账号链接）。
func (s *FederationService) DeleteProvider(ctx context.Context, req *identityV1.DeleteProviderRequest) (*emptypb.Empty, error) {
	if req == nil || req.GetId() == 0 {
		return nil, identityV1.ErrorBadRequest("id is required")
	}
	existing, err := s.providerRepo.Get(ctx, req.GetId())
	if err != nil {
		return nil, identityV1.ErrorInternalServerError("query provider failed")
	}
	if existing == nil {
		return nil, identityV1.ErrorNotFound("identity provider not found")
	}

	if _, err = s.identityRepo.DeleteByProvider(ctx, existing.TenantID, existing.ID); err != nil {
		s.log.Errorf("delete provider identities failed: %v", err)
		return nil, identityV1.ErrorInternalServerError("delete provider identities failed")
	}
	if err = s.providerRepo.Delete(ctx, existing.ID); err != nil {
		s.log.Errorf("delete provider failed: %v", err)
		return nil, identityV1.ErrorInternalServerError("delete provider failed")
	}
	return &emptypb.Empty{}, nil
}

// ListProviderIdentities 某身份源下的账号链接。
func (s *FederationService) ListProviderIdentities(ctx context.Context, req *identityV1.ListProviderIdentitiesRequest) (*identityV1.ListUserIdentitiesResponse, error) {
	if req == nil || req.GetProviderId() == 0 {
		return nil, identityV1.ErrorBadRequest("provider_id is required")
	}
	provider, err := s.providerRepo.Get(ctx, req.GetProviderId())
	if err != nil {
		return nil, identityV1.ErrorInternalServerError("query provider failed")
	}
	if provider == nil {
		return nil, identityV1.ErrorNotFound("identity provider not found")
	}
	identities, err := s.identityRepo.ListByProvider(ctx, provider.TenantID, provider.ID)
	if err != nil {
		return nil, identityV1.ErrorInternalServerError("list identities failed")
	}
	return toListUserIdentitiesResponse(identities), nil
}

// ListUserIdentities 某用户的外部身份绑定。
func (s *FederationService) ListUserIdentities(ctx context.Context, req *identityV1.ListUserIdentitiesRequest) (*identityV1.ListUserIdentitiesResponse, error) {
	if req == nil || req.GetUserId() == 0 {
		return nil, identityV1.ErrorBadRequest("user_id is required")
	}
	identities, err := s.identityRepo.ListByUser(ctx, tenantIDFromContext(ctx), req.GetUserId())
	if err != nil {
		return nil, identityV1.ErrorInternalServerError("list identities failed")
	}
	return toListUserIdentitiesResponse(identities), nil
}

func toListUserIdentitiesResponse(identities []*data.UserIdentity) *identityV1.ListUserIdentitiesResponse {
	items := make([]*identityV1.UserIdentity, 0, len(identities))
	for _, it := range identities {
		items = append(items, &identityV1.UserIdentity{
			Id:          it.ID,
			UserId:      it.UserID,
			ProviderId:  it.ProviderID,
			ExternalId:  it.ExternalID,
			Email:       it.Email,
			Username:    it.Username,
			DisplayName: it.DisplayName,
			Avatar:      it.Avatar,
			RawClaims:   it.RawClaims,
			LinkedAt:    timeToTimestamp(it.LinkedAt),
			LastLoginAt: timeToTimestamp(it.LastLoginAt),
		})
	}
	return &identityV1.ListUserIdentitiesResponse{Items: items, Total: int64(len(items))}
}

// UnlinkIdentity 解除外部身份绑定。
func (s *FederationService) UnlinkIdentity(ctx context.Context, req *identityV1.UnlinkIdentityRequest) (*emptypb.Empty, error) {
	if req == nil || req.GetId() == 0 {
		return nil, identityV1.ErrorBadRequest("id is required")
	}
	if err := s.identityRepo.Delete(ctx, req.GetId()); err != nil {
		s.log.Errorf("unlink identity failed: %v", err)
		return nil, identityV1.ErrorInternalServerError("unlink identity failed")
	}
	return &emptypb.Empty{}, nil
}

// federationCallbackURL 由部署的回调基址拼出某身份源的回调地址。
// 回调地址指向 admin BFF 的公开回调端点（由前端路由转发到 core）。
func (s *FederationService) federationCallbackURL(providerName string) string {
	return s.callbackBase() + "/" + providerName
}

// callbackBase 联邦回调基址：优先 configs/authenticator.yaml 的
// federation.callback_base，其次环境变量 FEDERATION_CALLBACK_BASE，
// 缺省指向本机 admin 的公开回调端点。
func (s *FederationService) callbackBase() string {
	if v := strings.TrimRight(s.federationCfg.GetCallbackBase(), "/"); v != "" {
		return v
	}
	if v := os.Getenv("FEDERATION_CALLBACK_BASE"); v != "" {
		return strings.TrimRight(v, "/")
	}
	return "http://localhost:5600/admin/v1/federation/callback"
}

func envOrString(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return strings.TrimRight(v, "/")
	}
	return def
}

// tenantIDFromContext 从 gRPC 元数据/上下文中取租户 ID，取不到返回 0（单租户）。
func tenantIDFromContext(ctx context.Context) int64 {
	if tr, ok := transport.FromServerContext(ctx); ok {
		if v := tr.RequestHeader().Get("X-Tenant-Id"); v != "" {
			if id, err := strconv.ParseInt(v, 10, 64); err == nil {
				return id
			}
		}
	}
	return 0
}

// parseClientType 把字符串转成认证服务的 ClientType。
func parseClientType(s string) authenticationV1.ClientType {
	switch strings.ToLower(s) {
	case "client":
		return authenticationV1.ClientType_client
	default:
		return authenticationV1.ClientType_admin
	}
}

// timeToTimestamp time.Time -> *timestamppb.Timestamp（零值返回 nil）。
func timeToTimestamp(t time.Time) *timestamppb.Timestamp {
	if t.IsZero() {
		return nil
	}
	return timestamppb.New(t)
}

func firstNonEmptyStr(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

// sanitizeFederationUsername 清理外部用户名（只保留字母数字下划线）。
func sanitizeFederationUsername(s string) string {
	if s == "" {
		return ""
	}
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '_', r == '-', r == '.':
			b.WriteRune(r)
		default:
			b.WriteRune('_')
		}
	}
	return strings.Trim(b.String(), "_")
}

// randomSuffix 生成 6 位随机后缀。
func fedRandomSuffix() string {
	const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		return "x1"
	}
	for i := range b {
		b[i] = alphabet[int(b[i])%len(alphabet)]
	}
	return string(b)
}

// SetB2BDeps 注入组织感知解析依赖（wiring 在构造完成后调用；nil 时不过滤）。
func (s *FederationService) SetB2BDeps(tenantRepo *data.TenantRepo, orgUnitRepo *data.OrgUnitRepo) {
	s.tenantRepo = tenantRepo
	s.orgUnitRepo = orgUnitRepo
}
