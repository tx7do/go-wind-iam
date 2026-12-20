package service

import (
	"context"
	stdhttp "net/http"
	"net/url"
	"os"
	"strconv"
	"strings"

	"github.com/go-kratos/kratos/v2/log"
	kratosTransport "github.com/go-kratos/kratos/v2/transport"
	"github.com/go-kratos/kratos/v2/transport/http"
	"github.com/tx7do/kratos-bootstrap/bootstrap"
	"google.golang.org/protobuf/types/known/emptypb"

	adminV1 "go-wind-iam/api/gen/go/admin/service/v1"
	authenticationV1 "go-wind-iam/api/gen/go/authentication/service/v1"
	identityV1 "go-wind-iam/api/gen/go/identity/service/v1"
	"go-wind-iam/pkg/authcfg"
	"go-wind-iam/pkg/middleware/auth"
)

// FederationService 身份联邦 BFF。
//
// 协议细节（state、令牌兑换、账号链接）都在 core 的 FederationService 里；
// 这里只做鉴权收敛、参数整形与字段映射。
type FederationService struct {
	adminV1.FederationServiceHTTPServer

	log *log.Helper

	federationServiceClient identityV1.FederationServiceClient

	// federationCfg 联邦配置（configs/authenticator.yaml 的 federation 段）。
	federationCfg *authenticationV1.Federation
}

func NewFederationService(
	ctx *bootstrap.Context,
	federationServiceClient identityV1.FederationServiceClient,
) *FederationService {
	return &FederationService{
		log:                     log.NewHelper(log.With(ctx.GetLogger(), "module", "federation/service/admin-service")),
		federationServiceClient: federationServiceClient,
		federationCfg:           authcfg.FromContext(ctx).GetFederation(),
	}
}

// ListEnabledProviders 启用的身份源（登录页按钮，公开）。
func (s *FederationService) ListEnabledProviders(ctx context.Context, _ *emptypb.Empty) (*adminV1.ListProvidersResponse, error) {
	resp, err := s.federationServiceClient.ListEnabledProviders(ctx, &emptypb.Empty{})
	if err != nil {
		return nil, err
	}
	return toAdminProvidersResponse(resp), nil
}

// Authorize 发起联邦登录，返回 IdP 跳转地址（公开）。
func (s *FederationService) Authorize(ctx context.Context, req *adminV1.AuthorizeFederationRequest) (*adminV1.AuthorizeFederationResponse, error) {
	resp, err := s.federationServiceClient.Authorize(ctx, &identityV1.AuthorizeRequest{
		Provider:    req.GetProvider(),
		RedirectUri: req.GetRedirectUri(),
	})
	if err != nil {
		return nil, err
	}
	return &adminV1.AuthorizeFederationResponse{
		AuthorizeUrl: resp.GetAuthorizeUrl(),
		State:        resp.GetState(),
	}, nil
}

// Callback 联邦登录回调（POST 表单版，SAML 断言用）。
func (s *FederationService) Callback(ctx context.Context, req *adminV1.FederationCallbackRequest) (*adminV1.FederationCallbackResponse, error) {
	return s.callbackAndRedirect(ctx, req)
}

// CallbackGet 联邦登录回调（GET 查询参数版，OIDC/OAuth2 授权码流用）。
func (s *FederationService) CallbackGet(ctx context.Context, req *adminV1.FederationCallbackRequest) (*adminV1.FederationCallbackResponse, error) {
	return s.callbackAndRedirect(ctx, req)
}

// callbackAndRedirect 处理回调并在需要时 302 回前端。
//
// 浏览器是从 IdP 跳回本端点，处理成功后直接 302 回前端发起页（state 里存的
// redirectUri），把令牌放在 URL fragment 上；前端回调页读取 fragment 落会话。
// 未配置 redirectUri 时退回 JSON 响应（便于接口调试与 E2E）。
func (s *FederationService) callbackAndRedirect(ctx context.Context, req *adminV1.FederationCallbackRequest) (*adminV1.FederationCallbackResponse, error) {
	resp, err := s.callback(ctx, req)
	if err != nil {
		return nil, err
	}
	redirectURI := resp.GetRedirectUri()
	if redirectURI == "" {
		return resp, nil
	}
	if hc, ok := ctx.(http.Context); ok {
		h := hc.Response()
		h.Header().Set("Location", buildFrontendRedirect(redirectURI, resp))
		h.WriteHeader(stdhttp.StatusFound)
		return resp, nil
	}
	return resp, nil
}

// buildFrontendRedirect 把登录结果编码进前端回跳地址的 query。
//
// 前端是 hash 路由（/#/federation-callback），fragment 已被路由占用，
// 因此令牌放 query；回调页读取后立刻 replace 清掉 query。
func buildFrontendRedirect(redirectURI string, resp *adminV1.FederationCallbackResponse) string {
	q := url.Values{}
	q.Set("access_token", resp.GetAccessToken())
	q.Set("refresh_token", resp.GetRefreshToken())
	q.Set("token_type", resp.GetTokenType())
	q.Set("expires_in", strconv.FormatInt(resp.GetExpiresIn(), 10))
	q.Set("refresh_expires_in", strconv.FormatInt(resp.GetRefreshExpiresIn(), 10))
	q.Set("session_id", resp.GetSessionId())
	q.Set("user_id", strconv.FormatInt(resp.GetUserId(), 10))
	q.Set("username", resp.GetUsername())
	q.Set("user_created", strconv.FormatBool(resp.GetUserCreated()))
	if resp.GetMfaRequired() {
		q.Set("mfa_required", "true")
		q.Set("mfa_operation_id", resp.GetMfaOperationId())
	}
	u, err := url.Parse(redirectURI)
	if err != nil {
		return redirectURI
	}
	// 前端是 hash 路由：query 必须拼在 fragment 之后（#/path?a=1），
	// 否则 fragment 会变成 query 之外的尾缀，路由解析不到回调页。
	if u.Fragment != "" {
		sep := "?"
		if strings.Contains(u.Fragment, "?") {
			sep = "&"
		}
		u.Fragment = u.Fragment + sep + q.Encode()
		return u.String()
	}
	u.RawQuery = q.Encode()
	return u.String()
}

// callback 回调公共实现：把参数转给 core，构造回调地址（由 admin 部署决定）。
func (s *FederationService) callback(ctx context.Context, req *adminV1.FederationCallbackRequest) (*adminV1.FederationCallbackResponse, error) {
	if req.GetProvider() == "" {
		return nil, adminV1.ErrorBadRequest("provider is required")
	}
	// 参数来源优先级：显式字段（query/表单绑定） > params map > 请求上下文
	params := map[string]string{}
	for k, v := range req.GetParams() {
		params[k] = v
	}
	if v := req.GetCode(); v != "" {
		params["code"] = v
	}
	if v := req.GetState(); v != "" {
		params["state"] = v
	}
	if v := req.GetSamlResponse(); v != "" {
		params["SAMLResponse"] = v
	}
	if v := req.GetRelayState(); v != "" {
		params["RelayState"] = v
	}
	if len(params) == 0 {
		params = callbackParamsFromContext(ctx)
	}

	resp, err := s.federationServiceClient.Callback(ctx, &identityV1.CallbackRequest{
		Provider:    req.GetProvider(),
		Params:      params,
		CallbackUrl: s.federationCallbackURL(req.GetProvider()),
		ClientType:  "admin",
	})
	if err != nil {
		return nil, err
	}
	return &adminV1.FederationCallbackResponse{
		AccessToken:      resp.GetAccessToken(),
		RefreshToken:     resp.GetRefreshToken(),
		TokenType:        resp.GetTokenType(),
		ExpiresIn:        resp.GetExpiresIn(),
		RefreshExpiresIn: resp.GetRefreshExpiresIn(),
		SessionId:        resp.GetSessionId(),
		UserId:           resp.GetUserId(),
		Username:         resp.GetUsername(),
		MfaRequired:      resp.GetMfaRequired(),
		MfaOperationId:   resp.GetMfaOperationId(),
		RedirectUri:      resp.GetRedirectUri(),
		UserCreated:      resp.GetUserCreated(),
	}, nil
}

// ListProviders 身份源列表（管理面）。
func (s *FederationService) ListProviders(ctx context.Context, _ *emptypb.Empty) (*adminV1.ListProvidersResponse, error) {
	resp, err := s.federationServiceClient.ListProviders(ctx, &emptypb.Empty{})
	if err != nil {
		return nil, err
	}
	return toAdminProvidersResponse(resp), nil
}

// CreateProvider 创建身份源。
func (s *FederationService) CreateProvider(ctx context.Context, req *adminV1.CreateProviderRequest) (*adminV1.IdentityProvider, error) {
	resp, err := s.federationServiceClient.CreateProvider(ctx, &identityV1.CreateProviderRequest{
		Name:         req.GetName(),
		Type:         req.GetType(),
		DisplayName:  req.GetDisplayName(),
		IconUrl:      req.GetIconUrl(),
		Config:       req.GetConfig(),
		Enabled:      req.GetEnabled(),
		SortOrder:    req.GetSortOrder(),
		EmailDomains: req.GetEmailDomains(),
	})
	if err != nil {
		return nil, err
	}
	return toAdminProvider(resp), nil
}

// UpdateProvider 更新身份源。
func (s *FederationService) UpdateProvider(ctx context.Context, req *adminV1.UpdateProviderRequest) (*adminV1.IdentityProvider, error) {
	resp, err := s.federationServiceClient.UpdateProvider(ctx, &identityV1.UpdateProviderRequest{
		Id:           req.GetId(),
		DisplayName:  req.GetDisplayName(),
		IconUrl:      req.GetIconUrl(),
		Config:       req.GetConfig(),
		Enabled:      req.GetEnabled(),
		SortOrder:    req.GetSortOrder(),
		EmailDomains: req.GetEmailDomains(),
	})
	if err != nil {
		return nil, err
	}
	return toAdminProvider(resp), nil
}

// DeleteProvider 删除身份源。
func (s *FederationService) DeleteProvider(ctx context.Context, req *adminV1.DeleteProviderRequest) (*emptypb.Empty, error) {
	return s.federationServiceClient.DeleteProvider(ctx, &identityV1.DeleteProviderRequest{Id: req.GetId()})
}

// ListProviderIdentities 某身份源下的账号链接。
func (s *FederationService) ListProviderIdentities(ctx context.Context, req *adminV1.ListProviderIdentitiesRequest) (*adminV1.ListUserIdentitiesResponse, error) {
	resp, err := s.federationServiceClient.ListProviderIdentities(ctx, &identityV1.ListProviderIdentitiesRequest{
		ProviderId: req.GetId(),
	})
	if err != nil {
		return nil, err
	}
	return toAdminUserIdentities(resp), nil
}

// ListMyIdentities 我的外部身份绑定。
func (s *FederationService) ListMyIdentities(ctx context.Context, _ *emptypb.Empty) (*adminV1.ListUserIdentitiesResponse, error) {
	operator, err := auth.FromContext(ctx)
	if err != nil {
		return nil, err
	}
	resp, err := s.federationServiceClient.ListUserIdentities(ctx, &identityV1.ListUserIdentitiesRequest{
		UserId: operator.GetUserId(),
	})
	if err != nil {
		return nil, err
	}
	return toAdminUserIdentities(resp), nil
}

// UnlinkMyIdentity 解除我的外部身份绑定（仅允许解除自己的）。
func (s *FederationService) UnlinkMyIdentity(ctx context.Context, req *adminV1.UnlinkIdentityRequest) (*emptypb.Empty, error) {
	operator, err := auth.FromContext(ctx)
	if err != nil {
		return nil, err
	}

	// 先校验该链接属于当前用户，防越权解绑他人
	list, err := s.federationServiceClient.ListUserIdentities(ctx, &identityV1.ListUserIdentitiesRequest{
		UserId: operator.GetUserId(),
	})
	if err != nil {
		return nil, err
	}
	owned := false
	for _, it := range list.GetItems() {
		if it.GetId() == req.GetId() {
			owned = true
			break
		}
	}
	if !owned {
		return nil, adminV1.ErrorNotFound("identity binding not found")
	}

	return s.federationServiceClient.UnlinkIdentity(ctx, &identityV1.UnlinkIdentityRequest{Id: req.GetId()})
}

// federationCallbackURL 拼出某身份源的联邦回调地址（admin BFF 的公开回调端点）。
func (s *FederationService) federationCallbackURL(provider string) string {
	return s.callbackBase() + "/" + provider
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

// callbackParamsFromContext 从请求上下文的 query/header 中取回调参数。
// GET 回调（OIDC/OAuth2 授权码流）的参数在 URL query 上；
// 同时兼容放在请求头里的调用方式（服务端转发的场景）。
func callbackParamsFromContext(ctx context.Context) map[string]string {
	params := map[string]string{}
	if h, ok := ctx.(http.Context); ok {
		// 查询参数（OIDC/OAuth2 的 GET 回调）与表单参数（SAML 的 POST 表单回调）
		for _, values := range []url.Values{h.Query(), h.Form()} {
			for _, key := range []string{"code", "state", "SAMLResponse", "RelayState"} {
				if v := values.Get(key); v != "" && params[key] == "" {
					params[key] = v
				}
			}
		}
	}
	if len(params) > 0 {
		return params
	}
	if tr, ok := kratosTransport.FromServerContext(ctx); ok {
		hdr := tr.RequestHeader()
		for _, key := range []string{"code", "state", "SAMLResponse", "RelayState"} {
			if v := hdr.Get(key); v != "" {
				params[key] = v
			}
		}
	}
	return params
}

func toAdminProvidersResponse(resp *identityV1.ListProvidersResponse) *adminV1.ListProvidersResponse {
	items := make([]*adminV1.IdentityProvider, 0, len(resp.GetItems()))
	for _, it := range resp.GetItems() {
		items = append(items, toAdminProvider(it))
	}
	return &adminV1.ListProvidersResponse{Items: items, Total: resp.GetTotal()}
}

func toAdminProvider(p *identityV1.IdentityProvider) *adminV1.IdentityProvider {
	if p == nil {
		return nil
	}
	return &adminV1.IdentityProvider{
		Id:           p.GetId(),
		Name:         p.GetName(),
		Type:         p.GetType(),
		DisplayName:  p.GetDisplayName(),
		IconUrl:      p.GetIconUrl(),
		EmailDomains: p.GetEmailDomains(),
		Config:       p.GetConfig(),
		Enabled:      p.GetEnabled(),
		SortOrder:    p.GetSortOrder(),
		CreatedAt:    p.GetCreatedAt(),
		UpdatedAt:    p.GetUpdatedAt(),
	}
}

func toAdminUserIdentities(resp *identityV1.ListUserIdentitiesResponse) *adminV1.ListUserIdentitiesResponse {
	items := make([]*adminV1.UserIdentity, 0, len(resp.GetItems()))
	for _, it := range resp.GetItems() {
		items = append(items, &adminV1.UserIdentity{
			Id:          it.GetId(),
			UserId:      it.GetUserId(),
			ProviderId:  it.GetProviderId(),
			ExternalId:  it.GetExternalId(),
			Email:       it.GetEmail(),
			Username:    it.GetUsername(),
			DisplayName: it.GetDisplayName(),
			Avatar:      it.GetAvatar(),
			LinkedAt:    it.GetLinkedAt(),
			LastLoginAt: it.GetLastLoginAt(),
		})
	}
	return &adminV1.ListUserIdentitiesResponse{Items: items, Total: resp.GetTotal()}
}
