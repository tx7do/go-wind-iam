package server

import (
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"net"
	nethttp "net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/go-kratos/kratos/v2/middleware"
	"github.com/go-kratos/kratos/v2/middleware/recovery"
	kratoshttp "github.com/go-kratos/kratos/v2/transport/http"
	"github.com/gorilla/mux"

	"github.com/tx7do/kratos-bootstrap/bootstrap"
	"github.com/tx7do/kratos-bootstrap/rpc"

	"go-wind-iam/app/core/service/internal/service"

	authenticationV1 "go-wind-iam/api/gen/go/authentication/service/v1"
	oidcLib "go-wind-iam/pkg/oidc"
)

// appendQueryParam 安全追加查询参数：已有 ? 时用 &，避免生成非法双 ? URL。
func appendQueryParam(rawURL, key, value string) string {
	sep := "?"
	if strings.Contains(rawURL, "?") {
		sep = "&"
	}
	return rawURL + sep + url.QueryEscape(key) + "=" + url.QueryEscape(value)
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

// bearerOf 提取 Authorization: Bearer <token> 的 token 部分。
func bearerOf(r *nethttp.Request) string {
	h := r.Header.Get("Authorization")
	if strings.HasPrefix(h, "Bearer ") {
		return strings.TrimPrefix(h, "Bearer ")
	}
	return ""
}

// NewProtocolServer 装配 OIDC Provider 端点(规范路径,手写路由)。
//
// 不走 buf 生成管线:路径由 OIDC 规范与业界惯例钉死,第三方系统按
// Discovery 自动发现,生成器帮不上忙;逻辑全在 OidcService/oidcLib,
// 本文件只做 HTTP 语义(redirect/cookie/表单/JSON)的装配。
func NewProtocolServer(
	ctx *bootstrap.Context,
	oidcService *service.OidcService,
	brandingService *service.BrandingService,
	samlIdpService *service.SamlIdpService,
	federationService *service.FederationService,
) *kratoshttp.Server {
	cfg := ctx.GetConfig()

	if cfg == nil || cfg.Server == nil || cfg.Server.Rest == nil {
		return nil
	}

	// 会话 Cookie 的 Secure 标记：优先取 configs/authenticator.yaml 的
	// authenticator.cookie.secure（环境变量 IAM_COOKIE_SECURE 仅作兜底）；
	// 未配置时沿用旧行为（按环境变量，默认关闭，兼容本地明文 HTTP 冒烟）。
	var dcrInitialToken string
	if rawCfg, ok := ctx.GetCustomConfig("Authenticator"); ok {
		if w, ok2 := rawCfg.(*authenticationV1.AuthenticatorOptionWrapper); ok2 && w.GetAuthenticator().GetCookie() != nil {
			v := w.GetAuthenticator().GetCookie().GetSecure()
			cookieSecureOverride = &v
			dcrInitialToken = w.GetAuthenticator().GetProtocol().GetDcrInitialAccessToken()
		}
	}

	// 协议端点自带最小中间件(recovery 必备;不挂鉴权——authorize/login 本身
	// 就是认证入口,token/userinfo 用 Bearer 自证)。
	var ms []middleware.Middleware
	ms = append(ms, recovery.Recovery())

	srv, err := rpc.CreateRestServer(cfg, ms...)
	if err != nil {
		panic(err)
	}

	r := srv.Route("/")

	// ── SAML IdP（对外;协议端点,登录回环见 handleLogin 的 saml_sso 分支）──
	r.GET("saml/v2/metadata", func(ctx kratoshttp.Context) error {
		raw, err := samlIdpService.MetadataXML()
		if err != nil {
			oidcLib.WriteError(ctx.Response(), oidcLib.NewProtocolError(oidcLib.ErrServerError, "metadata failed", 500))
			return nil
		}
		ctx.Response().Header().Set("Content-Type", "application/samlmetadata+xml")
		ctx.Response().Header().Set("Cache-Control", "public, max-age=3600")
		_, _ = ctx.Response().Write(raw)
		return nil
	})
	// GET/POST /saml/v2/sso：SP-initiated（SAMLRequest）与 IdP-initiated
	// （unsolicited：无 SAMLRequest、RelayState=SP EntityID，SPRelayState=
	// 透传给 SP 的应用状态）统一由 ServeSsoOrIdpInitiated 分派；
	// 未登录时经会话桥 302 登录页，登录后 saml_sso=1 原查询接力续走。
	r.GET("saml/v2/sso", func(ctx kratoshttp.Context) error {
		samlIdpService.ServeSsoOrIdpInitiated(ctx.Response(), ctx.Request())
		return nil
	})
	r.POST("saml/v2/sso", func(ctx kratoshttp.Context) error {
		// POST binding：kratos 的 Form() 惰性读体，这里 CrewJam 直接读 r.PostForm；
		// 先解析表单再交给 IdP。
		if err := ctx.Request().ParseForm(); err != nil {
			oidcLib.WriteError(ctx.Response(), oidcLib.NewProtocolError(oidcLib.ErrInvalidRequest, "bad form", 400))
			return nil
		}
		samlIdpService.ServeSsoOrIdpInitiated(ctx.Response(), ctx.Request())
		return nil
	})

	// ── SAML SLO（接收 SP LogoutRequest：作废 IAM 会话 → 回 LogoutResponse；
	// 参与方在案时向其它 SP 传播 LogoutRequest）──
	r.GET("saml/v2/slo", func(ctx kratoshttp.Context) error {
		samlIdpService.ServeSLO(ctx.Response(), ctx.Request())
		return nil
	})
	r.POST("saml/v2/slo", func(ctx kratoshttp.Context) error {
		if err := ctx.Request().ParseForm(); err != nil {
			oidcLib.WriteError(ctx.Response(), oidcLib.NewProtocolError(oidcLib.ErrInvalidRequest, "bad form", 400))
			return nil
		}
		samlIdpService.ServeSLO(ctx.Response(), ctx.Request())
		return nil
	})

	// ── Dynamic Client Registration（RFC 7591/7592）──
	// 注册鉴权：dcr_initial_access_token 非空时要求 Bearer 精确匹配；
	// 管理端点一律 registration_access_token（行内 hash 比对）。
	dcrAuth := func(ctx kratoshttp.Context, expect string) bool {
		if expect == "" {
			return true
		}
		h := ctx.Request().Header.Get("Authorization")
		return subtle.ConstantTimeCompare([]byte(h), []byte("Bearer "+expect)) == 1
	}
	dcrRegAuth := func(ctx kratoshttp.Context) bool {
		if dcrInitialToken == "" {
			return true
		}
		return dcrAuth(ctx, dcrInitialToken)
	}
	dcrWriteErr := func(ctx kratoshttp.Context, code int, desc string) {
		oidcLib.WriteError(ctx.Response(), oidcLib.NewProtocolError(oidcLib.ErrInvalidRequest, desc, code))
	}
	r.POST("oauth2/v2/register", func(ctx kratoshttp.Context) error {
		if !dcrRegAuth(ctx) {
			dcrWriteErr(ctx, 401, "invalid initial access token")
			return nil
		}
		var reg service.DynamicClientRegistration
		if err := json.NewDecoder(ctx.Request().Body).Decode(&reg); err != nil {
			dcrWriteErr(ctx, 400, "invalid_client_metadata")
			return nil
		}
		out, err := oidcService.RegisterDynamicClient(ctx, &reg, oidcService.Issuer())
		if err != nil {
			dcrWriteErr(ctx, 400, err.Error())
			return nil
		}
		ctx.Response().Header().Set("Content-Type", "application/json")
		ctx.Response().Header().Set("Cache-Control", "no-store")
		return ctx.JSON(nethttp.StatusCreated, out)
	})
	r.GET("oauth2/v2/register/{client_id}", func(ctx kratoshttp.Context) error {
		vars := mux.Vars(ctx.Request())
		row, err := oidcService.VerifyRegistrationToken(ctx, vars["client_id"], bearerOf(ctx.Request()))
		if err != nil {
			dcrWriteErr(ctx, 401, "invalid registration access token")
			return nil
		}
		out, _ := oidcService.GetDynamicClientRegistration(oidcService.Issuer(), row)
		ctx.Response().Header().Set("Content-Type", "application/json")
		ctx.Response().Header().Set("Cache-Control", "no-store")
		return ctx.JSON(nethttp.StatusOK, out)
	})
	r.PUT("oauth2/v2/register/{client_id}", func(ctx kratoshttp.Context) error {
		vars := mux.Vars(ctx.Request())
		row, err := oidcService.VerifyRegistrationToken(ctx, vars["client_id"], bearerOf(ctx.Request()))
		if err != nil {
			dcrWriteErr(ctx, 401, "invalid registration access token")
			return nil
		}
		var reg service.DynamicClientRegistration
		if err := json.NewDecoder(ctx.Request().Body).Decode(&reg); err != nil {
			dcrWriteErr(ctx, 400, "invalid_client_metadata")
			return nil
		}
		out, err := oidcService.UpdateDynamicClientRegistration(ctx, row, &reg, oidcService.Issuer())
		if err != nil {
			dcrWriteErr(ctx, 400, err.Error())
			return nil
		}
		ctx.Response().Header().Set("Content-Type", "application/json")
		ctx.Response().Header().Set("Cache-Control", "no-store")
		return ctx.JSON(nethttp.StatusOK, out)
	})
	r.DELETE("oauth2/v2/register/{client_id}", func(ctx kratoshttp.Context) error {
		vars := mux.Vars(ctx.Request())
		if _, err := oidcService.VerifyRegistrationToken(ctx, vars["client_id"], bearerOf(ctx.Request())); err != nil {
			dcrWriteErr(ctx, 401, "invalid registration access token")
			return nil
		}
		if err := oidcService.DeleteDynamicClientRegistration(ctx, vars["client_id"]); err != nil {
			dcrWriteErr(ctx, 400, err.Error())
			return nil
		}
		ctx.Response().WriteHeader(nethttp.StatusNoContent)
		return nil
	})

	// ── CAS 3.0 协议服务端（Apereo CAS Server Protocol;协议端点 carve-out）──
	// service 白名单=接入应用（grant_types 含 cas，redirect_uris 命中）。
	// 登录回环：无会话 302 内置登录页带 cas=1 标记（handleLogin 分支送回）。
	casRenderFailure := func(ctx kratoshttp.Context, locator, reason string) {
		xmlBody := fmt.Sprintf(`<cas:serviceResponse xmlns:cas="http://www.yale.edu/tp/cas">
<cas:authenticationFailure code="%s">%s</cas:authenticationFailure>
</cas:serviceResponse>
`, html.EscapeString(locator), html.EscapeString(reason))
		ctx.Response().Header().Set("Content-Type", "text/xml; charset=utf-8")
		ctx.Response().Header().Set("Cache-Control", "no-store")
		ctx.Response().WriteHeader(nethttp.StatusOK)
		_, _ = ctx.Response().Write([]byte(xmlBody))
	}
	casRenderSuccess := func(ctx kratoshttp.Context, username, attrsHTML string) {
		xmlBody := fmt.Sprintf(`<cas:serviceResponse xmlns:cas="http://www.yale.edu/tp/cas">
<cas:authenticationSuccess>
<cas:user>%s</cas:user>
%s</cas:authenticationSuccess>
</cas:serviceResponse>
`, html.EscapeString(username), attrsHTML)
		ctx.Response().Header().Set("Content-Type", "text/xml; charset=utf-8")
		ctx.Response().Header().Set("Cache-Control", "no-store")
		ctx.Response().WriteHeader(nethttp.StatusOK)
		_, _ = ctx.Response().Write([]byte(xmlBody))
	}
	casHasSession := func(ctx kratoshttp.Context) *service.OidcSession {
		if c, err := ctx.Request().Cookie(sessionCookieName); err == nil {
			return oidcService.GetSession(ctx, c.Value)
		}
		return nil
	}

	// /cas/login：认证入口。有会话直接发票；无会话 302 登录页（cas=1 接力）。
	r.GET("cas/login", func(ctx kratoshttp.Context) error {
		svcURL := ctx.Request().URL.Query().Get("service")
		if svcURL == "" || !oidcService.CasServiceAllowed(ctx, svcURL) {
			dcrWriteErr(ctx, 400, "service not registered")
			return nil
		}
		if sess := casHasSession(ctx); sess != nil {
			ticket, terr := oidcService.CreateCasServiceTicket(ctx, sess.UserID, sess.TenantID, sess.Username, svcURL)
			if terr != nil {
				dcrWriteErr(ctx, 500, "ticket issue failed")
				return nil
			}
			ctx.Response().Header().Set("Location", appendQueryParam(svcURL, "ticket", ticket))
			ctx.Response().WriteHeader(nethttp.StatusFound)
			return nil
		}
		ctx.Response().Header().Set("Location", oidcLib.PathLogin+"?cas=1&"+ctx.Request().URL.RawQuery)
		ctx.Response().WriteHeader(nethttp.StatusFound)
		return nil
	})

	// /cas/validate（CAS 1.0，text/plain）：成功 `yes\n<user>\n`；其余 `no\n\n`。
	r.GET("cas/validate", func(ctx kratoshttp.Context) error {
		q := ctx.Request().URL.Query()
		ctx.Response().Header().Set("Content-Type", "text/plain; charset=utf-8")
		ctx.Response().Header().Set("Cache-Control", "no-store")
		if q.Get("service") == "" || q.Get("ticket") == "" {
			_, _ = ctx.Response().Write([]byte(service.CasAuthnFailureBody))
			return nil
		}
		rec, err := oidcService.ValidateCasServiceTicket(ctx, q.Get("ticket"), q.Get("service"))
		if err != nil {
			_, _ = ctx.Response().Write([]byte(service.CasAuthnFailureBody))
			return nil
		}
		_, _ = ctx.Response().Write([]byte("yes\n" + rec.Username + "\n"))
		return nil
	})

	// serviceValidate / proxyValidate / p3/serviceValidate（CAS 2.0/3.0 XML）。
	// 本系统只发 ST：proxyValidate 按 ST 同路处理；p3 追加属性块。
	casServiceValidate := func(ctx kratoshttp.Context, p3 bool) error {
		q := ctx.Request().URL.Query()
		svcURL, ticket := q.Get("service"), q.Get("ticket")
		if svcURL == "" || ticket == "" {
			casRenderFailure(ctx, service.CasValidateLocatorIr, "service and ticket are required")
			return nil
		}
		rec, err := oidcService.ValidateCasServiceTicket(ctx, ticket, svcURL)
		if err == service.ErrCasMismatch {
			casRenderFailure(ctx, service.CasValidateLocatorSv, "service does not match the ticket")
			return nil
		}
		if err != nil {
			casRenderFailure(ctx, service.CasValidateLocatorTx, fmt.Sprintf("ticket %s is not recognized", ticket))
			return nil
		}
		var attrs strings.Builder
		if p3 {
			attrs.WriteString(fmt.Sprintf("<cas:uid>%s</cas:uid>\n", html.EscapeString(strconv.FormatInt(rec.UserID, 10))))
			attrs.WriteString(fmt.Sprintf("<cas:tenant_id>%s</cas:tenant_id>\n", html.EscapeString(strconv.FormatInt(rec.TenantID, 10))))
			for _, rc := range oidcService.ListRoleCodesFor(ctx, rec.UserID) {
				attrs.WriteString(fmt.Sprintf("<cas:roles>%s</cas:roles>\n", html.EscapeString(rc)))
			}
		}
		casRenderSuccess(ctx, rec.Username, attrs.String())
		return nil
	}
	r.GET("cas/serviceValidate", func(ctx kratoshttp.Context) error { return casServiceValidate(ctx, false) })
	r.GET("cas/proxyValidate", func(ctx kratoshttp.Context) error { return casServiceValidate(ctx, false) })
	r.GET("cas/p3/serviceValidate", func(ctx kratoshttp.Context) error { return casServiceValidate(ctx, true) })

	// /cas/logout：清 OIDC 会话 cookie（可选 ?service= 回跳白名单地址）。
	r.GET("cas/logout", func(ctx kratoshttp.Context) error {
		if c, err := ctx.Request().Cookie(sessionCookieName); err == nil && c.Value != "" {
			_ = oidcService.RevokeSession(ctx, c.Value)
		}
		nethttp.SetCookie(ctx.Response(), &nethttp.Cookie{
			Name:     sessionCookieName,
			Value:    "",
			Path:     "/",
			MaxAge:   -1,
			HttpOnly: true,
			Secure:   cookieSecure(),
			SameSite: nethttp.SameSiteLaxMode,
		})
		nethttp.SetCookie(ctx.Response(), &nethttp.Cookie{
			Name:     sessionStateCookieName,
			Value:    "",
			Path:     "/",
			MaxAge:   -1,
			HttpOnly: false,
			Secure:   cookieSecure(),
			SameSite: nethttp.SameSiteLaxMode,
		})
		if to := ctx.Request().URL.Query().Get("service"); to != "" && oidcService.CasServiceAllowed(ctx, to) {
			ctx.Response().Header().Set("Location", to)
			ctx.Response().WriteHeader(nethttp.StatusFound)
			return nil
		}
		ctx.Response().WriteHeader(nethttp.StatusNoContent)
		return nil
	})

	// ── Discovery / JWKS ──
	r.GET(strings.TrimPrefix(oidcLib.PathDiscovery, "/"), func(ctx kratoshttp.Context) error {
		doc := oidcLib.NewDiscoveryDocument(oidcService.Issuer())
		ctx.Response().Header().Set("Content-Type", "application/json")
		ctx.Response().Header().Set("Cache-Control", "public, max-age=3600")
		return ctx.JSON(nethttp.StatusOK, doc)
	})
	r.GET(strings.TrimPrefix(oidcLib.PathJWKS, "/"), func(ctx kratoshttp.Context) error {
		tk := oidcService.Tokener()
		jwks, err := oidcLib.BuildJWKSMulti(tk.AllKeys(), tk.AllKids())
		if err != nil {
			return err
		}
		ctx.Response().Header().Set("Content-Type", "application/json")
		ctx.Response().Header().Set("Cache-Control", "public, max-age=3600")
		_, werr := ctx.Response().Write(jwks)
		return werr
	})

	// ── OIDC Session Management:RP 隐藏 iframe 轮询会话状态（非凭据端点）──
	r.GET(strings.TrimPrefix(oidcLib.PathCheckSession, "/"), func(ctx kratoshttp.Context) error {
		known := ""
		if c, cerr := ctx.Request().Cookie(sessionCookieName); cerr == nil && c.Value != "" {
			if oidcService.GetSession(ctx, c.Value) != nil {
				known = c.Value
			}
		}
		ctx.Response().Header().Set("Content-Type", "text/html; charset=utf-8")
		ctx.Response().Header().Set("Cache-Control", "no-store")
		ctx.Response().WriteHeader(nethttp.StatusOK)
		renderCheckSessionPage(ctx.Response(), known)
		return nil
	})

	// ── authorize(浏览器跳转流)──
	r.GET(strings.TrimPrefix(oidcLib.PathAuthorize, "/"), func(ctx kratoshttp.Context) error {
		return handleAuthorize(ctx, oidcService)
	})

	// ── 内置登录页(非协议端点;GET 展示表单,POST 处理)──
	r.GET(strings.TrimPrefix(oidcLib.PathLogin, "/"), func(ctx kratoshttp.Context) error {
		// 直接展示表单;authorize 参数经查询串透传回 POST。
		return renderLoginPage(ctx, brandingService, ctx.Request().URL.RawQuery, "")
	})
	r.POST(strings.TrimPrefix(oidcLib.PathLogin, "/"), func(ctx kratoshttp.Context) error {
		return handleLogin(ctx, oidcService, brandingService)
	})

	// ── 公开品牌查询(登录前匿名可读;前端登录页渲染前拉取白标主题)──
	r.GET(strings.TrimPrefix(oidcLib.PathBranding, "/"), func(ctx kratoshttp.Context) error {
		tenantCode := ctx.Request().URL.Query().Get("tenant")
		orgCode := ctx.Request().URL.Query().Get("org")
		theme := brandingService.ResolveFor(ctx, tenantCode, orgCode)
		ctx.Response().Header().Set("Cache-Control", "public, max-age=60")
		return ctx.JSON(nethttp.StatusOK, map[string]any{
			"tenantCode":   tenantCode,
			"orgCode":      orgCode,
			"displayName":  theme.DisplayName,
			"logoUrl":      theme.LogoURL,
			"primaryColor": theme.PrimaryColor,
			"loginDomain":  theme.LoginDomain,
		})
	})

	// ── 登录页身份源(B2B 组织感知;公开匿名)──
	// GET /oauth2/v2/identity-sources?tenant=<code>&org=<orgCode>：
	// 租户下启用身份源；组织 idp_filter_json 非空时按组织过滤。SPA 登录页
	// 优先调本端点（带 org），失败回退 admin ListEnabledProviders（无过滤）。
	r.GET(strings.TrimPrefix(oidcLib.PathIdentitySources, "/"), func(ctx kratoshttp.Context) error {
		tenantCode := ctx.Request().URL.Query().Get("tenant")
		orgCode := ctx.Request().URL.Query().Get("org")
		items, err := federationService.EnabledIdentitySources(ctx, tenantCode, orgCode)
		if err != nil {
			oidcLib.WriteError(ctx.Response(), oidcLib.NewProtocolError(oidcLib.ErrServerError, "identity sources failed", 500))
			return nil
		}
		ctx.Response().Header().Set("Cache-Control", "public, max-age=30")
		return ctx.JSON(nethttp.StatusOK, map[string]any{"items": items, "total": len(items)})
	})

	// ── 授权同意页(非协议端点;GET 展示,POST 处理)──
	r.GET(strings.TrimPrefix(oidcLib.PathConsent, "/"), func(ctx kratoshttp.Context) error {
		return handleConsentPage(ctx, oidcService)
	})
	r.POST(strings.TrimPrefix(oidcLib.PathConsent, "/"), func(ctx kratoshttp.Context) error {
		return handleConsentSubmit(ctx, oidcService)
	})

	// ── token(后端直连,表单)──
	r.POST(strings.TrimPrefix(oidcLib.PathToken, "/"), func(ctx kratoshttp.Context) error {
		form := ctx.Form()
		clientID, clientSecret := form.Get("client_id"), form.Get("client_secret")
		// RFC 6749 §2.3.1：允许 HTTP Basic 客户端认证（client_secret_basic）。
		if clientID == "" {
			if u, p, ok := ctx.Request().BasicAuth(); ok {
				clientID, clientSecret = u, p
			}
		}
		req := &service.TokenRequest{
			GrantType:    form.Get("grant_type"),
			Code:         form.Get("code"),
			RedirectURI:  form.Get("redirect_uri"),
			ClientID:     clientID,
			ClientSecret: clientSecret,
			CodeVerifier: form.Get("code_verifier"),
			RefreshToken: form.Get("refresh_token"),
			DeviceCode:   form.Get("device_code"),
			AuthReqID:    form.Get("auth_req_id"),

			// RFC 8693 Token Exchange
			SubjectToken:       form.Get("subject_token"),
			SubjectTokenType:   form.Get("subject_token_type"),
			RequestedTokenType: form.Get("requested_token_type"),
			Audience:           form.Get("audience"),
			Scope:              form.Get("scope"),
			Resource:           form.Get("resource"),
		}

		if req.GrantType == oidcLib.GrantTypeDeviceCode {
			resp, derr := oidcService.PollDeviceFlow(ctx, req.DeviceCode)
			if derr != nil {
				oidcLib.WriteError(ctx.Response(), derr)
				return nil
			}
			oidcLib.WriteTokenResponse(ctx.Response(), resp)
			return nil
		}

		// ── CIBA 轮询（OpenID CIBA Core §7.3.1;grant_type 固定 URN）──
		if req.GrantType == oidcLib.GrantTypeCiba {
			resp, cerr := oidcService.PollCiba(ctx, req.AuthReqID)
			if cerr != nil {
				oidcLib.WriteError(ctx.Response(), cerr)
				return nil
			}
			oidcLib.WriteTokenResponse(ctx.Response(), resp)
			return nil
		}

		resp, perr := oidcService.ExchangeAuthorizationCode(ctx, req)
		if perr != nil {
			oidcLib.WriteError(ctx.Response(), perr)
			return nil
		}
		oidcLib.WriteTokenResponse(ctx.Response(), resp)
		return nil
	})

	// ── 推送授权请求(RFC 9126;客户端认证后先行 POST 授权参数,发放一次性
	// request_uri,浏览器随后以 /authorize?request_uri= 续走原链路)──
	r.POST(strings.TrimPrefix(oidcLib.PathPAR, "/"), func(ctx kratoshttp.Context) error {
		form := ctx.Form()
		clientID, clientSecret := form.Get("client_id"), form.Get("client_secret")
		// RFC 9126 §2.1：client_secret_basic 同样支持
		if clientID == "" || form.Get("client_secret") == "" {
			if id, sec, ok := basicClientCredentials(ctx.Request().Header.Get("Authorization")); ok {
				if clientID == "" {
					clientID = id
				}
				if form.Get("client_secret") == "" {
					clientSecret = sec
				}
			}
		}
		uri, expiresIn, perr := oidcService.PushedAuthorize(ctx, clientID, clientSecret, form)
		if perr != nil {
			oidcLib.WriteError(ctx.Response(), perr)
			return nil
		}
		ctx.Response().Header().Set("Content-Type", "application/json")
		ctx.Response().Header().Set("Cache-Control", "no-store")
		return ctx.JSON(nethttp.StatusCreated, map[string]any{
			"request_uri": uri,
			"expires_in":  expiresIn,
		})
	})
	// ── device authorization(RFC 8628 §3.1:设备端发起)──
	r.POST(strings.TrimPrefix(oidcLib.PathDevice+"/authorize", "/"), func(ctx kratoshttp.Context) error {
		form := ctx.Form()
		clientID, scope := form.Get("client_id"), form.Get("scope")
		if clientID == "" {
			oidcLib.WriteError(ctx.Response(), oidcLib.NewProtocolError(oidcLib.ErrInvalidRequest, "client_id is required", 400))
			return nil
		}
		start, err := oidcService.StartDeviceFlow(ctx, clientID, scope)
		if err != nil {
			oidcLib.WriteError(ctx.Response(), oidcLib.NewProtocolError(oidcLib.ErrInvalidClient, "unknown client", 401))
			return nil
		}
		ctx.Response().Header().Set("Content-Type", "application/json")
		return ctx.JSON(nethttp.StatusOK, start)
	})

	// ── device 验证/批准页(RFC 8628 §3.3;需会话)──
	r.GET(strings.TrimPrefix(oidcLib.PathDevice, "/"), func(ctx kratoshttp.Context) error {
		userCode := ctx.Request().URL.Query().Get("user_code")
		// 会话检查
		var sess *service.OidcSession
		if c, err := ctx.Request().Cookie(sessionCookieName); err == nil {
			sess = oidcService.GetSession(ctx, c.Value)
		}
		if sess == nil {
			// 无会话:跳到登录页并带回 user_code（登录后重进本页）
			ctx.Response().Header().Set("Location", oidcLib.PathLogin+"?user_code="+userCode)
			ctx.Response().WriteHeader(nethttp.StatusFound)
			return nil
		}
		html := renderDeviceApprovePage(sess.Username, userCode)
		ctx.Response().Header().Set("Content-Type", "text/html; charset=utf-8")
		ctx.Response().Header().Set("Cache-Control", "no-store")
		ctx.Response().WriteHeader(nethttp.StatusOK)
		_, _ = ctx.Response().Write([]byte(html))
		return nil
	})

	r.POST(strings.TrimPrefix(oidcLib.PathDevice+"/approve", "/"), func(ctx kratoshttp.Context) error {
		form := ctx.Form()
		userCode, action := form.Get("user_code"), form.Get("action")
		var sess *service.OidcSession
		if c, err := ctx.Request().Cookie(sessionCookieName); err == nil {
			sess = oidcService.GetSession(ctx, c.Value)
		}
		if sess == nil {
			ctx.Response().Header().Set("Location", oidcLib.PathDevice+"?user_code="+userCode)
			ctx.Response().WriteHeader(nethttp.StatusFound)
			return nil
		}
		userID, tenantID := sess.UserID, sess.TenantID
		roleCodes := oidcService.ListRoleCodesFor(ctx, userID)

		if action == "deny" {
			_ = oidcService.DenyDeviceCode(ctx, userCode)
		} else {
			if err := oidcService.ApproveDeviceCode(ctx, userCode, userID, tenantID, roleCodes); err != nil {
				oidcLib.WriteError(ctx.Response(), oidcLib.NewProtocolError(oidcLib.ErrInvalidRequest, err.Error(), 400))
				return nil
			}
		}
		// 回一个简短结果页
		msg := "Device approved. You may close this window."
		if action == "deny" {
			msg = "Device denied. You may close this window."
		}
		html := renderDeviceResultPage(msg)
		ctx.Response().Header().Set("Content-Type", "text/html; charset=utf-8")
		ctx.Response().WriteHeader(nethttp.StatusOK)
		_, _ = ctx.Response().Write([]byte(html))
		return nil
	})

	// ── CIBA 后通道授权（OpenID CIBA Core）──
	// bc-authorize:client 认证 + login_hint 定位用户 → auth_req_id(poll 投递);
	// 确认页:login_hint 本人在已登录会话里批准/拒绝;token 端点轮询见上。
	r.POST(strings.TrimPrefix(oidcLib.PathCiba, "/"), func(ctx kratoshttp.Context) error {
		form := ctx.Form()
		clientID, clientSecret := form.Get("client_id"), form.Get("client_secret")
		// client_secret_basic 同样支持(与 token/PAR 端点同款)
		if clientID == "" || form.Get("client_secret") == "" {
			if id, sec, ok := basicClientCredentials(ctx.Request().Header.Get("Authorization")); ok {
				if clientID == "" {
					clientID = id
				}
				if form.Get("client_secret") == "" {
					clientSecret = sec
				}
			}
		}
		start, perr := oidcService.StartCiba(ctx, clientID, clientSecret, form)
		if perr != nil {
			oidcLib.WriteError(ctx.Response(), perr)
			return nil
		}
		ctx.Response().Header().Set("Content-Type", "application/json")
		ctx.Response().Header().Set("Cache-Control", "no-store")
		return ctx.JSON(nethttp.StatusOK, start)
	})

	// ── CIBA 确认页(非协议端点;需会话,且为 login_hint 本人)──
	r.GET(strings.TrimPrefix(oidcLib.PathCibaApproval, "/"), func(ctx kratoshttp.Context) error {
		authReqID := ctx.Request().URL.Query().Get("auth_req_id")
		var sess *service.OidcSession
		if c, err := ctx.Request().Cookie(sessionCookieName); err == nil {
			sess = oidcService.GetSession(ctx, c.Value)
		}
		if sess == nil {
			// 无会话:跳登录页带回 auth_req_id(登录后重进本页,回环见 handleLogin 的 ciba 分支)
			ctx.Response().Header().Set("Location", oidcLib.PathLogin+"?ciba="+url.QueryEscape(authReqID))
			ctx.Response().WriteHeader(nethttp.StatusFound)
			return nil
		}
		appName, scope, bindingMessage, perr := oidcService.CibaApprovalInfo(ctx, authReqID, sess.UserID)
		if perr != nil {
			html := renderCibaErrorPage("Authorization request not found, expired, or not addressed to you.")
			ctx.Response().Header().Set("Content-Type", "text/html; charset=utf-8")
			ctx.Response().Header().Set("Cache-Control", "no-store")
			ctx.Response().WriteHeader(nethttp.StatusOK)
			_, _ = ctx.Response().Write([]byte(html))
			return nil
		}
		html := renderCibaApprovePage(sess.Username, appName, scope, bindingMessage, authReqID)
		ctx.Response().Header().Set("Content-Type", "text/html; charset=utf-8")
		ctx.Response().Header().Set("Cache-Control", "no-store")
		ctx.Response().WriteHeader(nethttp.StatusOK)
		_, _ = ctx.Response().Write([]byte(html))
		return nil
	})

	r.POST(strings.TrimPrefix(oidcLib.PathCibaApproval+"/approve", "/"), func(ctx kratoshttp.Context) error {
		form := ctx.Form()
		authReqID, action := form.Get("auth_req_id"), form.Get("action")
		var sess *service.OidcSession
		if c, err := ctx.Request().Cookie(sessionCookieName); err == nil {
			sess = oidcService.GetSession(ctx, c.Value)
		}
		if sess == nil {
			ctx.Response().Header().Set("Location", oidcLib.PathCibaApproval+"?auth_req_id="+url.QueryEscape(authReqID))
			ctx.Response().WriteHeader(nethttp.StatusFound)
			return nil
		}
		var err error
		if action == "deny" {
			err = oidcService.DenyCiba(ctx, authReqID, sess.UserID)
		} else {
			roleCodes := oidcService.ListRoleCodesFor(ctx, sess.UserID)
			err = oidcService.ApproveCiba(ctx, authReqID, sess.UserID, sess.TenantID, roleCodes)
		}
		if err != nil {
			html := renderCibaErrorPage(err.Error())
			ctx.Response().Header().Set("Content-Type", "text/html; charset=utf-8")
			ctx.Response().WriteHeader(nethttp.StatusOK)
			_, _ = ctx.Response().Write([]byte(html))
			return nil
		}
		msg := "Authorization approved. The client will receive tokens on its next poll."
		if action == "deny" {
			msg = "Authorization denied. The client will be informed on its next poll."
		}
		html := renderCibaResultPage(msg)
		ctx.Response().Header().Set("Content-Type", "text/html; charset=utf-8")
		ctx.Response().WriteHeader(nethttp.StatusOK)
		_, _ = ctx.Response().Write([]byte(html))
		return nil
	})

	// ── introspection(RFC 7662:client 认证后自检令牌)──
	r.POST(strings.TrimPrefix(oidcLib.PathIntrospection, "/"), func(ctx kratoshttp.Context) error {
		form := ctx.Form()
		clientID, clientSecret := form.Get("client_id"), form.Get("client_secret")
		if clientID == "" {
			if u, p, ok := ctx.Request().BasicAuth(); ok {
				clientID, clientSecret = u, p
			}
		}
		token := form.Get("token")
		// RFC 7662 §2.1 参数名固定为 token：按形态分派(JWT→access / 其余→refresh)
		req := &service.TokenRequest{
			ClientID:     clientID,
			ClientSecret: clientSecret,
		}
		if strings.Count(token, ".") == 2 {
			req.AccessToken = token
		} else {
			req.RefreshToken = token
		}

		out, perr := oidcService.IntrospectToken(ctx, req)
		if perr != nil {
			oidcLib.WriteError(ctx.Response(), perr)
			return nil
		}
		ctx.Response().Header().Set("Content-Type", "application/json")
		return ctx.JSON(nethttp.StatusOK, out)
	})

	// ── revocation(RFC 7009:client 认证后吊销令牌;无论命中与否一律 200 空体)──
	r.POST(strings.TrimPrefix(oidcLib.PathRevoke, "/"), func(ctx kratoshttp.Context) error {
		form := ctx.Form()
		clientID, clientSecret := form.Get("client_id"), form.Get("client_secret")
		if clientID == "" {
			if u, p, ok := ctx.Request().BasicAuth(); ok {
				clientID, clientSecret = u, p
			}
		}
		if perr := oidcService.RevokeToken(ctx, clientID, clientSecret, form.Get("token"), form.Get("token_type_hint")); perr != nil {
			oidcLib.WriteError(ctx.Response(), perr)
			return nil
		}
		ctx.Response().Header().Set("Cache-Control", "no-store")
		ctx.Response().WriteHeader(nethttp.StatusOK)
		return nil
	})

	// ── userinfo(Bearer)──
	r.GET(strings.TrimPrefix(oidcLib.PathUserinfo, "/"), func(ctx kratoshttp.Context) error {
		bearer := strings.TrimPrefix(ctx.Request().Header.Get("Authorization"), "Bearer ")
		// mTLS 证书绑定（RFC 8705 §3）：绑定了证书的令牌必须携带同一证书。
		// 证书由 mTLS 终结代理经转发头提供；未提供时拒绝。
		rctx := ctx.Request().Context()
		// 证书来源:网关转发头优先;TLS 直连(不经网关终结)时兜底 r.TLS。
		if thumb, cerr := oidcLib.ClientCertThumbprintFromHeaders(ctx.Request().Header.Get); cerr == nil {
			rctx = oidcLib.WithClientCertThumbprint(rctx, thumb)
		} else if thumb, terr := oidcLib.ClientCertThumbprintFromTLS(ctx.Request().TLS); terr == nil {
			rctx = oidcLib.WithClientCertThumbprint(rctx, thumb)
		}
		info, perr := oidcService.GetUserinfoByAccessToken(rctx, bearer)
		if perr != nil {
			oidcLib.WriteError(ctx.Response(), perr)
			return nil
		}
		ctx.Response().Header().Set("Content-Type", "application/json")
		return ctx.JSON(nethttp.StatusOK, info)
	})

	// ── logout(RP 发起的单点登出,简化版:清 IAM 会话)──
	r.GET(strings.TrimPrefix(oidcLib.PathLogout, "/"), func(ctx kratoshttp.Context) error {
		// Front-Channel Logout（OIDC Front-Channel Logout 1.0）：清会话前取会话
		// 的已授权应用清单，逐个渲染 iframe 指向其 frontchannel_logout_uri
		// （带 iss/sid 参数）；RP 页面收到消息即自行清理本地登录态。
		sessID := ""
		var sess *service.OidcSession
		if c, err := ctx.Request().Cookie(sessionCookieName); err == nil && c.Value != "" {
			sessID = c.Value
			sess = oidcService.GetSession(ctx, c.Value)
			oidcService.DeleteSession(ctx, c.Value)
		}
		nethttp.SetCookie(ctx.Response(), &nethttp.Cookie{
			Name:     sessionCookieName,
			Value:    "",
			Path:     "/",
			MaxAge:   -1,
			HttpOnly: true,
			Secure:   cookieSecure(),
			SameSite: nethttp.SameSiteLaxMode,
		})
		nethttp.SetCookie(ctx.Response(), &nethttp.Cookie{
			Name:     sessionStateCookieName,
			Value:    "",
			Path:     "/",
			MaxAge:   -1,
			HttpOnly: false,
			Secure:   cookieSecure(),
			SameSite: nethttp.SameSiteLaxMode,
		})

		frames := ""
		if sess != nil && len(sess.ClientIDs) > 0 {
			for _, clientID := range sess.ClientIDs {
				app, aerr := oidcService.GetApplicationByClientID(ctx, clientID)
				if aerr != nil || app == nil {
					continue
				}
				uri := ""
				if app.FrontchannelLogoutURI != nil {
					uri = strings.TrimSpace(*app.FrontchannelLogoutURI)
				}
				if uri == "" {
					continue
				}
				sep := "?"
				if strings.Contains(uri, "?") {
					sep = "&"
				}
				frames += fmt.Sprintf("<iframe style=\"display:none\" src=\"%s%siss=%s&sid=%s\"></iframe>\n",
					html.EscapeString(uri), html.EscapeString(sep),
					url.QueryEscape(oidcService.Issuer()),
					url.QueryEscape(sessID))
			}
		}
		if frames != "" {
			page := fmt.Sprintf(`<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>Signed out</title></head>
<body><p>You have been signed out.</p>%s</body></html>`, frames)
			ctx.Response().Header().Set("Content-Type", "text/html; charset=utf-8")
			ctx.Response().Header().Set("Cache-Control", "no-store")
			ctx.Response().WriteHeader(nethttp.StatusOK)
			_, _ = ctx.Response().Write([]byte(page))
			return nil
		}
		ctx.Response().Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = ctx.Response().Write([]byte("signed out"))
		return nil
	})

	return srv
}

const sessionCookieName = "IAM_OIDC_SESSION"

// sessionStateCookieName 会话状态镜像 cookie（非 HttpOnly,check_session_iframe
// 的 JS 判定源——主会话 cookie 对 JS 不可见）。值为 sid 本体：非凭据（凭据在
// HttpOnly 主 cookie），泄露无直接风险。
const sessionStateCookieName = "IAM_OIDC_SESSION_STATE"

// clientIP 取真实客户端 IP(会话管理面展示;反代场景信任 X-Forwarded-For 首段)。
func clientIP(ctx kratoshttp.Context) string {
	if xff := ctx.Request().Header.Get("X-Forwarded-For"); xff != "" {
		if first, _, ok := strings.Cut(xff, ","); ok {
			return strings.TrimSpace(first)
		}
		return strings.TrimSpace(xff)
	}
	host, _, err := net.SplitHostPort(ctx.Request().RemoteAddr)
	if err != nil {
		return ctx.Request().RemoteAddr
	}
	return host
}

// authMethodLabel 登录方式标签(会话列表展示用)。
func authMethodLabel(withMfa bool) string {
	if withMfa {
		return "password+totp"
	}
	return "password"
}

// cookieSecureOverride 由 configs/authenticator.yaml 的 authenticator.cookie.secure
// 设置（nil 表示未配置，回落到环境变量 IAM_COOKIE_SECURE）。
var cookieSecureOverride *bool

// cookieSecure 生产(HTTPS)为 true;本地明文 HTTP 冒烟需 false。
// 优先取 authenticator.cookie.secure；未配置时由环境变量 IAM_COOKIE_SECURE 兜底
// （"1"/"true" 开启），默认关闭以兼容本地开发（部署文档强调生产必须 HTTPS）。
func cookieSecure() bool {
	if cookieSecureOverride != nil {
		return *cookieSecureOverride
	}
	switch strings.ToLower(strings.TrimSpace(os.Getenv("IAM_COOKIE_SECURE"))) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// handleAuthorize 授权端点:校验 → 无会话跳登录页(参数透传) → 有会话发码回调。
func handleAuthorize(ctx kratoshttp.Context, oidcService *service.OidcService) error {
	// RFC 9126：request_uri 模式——换出 PAR 存储的授权参数作为本次授权的全部入参
	// （带 request_uri 时忽略 query 上的其他参数，防参数走私）。
	params := ctx.Query()
	if ru := params.Get("request_uri"); ru != "" {
		stored, perr := oidcService.ConsumePushedAuthorize(ctx, ru)
		if perr != nil {
			oidcLib.WriteError(ctx.Response(), oidcLib.NewProtocolError(oidcLib.ErrInvalidRequest, "invalid or expired request_uri", 400))
			return nil
		}
		params = stored
	}
	req := &service.AuthorizeRequest{
		ClientID:            params.Get("client_id"),
		RedirectURI:         params.Get("redirect_uri"),
		ResponseType:        params.Get("response_type"),
		Scope:               params.Get("scope"),
		State:               params.Get("state"),
		Nonce:               params.Get("nonce"),
		CodeChallenge:       params.Get("code_challenge"),
		CodeChallengeMethod: params.Get("code_challenge_method"),
	}

	// 错误回跳策略:回调已过白名单(redirectTrusted)才允许把 error 带回回调;
	// 否则一律直接 400——绝不向未验证的地址跳转(open redirect 防线)。
	redirectTrusted, perr := oidcService.ValidateAuthorize(ctx, req)
	if perr != nil {
		if redirectTrusted {
			return redirectToClient(ctx, req, perr)
		}
		oidcLib.WriteError(ctx.Response(), perr)
		return nil
	}

	// 会话判定:有会话直接发码;无会话跳登录页
	var sess *service.OidcSession
	var sessID string
	if c, err := ctx.Request().Cookie(sessionCookieName); err == nil {
		sessID = c.Value
		sess = oidcService.GetSession(ctx, sessID)
	}
	if sess == nil {
		// authorize 参数经查询串透传到登录页(login GET → POST 隐藏字段接力)
		ctx.Response().Header().Set("Location", oidcLib.PathLogin+"?"+ctx.Request().URL.RawQuery)
		ctx.Response().WriteHeader(nethttp.StatusFound)
		return nil
	}

	// 会话活跃度打点(会话管理面按最后活跃排序)
	oidcService.TouchSession(ctx, sess, sessID)

	// 同意判定:首次授权 / scope 扩大 / prompt=consent 时先问用户
	prompt := ctx.Query().Get("prompt")
	if needed, cerr := oidcService.ConsentRequired(ctx, sess.TenantID, sess.UserID, req, prompt); cerr != nil {
		oidcLib.WriteError(ctx.Response(), oidcLib.NewProtocolError(oidcLib.ErrServerError, "check consent failed", nethttp.StatusInternalServerError))
		return nil
	} else if needed {
		if strings.Contains(prompt, "none") {
			// prompt=none 表示调用方不允许任何交互,需要同意时按规范回 interaction_required
			return redirectToClient(ctx, req, oidcLib.NewProtocolError(oidcLib.ErrInteractionRequired, "consent required", nethttp.StatusBadRequest))
		}
		ctx.Response().Header().Set("Location", oidcLib.PathConsent+"?"+ctx.Request().URL.RawQuery)
		ctx.Response().WriteHeader(nethttp.StatusFound)
		return nil
	}

	code, err := oidcService.IssueAuthorizationCode(ctx, req, sess.UserID, sessID)
	if err != nil {
		oidcLib.WriteError(ctx.Response(), oidcLib.NewProtocolError(oidcLib.ErrServerError, "issue code failed", nethttp.StatusInternalServerError))
		return nil
	}
	// 记录本会话授权过的 client（front/back-channel logout 与「我的授权应用」依赖；
	// consent 重入路径此前漏记，导致登出通知清单为空）
	oidcService.RecordClientAuthorized(ctx, sessID, req.ClientID)
	return redirectWithCode(ctx, req, code)
}

// handleLogin 处理登录表单:验证 → 种会话 → 继续授权流(发码回调)。
func handleLogin(ctx kratoshttp.Context, oidcService *service.OidcService, brandingService *service.BrandingService) error {
	// authorize 参数从查询串或表单透传(登录页 GET→POST 接力)
	q := ctx.Request().URL.RawQuery
	if q == "" {
		q = strings.TrimPrefix(ctx.Request().Header.Get("Referer"), "")
	}
	av, _ := url.ParseQuery(q)

	getParam := func(key string) string {
		if v := av.Get(key); v != "" {
			return v
		}
		return ctx.Form().Get(key)
	}

	// ── 协议端点登录回环:Device Flow(RFC 8628 §3.3)/SAML IdP/CAS/CIBA 四条
	// 「无 authorize 参数、登录成功后回原端点续走」的链路共用本前置分支。
	// 回跳映射:user_code → 设备批准页;saml_sso=1 → /saml/v2/sso(查询串
	// SAMLRequest/RelayState/Sig… 原样接力);cas=1 → /cas/login;
	// ciba=<auth_req_id> → CIBA 确认页。均不走 authorize 发码链。
	var backURL string
	switch {
	case getParam("user_code") != "":
		backURL = oidcLib.PathDevice + "?user_code=" + url.QueryEscape(getParam("user_code"))
	case getParam("saml_sso") == "1":
		backURL = "/saml/v2/sso?" + ctx.Request().URL.RawQuery
	case getParam("cas") == "1":
		backURL = "/cas/login?" + ctx.Request().URL.RawQuery
	case getParam("ciba") != "":
		backURL = oidcLib.PathCibaApproval + "?auth_req_id=" + url.QueryEscape(getParam("ciba"))
	}
	if backURL != "" {
		username := ctx.Form().Get("username")
		password := ctx.Form().Get("password")
		mfaCode := ctx.Form().Get("mfa_code")

		userID, mfaRequired, lerr := oidcService.VerifyLoginForm(ctx, username, password, mfaCode)
		if lerr != nil {
			// 与 authorize 链同款防枚举文案;动态码阶段留在动态码页(密码隐藏字段接力)
			const msg = "用户名、密码或动态码错误，或账号无权访问"
			if mfaCode != "" {
				return renderMfaLoginPage(ctx, brandingService, ensureMfaParam(ctx.Request().URL.RawQuery, true), username, password, msg)
			}
			return renderLoginPage(ctx, brandingService, ctx.Request().URL.RawQuery, msg)
		}
		if mfaRequired {
			return renderMfaLoginPage(ctx, brandingService, ensureMfaParam(ctx.Request().URL.RawQuery, true), username, password, "")
		}

		sid, serr := oidcService.CreateSession(ctx, userID, 0, username, service.SessionMeta{
			UserAgent:  ctx.Request().Header.Get("User-Agent"),
			IP:         clientIP(ctx),
			AuthMethod: authMethodLabel(mfaCode != ""),
		})
		if serr != nil {
			oidcLib.WriteError(ctx.Response(), oidcLib.NewProtocolError(oidcLib.ErrServerError, "create session failed", nethttp.StatusInternalServerError))
			return nil
		}
		nethttp.SetCookie(ctx.Response(), &nethttp.Cookie{
			Name:     sessionCookieName,
			Value:    sid,
			Path:     "/",
			MaxAge:   int((8 * time.Hour).Seconds()),
			HttpOnly: true,
			Secure:   cookieSecure(),
			SameSite: nethttp.SameSiteLaxMode,
		})
		// 会话状态镜像 cookie（非 HttpOnly）：check_session_iframe 的 JS 判定源。
		nethttp.SetCookie(ctx.Response(), &nethttp.Cookie{
			Name:     sessionStateCookieName,
			Value:    sid,
			Path:     "/",
			MaxAge:   int((8 * time.Hour).Seconds()),
			HttpOnly: false,
			Secure:   cookieSecure(),
			SameSite: nethttp.SameSiteLaxMode,
		})
		ctx.Response().Header().Set("Location", backURL)
		ctx.Response().WriteHeader(nethttp.StatusFound)
		return nil
	}

	req := &service.AuthorizeRequest{
		ClientID:            getParam("client_id"),
		RedirectURI:         getParam("redirect_uri"),
		ResponseType:        getParam("response_type"),
		Scope:               getParam("scope"),
		State:               getParam("state"),
		Nonce:               getParam("nonce"),
		CodeChallenge:       getParam("code_challenge"),
		CodeChallengeMethod: getParam("code_challenge_method"),
	}

	if _, perr := oidcService.ValidateAuthorize(ctx, req); perr != nil {
		oidcLib.WriteError(ctx.Response(), perr)
		return nil
	}

	username := ctx.Form().Get("username")
	password := ctx.Form().Get("password")
	mfaCode := ctx.Form().Get("mfa_code")

	userID, mfaRequired, err := oidcService.VerifyLoginForm(ctx, username, password, mfaCode)
	if err != nil {
		// 统一错误文案(防账号枚举)。密码阶段回到密码页;动态码阶段留在动态码页
		// (密码经隐藏字段接力,否则用户得从密码重输),并带上错误提示。
		const msg = "用户名、密码或动态码错误，或账号无权访问"
		if mfaCode != "" {
			return renderMfaLoginPage(ctx, brandingService, ensureMfaParam(ctx.Request().URL.RawQuery, true), username, password, msg)
		}
		return renderLoginPage(ctx, brandingService, ctx.Request().URL.RawQuery, msg)
	}
	if mfaRequired {
		// 二段式:要求补全动态码(表单追加 &mfa=1;密码经隐藏字段接力,不落存储)
		q := ensureMfaParam(ctx.Request().URL.RawQuery, true)
		return renderMfaLoginPage(ctx, brandingService, q, username, password, "")
	}

	// 会话:tenant 取用户归属(查询略——userinfo/令牌签发时再带 tenant,
	// 这里以登录用户 ID 建会话即可,tenant 在 token 兑换时按用户行回填)。
	sid, err := oidcService.CreateSession(ctx, userID, 0, username, service.SessionMeta{
		UserAgent:  ctx.Request().Header.Get("User-Agent"),
		IP:         clientIP(ctx),
		AuthMethod: authMethodLabel(mfaCode != ""),
	})
	if err != nil {
		oidcLib.WriteError(ctx.Response(), oidcLib.NewProtocolError(oidcLib.ErrServerError, "create session failed", nethttp.StatusInternalServerError))
		return nil
	}
	nethttp.SetCookie(ctx.Response(), &nethttp.Cookie{
		Name:     sessionCookieName,
		Value:    sid,
		Path:     "/",
		MaxAge:   int((8 * time.Hour).Seconds()),
		HttpOnly: true,
		Secure:   cookieSecure(),
		SameSite: nethttp.SameSiteLaxMode,
	})
	// 会话状态镜像 cookie（非 HttpOnly）：check_session_iframe 的 JS 判定源。
	nethttp.SetCookie(ctx.Response(), &nethttp.Cookie{
		Name:     sessionStateCookieName,
		Value:    sid,
		Path:     "/",
		MaxAge:   int((8 * time.Hour).Seconds()),
		HttpOnly: false,
		Secure:   cookieSecure(),
		SameSite: nethttp.SameSiteLaxMode,
	})

	// 同意判定：首次登录后可能仍需同意授权。会话已种（cookie 已下发），
	// 跳同意页后用户同意会回到 authorize 端点重入，那时会话已在，直接发码。
	if needed, cerr := oidcService.ConsentRequired(ctx, 0, userID, req, ctx.Form().Get("prompt")); cerr != nil {
		oidcLib.WriteError(ctx.Response(), oidcLib.NewProtocolError(oidcLib.ErrServerError, "check consent failed", nethttp.StatusInternalServerError))
		return nil
	} else if needed {
		ctx.Response().Header().Set("Location", oidcLib.PathConsent+"?"+ctx.Request().URL.RawQuery)
		ctx.Response().WriteHeader(nethttp.StatusFound)
		return nil
	}

	code, err := oidcService.IssueAuthorizationCode(ctx, req, userID, sid)
	if err != nil {
		oidcLib.WriteError(ctx.Response(), oidcLib.NewProtocolError(oidcLib.ErrServerError, "issue code failed", nethttp.StatusInternalServerError))
		return nil
	}
	// 记录授权过的 client(登出时 back-channel 通知)。
	// 注意:首次登录请求尚无会话 cookie,直接用 CreateSession 的 sid。
	oidcService.RecordClientAuthorized(ctx, sid, req.ClientID)
	return redirectWithCode(ctx, req, code)
}

// redirectWithCode 发码回调:redirect_uri?code=...&state=...(RFC 6749 §4.1.2)。
func redirectWithCode(ctx kratoshttp.Context, req *service.AuthorizeRequest, code string) error {
	u, _ := url.Parse(req.RedirectURI)
	q := u.Query()
	q.Set("code", code)
	if req.State != "" {
		q.Set("state", req.State)
	}
	u.RawQuery = q.Encode()
	ctx.Response().Header().Set("Cache-Control", "no-store")
	ctx.Response().Header().Set("Location", u.String())
	ctx.Response().WriteHeader(nethttp.StatusFound)
	return nil
}

// redirectToClient 参数级错误回回调:error + state(不经 error_description,防泄露)。
func redirectToClient(ctx kratoshttp.Context, req *service.AuthorizeRequest, perr *oidcLib.ProtocolError) error {
	// 仅在 redirectTrusted(回调已过白名单)时被调用
	u, err := url.Parse(req.RedirectURI)
	if err != nil {
		oidcLib.WriteError(ctx.Response(), perr)
		return nil
	}
	q := u.Query()
	q.Set("error", perr.Code)
	if req.State != "" {
		q.Set("state", req.State)
	}
	u.RawQuery = q.Encode()
	ctx.Response().Header().Set("Cache-Control", "no-store")
	ctx.Response().Header().Set("Location", u.String())
	ctx.Response().WriteHeader(nethttp.StatusFound)
	return nil
}

// renderMfaLoginPage 渲染动态码补全页(密码经隐藏字段接力,一次性提交)。
func renderMfaLoginPage(ctx kratoshttp.Context, brandingService *service.BrandingService, query, username, password, errMsg string) error {
	errHTML := ""
	if errMsg != "" {
		errHTML = `<div class="error">` + htmlEscape(errMsg) + `</div>`
	}
	title, logoHTML := resolveBrandTitle(ctx, brandingService)
	html := fmt.Sprintf(mfaPageTemplate,
		htmlEscape(title),
		logoHTML,
		htmlEscape(title),
		htmlEscape("?"+query),
		htmlEscape(username),
		htmlEscape(password),
		errHTML,
	)
	ctx.Response().Header().Set("Content-Type", "text/html; charset=utf-8")
	ctx.Response().Header().Set("Cache-Control", "no-store")
	ctx.Response().WriteHeader(nethttp.StatusOK)
	_, _ = ctx.Response().Write([]byte(html))
	return nil
}

// ensureMfaParam 保证查询串带 mfa=1 标记(登录页据此展示动态码输入框)。
func ensureMfaParam(query string, force bool) string {
	if !force {
		return query
	}
	if strings.Contains(query, "mfa=1") {
		return query
	}
	if strings.Contains(query, "mfa=") {
		return query
	}
	if query == "" {
		return "mfa=1"
	}
	return query + "&mfa=1"
}

// mfaPageTemplate TOTP 动态码页(第二步骤;密码经隐藏字段一次性接力)。
const mfaPageTemplate = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>%s - 动态码</title>
<style>
  body { font-family: -apple-system, "Segoe UI", "Microsoft YaHei", sans-serif;
         background: #f0f2f5; display: flex; align-items: center; justify-content: center;
         min-height: 100vh; margin: 0; }
  .card { background: #fff; border-radius: 8px; box-shadow: 0 2px 12px rgba(0,0,0,.08);
          padding: 36px 32px; width: 320px; }
  .brand { display: flex; align-items: center; gap: 10px; margin-bottom: 8px; }
  .brand img { height: 32px; width: auto; max-width: 120px; object-fit: contain; }
  h1 { font-size: 18px; margin: 0; color: #1f2329; }
  p.sub { font-size: 12px; color: #86909c; margin: 0 0 24px; }
  label { display: block; font-size: 13px; color: #4e5969; margin: 12px 0 6px; }
  input { width: 100%%; box-sizing: border-box; padding: 10px 12px; border: 1px solid #dcdfe6;
          border-radius: 6px; font-size: 14px; letter-spacing: 6px; }
  input:focus { outline: none; border-color: #165dff; }
  button { width: 100%%; margin-top: 20px; padding: 10px; background: #165dff; color: #fff;
           border: none; border-radius: 6px; font-size: 14px; cursor: pointer; }
  button:hover { background: #0e42d2; }
  .error { color: #f53f3f; font-size: 13px; margin-top: 12px; }
</style>
</head>
<body>
<div class="card">
  <div class="brand">%s<h1>%s</h1></div>
  <p class="sub">请输入验证器 App 中的 6 位动态码</p>
  <form method="post" action="/oauth2/v2/login%s">
    <input type="hidden" name="username" value="%s">
    <input type="hidden" name="password" value="%s">
    <label for="mfa_code">动态码</label>
    <input id="mfa_code" name="mfa_code" inputmode="numeric" pattern="[0-9]*" maxlength="6" required autofocus>
    <button type="submit">验 证</button>
    %s
  </form>
</div>
</body>
</html>`

// loginPageTemplate 内置登录页(社区版;企业版白标化经 pkg/branding 接缝替换)。
// 参数经 %s 回填(URL 转义由调用方完成),错误信息单独一段。
const loginPageTemplate = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>%s - 登录</title>
<style>
  body { font-family: -apple-system, "Segoe UI", "Microsoft YaHei", sans-serif;
         background: #f0f2f5; display: flex; align-items: center; justify-content: center;
         min-height: 100vh; margin: 0; }
  .card { background: #fff; border-radius: 8px; box-shadow: 0 2px 12px rgba(0,0,0,.08);
          padding: 36px 32px; width: 320px; }
  .brand { display: flex; align-items: center; gap: 10px; margin-bottom: 8px; }
  .brand img { height: 32px; width: auto; max-width: 120px; object-fit: contain; }
  h1 { font-size: 18px; margin: 0; color: #1f2329; }
  p.sub { font-size: 12px; color: #86909c; margin: 0 0 24px; }
  label { display: block; font-size: 13px; color: #4e5969; margin: 12px 0 6px; }
  input { width: 100%%; box-sizing: border-box; padding: 10px 12px; border: 1px solid #dcdfe6;
          border-radius: 6px; font-size: 14px; }
  input:focus { outline: none; border-color: %s; }
  button { width: 100%%; margin-top: 20px; padding: 10px; background: %s; color: #fff;
           border: none; border-radius: 6px; font-size: 14px; cursor: pointer; }
  button:hover { filter: brightness(.9); }
  .error { color: #f53f3f; font-size: 13px; margin-top: 12px; }
</style>
</head>
<body>
<div class="card">
  <div class="brand">%s<h1>%s</h1></div>
  <p class="sub">%s</p>
  <form method="post" action="/oauth2/v2/login%s">
    <label for="username">用户名</label>
    <input id="username" name="username" autocomplete="username" required autofocus>
    <label for="password">密码</label>
    <input id="password" name="password" type="password" autocomplete="current-password" required>
    <button type="submit">登 录</button>
    %s
  </form>
</div>
</body>
</html>`

const (
	defaultLoginTitle = "GoWind IAM"
	defaultLoginSub   = "统一认证中心 · 请登录以继续"
	defaultLoginColor = "#165dff"
)

// resolveBrandTheme 解析登录页品牌（标题 / Logo 片段 / 主色）。
// 租户编码取 authorize 参数透传的 ?tenant=xxx，其次取 IAM_TENANT cookie；
// 解析失败或未配置时回退默认主题。
func resolveBrandTheme(ctx kratoshttp.Context, brandingService *service.BrandingService) (title, logoHTML, primary string) {
	// B2B：?org= 组织级品牌覆盖（ResolveFor；未传/未知组织静默回退租户主题）
	title = defaultLoginTitle
	primary = defaultLoginColor
	if brandingService == nil {
		return title, logoHTML, primary
	}

	tenantCode := ctx.Query().Get("tenant")
	if tenantCode == "" {
		if c, err := ctx.Request().Cookie("IAM_TENANT"); err == nil {
			tenantCode = c.Value
		}
	}
	if tenantCode == "" {
		return title, logoHTML, primary
	}

	orgCode := ctx.Request().URL.Query().Get("org")
	theme := brandingService.ResolveFor(ctx, tenantCode, orgCode)
	if theme.DisplayName != "" {
		title = theme.DisplayName
	}
	if theme.LogoURL != "" {
		logoHTML = `<img src="` + htmlEscape(theme.LogoURL) + `" alt="` + htmlEscape(title) + `">`
	}
	if theme.PrimaryColor != "" {
		primary = theme.PrimaryColor
	}
	return title, logoHTML, primary
}

// resolveBrandTitle 解析登录页品牌标题与 Logo 片段（动态码页复用）。
func resolveBrandTitle(ctx kratoshttp.Context, brandingService *service.BrandingService) (string, string) {
	title, logoHTML, _ := resolveBrandTheme(ctx, brandingService)
	return title, logoHTML
}

// renderLoginPage 渲染登录页;query 为 authorize 参数透传串,error 为提示文案。
// 品牌（租户名 / Logo / 主色）由 BrandingService 解析，失败或未配置时回退默认主题。
func renderLoginPage(ctx kratoshttp.Context, brandingService *service.BrandingService, query, errMsg string) error {
	errHTML := ""
	if errMsg != "" {
		errHTML = `<div class="error">` + htmlEscape(errMsg) + `</div>`
	}

	title, logoHTML, primary := resolveBrandTheme(ctx, brandingService)
	sub := defaultLoginSub

	// query 直接拼到 action(query 串本身来自受信 authorize 参数透传,
	// 元字符已由标准库编码;双保险做一次转义)
	action := htmlEscape("?" + query)
	html := fmt.Sprintf(loginPageTemplate,
		htmlEscape(title),
		primary,
		primary,
		logoHTML,
		htmlEscape(title),
		htmlEscape(sub),
		action,
		errHTML,
	)
	ctx.Response().Header().Set("Content-Type", "text/html; charset=utf-8")
	ctx.Response().Header().Set("Cache-Control", "no-store")
	ctx.Response().WriteHeader(nethttp.StatusOK)
	_, _ = ctx.Response().Write([]byte(html))
	return nil
}

// handleConsentPage 授权同意页：展示客户端名称与申请权限，用户点「同意」或「拒绝」。
// 拒绝时按 RFC 6749 回跳 error=access_denied。
func handleConsentPage(ctx kratoshttp.Context, oidcService *service.OidcService) error {
	req := authorizeRequestFromQuery(ctx.Request().URL.Query())
	if _, perr := oidcService.ValidateAuthorize(ctx, req); perr != nil {
		oidcLib.WriteError(ctx.Response(), perr)
		return nil
	}

	// 无会话：先回登录页，登录后再回到授权流（consent 判定会再次触发）
	var sess *service.OidcSession
	if c, err := ctx.Request().Cookie(sessionCookieName); err == nil {
		sess = oidcService.GetSession(ctx, c.Value)
	}
	if sess == nil {
		ctx.Response().Header().Set("Location", oidcLib.PathLogin+"?"+ctx.Request().URL.RawQuery)
		ctx.Response().WriteHeader(nethttp.StatusFound)
		return nil
	}

	clientName := oidcService.ClientDisplayName(ctx, req.ClientID)
	scopeItems := renderScopeItems(req.Scope)

	html := fmt.Sprintf(consentPageTemplate,
		htmlEscape(clientName),
		scopeItems,
		htmlEscape("?"+ctx.Request().URL.RawQuery),
	)
	ctx.Response().Header().Set("Content-Type", "text/html; charset=utf-8")
	ctx.Response().Header().Set("Cache-Control", "no-store")
	ctx.Response().WriteHeader(nethttp.StatusOK)
	_, _ = ctx.Response().Write([]byte(html))
	return nil
}

// handleConsentSubmit 处理同意页提交：记录同意后继续发码；拒绝则回跳 access_denied。
func handleConsentSubmit(ctx kratoshttp.Context, oidcService *service.OidcService) error {
	q := ctx.Request().URL.Query()
	req := authorizeRequestFromQuery(q)
	if _, perr := oidcService.ValidateAuthorize(ctx, req); perr != nil {
		oidcLib.WriteError(ctx.Response(), perr)
		return nil
	}

	var sess *service.OidcSession
	var sessID string
	if c, err := ctx.Request().Cookie(sessionCookieName); err == nil {
		sessID = c.Value
		sess = oidcService.GetSession(ctx, sessID)
	}
	if sess == nil {
		ctx.Response().Header().Set("Location", oidcLib.PathLogin+"?"+ctx.Request().URL.RawQuery)
		ctx.Response().WriteHeader(nethttp.StatusFound)
		return nil
	}

	// 用户点了「拒绝」：回跳 access_denied（不再询问）
	if ctx.Form().Get("decision") == "deny" {
		return redirectToClient(ctx, req, oidcLib.NewProtocolError(oidcLib.ErrAccessDenied, "user denied consent", nethttp.StatusBadRequest))
	}

	// 记录同意（含本次请求的全部 scope），随后继续原有发码流程
	if err := oidcService.GrantConsent(ctx, sess.TenantID, sess.UserID, req.ClientID, req.Scope); err != nil {
		oidcLib.WriteError(ctx.Response(), oidcLib.NewProtocolError(oidcLib.ErrServerError, "grant consent failed", nethttp.StatusInternalServerError))
		return nil
	}

	// 同意后从授权端点重入：此时 ConsentRequired 为假，直接发码。
	// 这样发码逻辑只在一处，避免与 handleAuthorize 漂移。
	ctx.Response().Header().Set("Location", oidcLib.PathAuthorize+"?"+ctx.Request().URL.RawQuery)
	ctx.Response().WriteHeader(nethttp.StatusFound)
	return nil
}

// authorizeRequestFromQuery 从查询串构造 AuthorizeRequest。
func authorizeRequestFromQuery(q url.Values) *service.AuthorizeRequest {
	return &service.AuthorizeRequest{
		ClientID:            q.Get("client_id"),
		RedirectURI:         q.Get("redirect_uri"),
		ResponseType:        q.Get("response_type"),
		Scope:               q.Get("scope"),
		State:               q.Get("state"),
		Nonce:               q.Get("nonce"),
		CodeChallenge:       q.Get("code_challenge"),
		CodeChallengeMethod: q.Get("code_challenge_method"),
	}
}

// scopeLabels scope 到中文说明的映射（同意页展示用，未命中的原样展示）。
var scopeLabels = map[string]string{
	oidcLib.ScopeOpenID:        "确认你的身份",
	oidcLib.ScopeProfile:       "读取你的基本资料（昵称、头像等）",
	oidcLib.ScopeEmail:         "读取你的邮箱地址",
	oidcLib.ScopeOfflineAccess: "在你离线时保持访问（刷新令牌）",
}

// renderScopeItems 把 scope 串渲染成同意页的权限条目。
func renderScopeItems(scope string) string {
	var b strings.Builder
	for _, f := range strings.Fields(scope) {
		label := f
		if l, ok := scopeLabels[f]; ok {
			label = l
		}
		b.WriteString(`<li><span class="scope-name">`)
		b.WriteString(htmlEscape(f))
		b.WriteString(`</span><span class="scope-desc">`)
		b.WriteString(htmlEscape(label))
		b.WriteString(`</span></li>`)
	}
	return b.String()
}

// consentPageTemplate 授权同意页。
// 拒绝按钮用表单提交 decision=deny，同意则走正常 POST。
const consentPageTemplate = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>GoWind IAM - 授权确认</title>
<style>
  body { font-family: -apple-system, "Segoe UI", "Microsoft YaHei", sans-serif;
         background: #f0f2f5; display: flex; align-items: center; justify-content: center;
         min-height: 100vh; margin: 0; }
  .card { background: #fff; border-radius: 8px; box-shadow: 0 2px 12px rgba(0,0,0,.08);
          padding: 36px 32px; width: 380px; }
  h1 { font-size: 18px; margin: 0 0 8px; color: #1f2329; }
  p.sub { font-size: 13px; color: #86909c; margin: 0 0 20px; line-height: 1.6; }
  p.sub b { color: #1f2329; }
  ul { list-style: none; padding: 0; margin: 0 0 24px; }
  li { padding: 10px 12px; background: #f7f8fa; border-radius: 6px; margin-bottom: 8px; }
  .scope-name { display: block; font-size: 13px; color: #1f2329; font-family: monospace; }
  .scope-desc { display: block; font-size: 12px; color: #86909c; margin-top: 2px; }
  button { width: 100%%; padding: 10px; border: none; border-radius: 6px;
           font-size: 14px; cursor: pointer; }
  .primary { background: #165dff; color: #fff; }
  .primary:hover { background: #0e42d2; }
  .ghost { background: #f2f3f5; color: #4e5969; margin-top: 10px; }
  .ghost:hover { background: #e5e6eb; }
</style>
</head>
<body>
<div class="card">
  <h1>授权确认</h1>
  <p class="sub"><b>%s</b> 申请访问你的账号，将获得以下权限：</p>
  <ul>%s</ul>
  <form method="post" action="%s">
    <button class="primary" type="submit" name="decision" value="allow">同意授权</button>
    <button class="ghost" type="submit" name="decision" value="deny">拒绝</button>
  </form>
</div>
</body>
</html>
`

// htmlEscape 最小 HTML 转义(仅登录页回填用,不引模板引擎)。
func htmlEscape(s string) string {
	r := strings.NewReplacer(
		"&", "&amp;", "<", "&lt;", ">", "&gt;",
		`"`, "&#34;", "'", "&#39;",
	)
	return r.Replace(s)
}
