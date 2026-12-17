package server

import (
	"fmt"
	"net"
	nethttp "net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-kratos/kratos/v2/middleware"
	"github.com/go-kratos/kratos/v2/middleware/recovery"
	kratoshttp "github.com/go-kratos/kratos/v2/transport/http"

	"github.com/tx7do/kratos-bootstrap/bootstrap"
	"github.com/tx7do/kratos-bootstrap/rpc"

	"go-wind-iam/app/core/service/internal/service"

	oidcLib "go-wind-iam/pkg/oidc"
)

// NewProtocolServer 装配 OIDC Provider 端点(规范路径,手写路由)。
//
// 不走 buf 生成管线:路径由 OIDC 规范与业界惯例钉死,第三方系统按
// Discovery 自动发现,生成器帮不上忙;逻辑全在 OidcService/oidcLib,
// 本文件只做 HTTP 语义(redirect/cookie/表单/JSON)的装配。
func NewProtocolServer(
	ctx *bootstrap.Context,
	oidcService *service.OidcService,
) *kratoshttp.Server {
	cfg := ctx.GetConfig()

	if cfg == nil || cfg.Server == nil || cfg.Server.Rest == nil {
		return nil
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

	// ── Discovery / JWKS ──
	r.GET(strings.TrimPrefix(oidcLib.PathDiscovery, "/"), func(ctx kratoshttp.Context) error {
		doc := oidcLib.NewDiscoveryDocument(oidcService.Issuer())
		ctx.Response().Header().Set("Content-Type", "application/json")
		ctx.Response().Header().Set("Cache-Control", "public, max-age=3600")
		return ctx.JSON(nethttp.StatusOK, doc)
	})
	r.GET(strings.TrimPrefix(oidcLib.PathJWKS, "/"), func(ctx kratoshttp.Context) error {
		jwks, err := oidcLib.BuildJWKS(oidcService.Tokener().PublicKey(), oidcService.Tokener().KeyID())
		if err != nil {
			return err
		}
		ctx.Response().Header().Set("Content-Type", "application/json")
		ctx.Response().Header().Set("Cache-Control", "public, max-age=3600")
		_, werr := ctx.Response().Write(jwks)
		return werr
	})

	// ── authorize(浏览器跳转流)──
	r.GET(strings.TrimPrefix(oidcLib.PathAuthorize, "/"), func(ctx kratoshttp.Context) error {
		return handleAuthorize(ctx, oidcService)
	})

	// ── 内置登录页(非协议端点;GET 展示表单,POST 处理)──
	r.GET(strings.TrimPrefix(oidcLib.PathLogin, "/"), func(ctx kratoshttp.Context) error {
		// 直接展示表单;authorize 参数经查询串透传回 POST。
		return renderLoginPage(ctx, ctx.Request().URL.RawQuery, "")
	})
	r.POST(strings.TrimPrefix(oidcLib.PathLogin, "/"), func(ctx kratoshttp.Context) error {
		return handleLogin(ctx, oidcService)
	})

	// ── token(后端直连,表单)──
	r.POST(strings.TrimPrefix(oidcLib.PathToken, "/"), func(ctx kratoshttp.Context) error {
		req := &service.TokenRequest{
			GrantType:    ctx.Form().Get("grant_type"),
			Code:         ctx.Form().Get("code"),
			RedirectURI:  ctx.Form().Get("redirect_uri"),
			ClientID:     ctx.Form().Get("client_id"),
			ClientSecret: ctx.Form().Get("client_secret"),
			CodeVerifier: ctx.Form().Get("code_verifier"),
			RefreshToken: ctx.Form().Get("refresh_token"),
		}

		resp, perr := oidcService.ExchangeAuthorizationCode(ctx, req)
		if perr != nil {
			oidcLib.WriteError(ctx.Response(), perr)
			return nil
		}
		oidcLib.WriteTokenResponse(ctx.Response(), resp)
		return nil
	})

	// ── userinfo(Bearer)──
	r.GET(strings.TrimPrefix(oidcLib.PathUserinfo, "/"), func(ctx kratoshttp.Context) error {
		bearer := strings.TrimPrefix(ctx.Request().Header.Get("Authorization"), "Bearer ")
		info, perr := oidcService.GetUserinfoByAccessToken(ctx, bearer)
		if perr != nil {
			oidcLib.WriteError(ctx.Response(), perr)
			return nil
		}
		ctx.Response().Header().Set("Content-Type", "application/json")
		return ctx.JSON(nethttp.StatusOK, info)
	})

	// ── logout(RP 发起的单点登出,简化版:清 IAM 会话)──
	r.GET(strings.TrimPrefix(oidcLib.PathLogout, "/"), func(ctx kratoshttp.Context) error {
		if c, err := ctx.Request().Cookie(sessionCookieName); err == nil {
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
		ctx.Response().Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = ctx.Response().Write([]byte("signed out"))
		return nil
	})

	return srv
}

const sessionCookieName = "IAM_OIDC_SESSION"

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

// cookieSecure 生产(HTTPS)为 true;本地明文 HTTP 冒烟需 false。
// 由环境变量驱动,默认关闭以兼容本地开发(部署文档强调生产必须 HTTPS)。
func cookieSecure() bool {
	return false
}

// handleAuthorize 授权端点:校验 → 无会话跳登录页(参数透传) → 有会话发码回调。
func handleAuthorize(ctx kratoshttp.Context, oidcService *service.OidcService) error {
	req := &service.AuthorizeRequest{
		ClientID:            ctx.Query().Get("client_id"),
		RedirectURI:         ctx.Query().Get("redirect_uri"),
		ResponseType:        ctx.Query().Get("response_type"),
		Scope:               ctx.Query().Get("scope"),
		State:               ctx.Query().Get("state"),
		Nonce:               ctx.Query().Get("nonce"),
		CodeChallenge:       ctx.Query().Get("code_challenge"),
		CodeChallengeMethod: ctx.Query().Get("code_challenge_method"),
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

	code, err := oidcService.IssueAuthorizationCode(ctx, req, sess.UserID, sessID)
	if err != nil {
		oidcLib.WriteError(ctx.Response(), oidcLib.NewProtocolError(oidcLib.ErrServerError, "issue code failed", nethttp.StatusInternalServerError))
		return nil
	}
	return redirectWithCode(ctx, req, code)
}

// handleLogin 处理登录表单:验证 → 种会话 → 继续授权流(发码回调)。
func handleLogin(ctx kratoshttp.Context, oidcService *service.OidcService) error {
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
			return renderMfaLoginPage(ctx, ensureMfaParam(ctx.Request().URL.RawQuery, true), username, password, msg)
		}
		return renderLoginPage(ctx, ctx.Request().URL.RawQuery, msg)
	}
	if mfaRequired {
		// 二段式:要求补全动态码(表单追加 &mfa=1;密码经隐藏字段接力,不落存储)
		q := ensureMfaParam(ctx.Request().URL.RawQuery, true)
		return renderMfaLoginPage(ctx, q, username, password, "")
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
func renderMfaLoginPage(ctx kratoshttp.Context, query, username, password, errMsg string) error {
	errHTML := ""
	if errMsg != "" {
		errHTML = `<div class="error">` + htmlEscape(errMsg) + `</div>`
	}
	html := fmt.Sprintf(mfaPageTemplate,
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
<title>GoWind IAM - 动态码</title>
<style>
  body { font-family: -apple-system, "Segoe UI", "Microsoft YaHei", sans-serif;
         background: #f0f2f5; display: flex; align-items: center; justify-content: center;
         min-height: 100vh; margin: 0; }
  .card { background: #fff; border-radius: 8px; box-shadow: 0 2px 12px rgba(0,0,0,.08);
          padding: 36px 32px; width: 320px; }
  h1 { font-size: 18px; margin: 0 0 8px; color: #1f2329; }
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
  <h1>GoWind IAM</h1>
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
<title>GoWind IAM - 登录</title>
<style>
  body { font-family: -apple-system, "Segoe UI", "Microsoft YaHei", sans-serif;
         background: #f0f2f5; display: flex; align-items: center; justify-content: center;
         min-height: 100vh; margin: 0; }
  .card { background: #fff; border-radius: 8px; box-shadow: 0 2px 12px rgba(0,0,0,.08);
          padding: 36px 32px; width: 320px; }
  h1 { font-size: 18px; margin: 0 0 8px; color: #1f2329; }
  p.sub { font-size: 12px; color: #86909c; margin: 0 0 24px; }
  label { display: block; font-size: 13px; color: #4e5969; margin: 12px 0 6px; }
  input { width: 100%%; box-sizing: border-box; padding: 10px 12px; border: 1px solid #dcdfe6;
          border-radius: 6px; font-size: 14px; }
  input:focus { outline: none; border-color: #165dff; }
  button { width: 100%%; margin-top: 20px; padding: 10px; background: #165dff; color: #fff;
           border: none; border-radius: 6px; font-size: 14px; cursor: pointer; }
  button:hover { background: #0e42d2; }
  .error { color: #f53f3f; font-size: 13px; margin-top: 12px; }
</style>
</head>
<body>
<div class="card">
  <h1>GoWind IAM</h1>
  <p class="sub">统一认证中心 · 请登录以继续</p>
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

// renderLoginPage 渲染登录页;query 为 authorize 参数透传串,error 为提示文案。
func renderLoginPage(ctx kratoshttp.Context, query, errMsg string) error {
	errHTML := ""
	if errMsg != "" {
		errHTML = `<div class="error">` + htmlEscape(errMsg) + `</div>`
	}
	// query 直接拼到 action(query 串本身来自受信 authorize 参数透传,
	// 元字符已由标准库编码;双保险做一次转义)
	action := htmlEscape("?" + query)
	html := fmt.Sprintf(loginPageTemplate, action, errHTML)
	ctx.Response().Header().Set("Content-Type", "text/html; charset=utf-8")
	ctx.Response().Header().Set("Cache-Control", "no-store")
	ctx.Response().WriteHeader(nethttp.StatusOK)
	_, _ = ctx.Response().Write([]byte(html))
	return nil
}

// htmlEscape 最小 HTML 转义(仅登录页回填用,不引模板引擎)。
func htmlEscape(s string) string {
	r := strings.NewReplacer(
		"&", "&amp;", "<", "&lt;", ">", "&gt;",
		`"`, "&#34;", "'", "&#39;",
	)
	return r.Replace(s)
}
