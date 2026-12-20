package server

import (
	"fmt"
	"html"
)

// renderCibaApprovePage CIBA 用户确认页（OpenID CIBA Core §5;需已登录会话且
// 为 login_hint 本人）。展示请求方应用、scope 与 binding_message。
func renderCibaApprovePage(username, appName, scope, bindingMessage, authReqID string) string {
	display := username
	if display == "" {
		display = "user"
	}
	appDisplay := appName
	if appDisplay == "" {
		appDisplay = "an application"
	}
	bindingLine := ""
	if bindingMessage != "" {
		bindingLine = "<p>Binding message: <code>" + html.EscapeString(bindingMessage) + "</code></p>"
	}
	return fmt.Sprintf(cibaApproveTemplate,
		html.EscapeString(display), html.EscapeString(appDisplay),
		html.EscapeString(scope), bindingLine,
		html.EscapeString(authReqID))
}

// renderCibaResultPage 批准/拒绝后的结果页（与 device 结果页同款）。
func renderCibaResultPage(msg string) string {
	return fmt.Sprintf(deviceResultTemplate, html.EscapeString(msg))
}

const cibaApproveTemplate = `<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Backchannel Authorization</title>
<style>body{font-family:system-ui,sans-serif;display:flex;justify-content:center;padding-top:60px;background:#f5f5f5}
.card{background:#fff;border-radius:8px;box-shadow:0 2px 8px rgba(0,0,0,.1);padding:32px 40px;max-width:460px}
code{background:#e8e8e8;padding:4px 8px;border-radius:4px;font-size:.95em;word-break:break-all}
.btn{padding:10px 24px;border-radius:6px;border:none;cursor:pointer;font-size:1em;margin:0 8px}
.allow{background:#1677ff;color:#fff}.deny{background:#f5f5f5;border:1px solid #ddd}
</style></head>
<body><div class="card">
<h2>Backchannel Authorization</h2>
<p>Hello <strong>%s</strong>, <strong>%s</strong> requested access to your account without opening a browser.</p>
<p>Requested scope: <code>%s</code></p>
%s<form method="POST" action="/oauth2/v2/ciba/approve">
<input type="hidden" name="auth_req_id" value="%s">
<button class="btn allow" name="action" value="approve">Approve</button>
<button class="btn deny" name="action" value="deny">Deny</button>
</form></div></body></html>`

// renderCibaErrorPage 确认页异常（请求不存在/不面向当前用户）。
func renderCibaErrorPage(msg string) string {
	return fmt.Sprintf(deviceResultTemplate, html.EscapeString(msg))
}
