package server

import (
	"fmt"
	"html"
)

// renderDeviceApprovePage RFC 8628 §3.3 设备批准页（需已登录会话）。
func renderDeviceApprovePage(username, userCode string) string {
	display := username
	if display == "" {
		display = "user"
	}
	return fmt.Sprintf(deviceApproveTemplate, html.EscapeString(display), html.EscapeString(userCode), html.EscapeString(userCode))
}

// renderDeviceResultPage 批准/拒绝后的结果页。
func renderDeviceResultPage(msg string) string {
	return fmt.Sprintf(deviceResultTemplate, html.EscapeString(msg))
}

const deviceApproveTemplate = `<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Device Authorization</title>
<style>body{font-family:system-ui,sans-serif;display:flex;justify-content:center;padding-top:60px;background:#f5f5f5}
.card{background:#fff;border-radius:8px;box-shadow:0 2px 8px rgba(0,0,0,.1);padding:32px 40px;max-width:420px}
code{background:#e8e8e8;padding:4px 8px;border-radius:4px;font-size:1.2em}
.btn{padding:10px 24px;border-radius:6px;border:none;cursor:pointer;font-size:1em;margin:0 8px}
.allow{background:#1677ff;color:#fff}.deny{background:#f5f5f5;border:1px solid #ddd}
</style></head>
<body><div class="card">
<h2>Device Authorization</h2>
<p>Hello <strong>%s</strong>, a device is requesting access to your account.</p>
<p>Device code: <code>%s</code></p>
<form method="POST" action="/oauth2/v2/device/approve">
<input type="hidden" name="user_code" value="%s">
<button class="btn allow" name="action" value="approve">Approve</button>
<button class="btn deny" name="action" value="deny">Deny</button>
</form></div></body></html>`

const deviceResultTemplate = `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Device Authorization Result</title>
<style>body{font-family:system-ui,sans-serif;display:flex;justify-content:center;padding-top:60px}
.card{background:#fff;border-radius:8px;box-shadow:0 2px 8px rgba(0,0,0,.1);padding:32px 40px;max-width:420px}</style>
</head><body><div class="card"><p>%s</p></div></body></html>`
