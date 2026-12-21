package server

import (
	"fmt"
	"net/http"
)

// renderCheckSessionPage OIDC Session Management 的 OP iframe 页面。
//
// RP 在隐藏 iframe 里加载本页并以 postMessage 轮询
// {client_id, subject}；本页回传 {state: "changed"|"unchanged"}：
//   - OP 会话 cookie（IAM_OIDC_SESSION，HttpOnly）在 → unchanged
//   - 无/已过期/登出 → changed（RP 侧应要求重新认证）
//
// 判定在 iframe JS 里读「state 镜像 cookie」（IAM_OIDC_SESSION_STATE，非
// HttpOnly——主会话 cookie 对 JS 不可见）。三方 cookie 屏蔽时读不到 →
// 保守回 changed（fail-safe：RP 要求重新认证而非放过），同域部署下完整可用。
//
// knownState 为服务端渲染时刻的会话标识（空=渲染时无会话）；JS 同时对比
// 「当前镜像 cookie」与初始渲染基线，登录态变化也能感知。
func renderCheckSessionPage(w http.ResponseWriter, knownState string) {
	state := "changed"
	if knownState != "" {
		state = "unchanged"
	}
	fmt.Fprintf(w, checkSessionTemplate, state)
}

const checkSessionTemplate = `<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Session check</title></head>
<body>
<script>
(function () {
  'use strict';

  // 服务端渲染基线：渲染时刻会话是否存在（页面刷新时更新）。
  var serverState = %q;

  function readStateCookie() {
    var m = document.cookie.match(/(?:^|;\s*)IAM_OIDC_SESSION_STATE=([^;]*)/);
    return m ? decodeURIComponent(m[1]) : '';
  }

  window.addEventListener('message', function (e) {
    // 只处理同源管理台或已注册 RP 的轮询：报文只含 client_id/subject，
    // 回复只含 state——伪造轮询拿不到任何敏感信息。
    if (!e.data || typeof e.data !== 'object') {
      return;
    }
    var current = readStateCookie();
    var state = 'unchanged';
    if (current === '' || (serverState !== '' && current !== serverState)) {
      state = 'changed';
    }
    e.source.postMessage({ state: state }, e.origin);
  }, false);

  // 页面加载即向 opener/parent 广播一次基线（部分 RP 实现依赖首帧）。
  try {
    (window.opener || window.parent).postMessage({ state: serverState === '' ? 'changed' : 'unchanged' }, '*');
  } catch (e) { /* 跨源被浏览器拦截属预期 */ }
})();
</script>
</body></html>`
