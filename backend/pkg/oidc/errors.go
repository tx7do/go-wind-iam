package oidc

import (
	"encoding/json"
	"net/http"
)

// OAuth2 协议错误码(RFC 6749 §5.2 / OIDC Core §3.1.2.6)。
// 枚举值即 error 参数,响应体 {"error": "...", "error_description": "..."}。
const (
	ErrInvalidRequest       = "invalid_request"
	ErrInvalidClient        = "invalid_client"
	ErrInvalidGrant         = "invalid_grant"
	ErrUnauthorizedClient   = "unauthorized_client"
	ErrUnsupportedGrant     = "unsupported_grant_type"
	ErrUnsupportedRespType  = "unsupported_response_type"
	ErrAccessDenied         = "access_denied"
	ErrExpiredToken         = "expired_token"
	ErrAuthorizationPending = "authorization_pending"
	ErrSlowDown             = "slow_down"
	// ErrUnknownUserID CIBA bc-authorize 错误码（OpenID CIBA Core §7.3.3）：
	// login_hint 无法解析到有效用户。
	ErrUnknownUserID = "unknown_user_id"
	ErrServerError   = "server_error"
	// ErrInteractionRequired prompt=none 但需要用户交互（如同意授权）时返回
	ErrInteractionRequired = "interaction_required"
	// ErrInvalidToken RFC 6750 资源端点错误码：令牌无效或持有者绑定不满足
	ErrInvalidToken = "invalid_token"
)

// ProtocolError 可写回 HTTP 的协议错误。
type ProtocolError struct {
	Code       string // OAuth2 error 码
	Desc       string // error_description
	HTTPStatus int
}

func (e *ProtocolError) Error() string { return e.Code + ": " + e.Desc }

// NewProtocolError 构造协议错误。
func NewProtocolError(oauthCode string, desc string, httpStatus int) *ProtocolError {
	if httpStatus == 0 {
		httpStatus = http.StatusBadRequest
	}
	return &ProtocolError{Code: oauthCode, Desc: desc, HTTPStatus: httpStatus}
}

// WriteError 把协议错误写回 HTTP 响应。
// token/userinfo 端点用 JSON 体(RFC 6749 §5.2);authorize 端点用
// redirect 回传 error 参数(浏览器流),由 protocol_server 自行处理。
func WriteError(w http.ResponseWriter, e *ProtocolError) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(e.HTTPStatus)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error":             e.Code,
		"error_description": e.Desc,
	})
}

// WriteTokenResponse 写令牌响应(no-store 是规范要求,防中间节点缓存令牌)。
func WriteTokenResponse(w http.ResponseWriter, resp *TokenResponse) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(resp)
}
