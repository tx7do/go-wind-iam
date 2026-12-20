package auth

import (
	"context"
	"net"
	nethttp "net/http"
	"reflect"
	"strings"
	"time"

	"github.com/go-kratos/kratos/v2/transport"
	"github.com/go-kratos/kratos/v2/transport/http"

	"github.com/tx7do/go-utils/trans"
	authzEngine "github.com/tx7do/kratos-authz/engine"
	authz "github.com/tx7do/kratos-authz/middleware"

	authenticationV1 "go-wind-iam/api/gen/go/authentication/service/v1"
	"go-wind-iam/pkg/authorizer"
)

func processAuthz(
	ctx context.Context,
	tr transport.Transporter,
	tokenPayload *authenticationV1.UserTokenPayload,
) (context.Context, error) {
	path := authzEngine.Resource(tr.Operation())
	action := defaultAction

	var htr *http.Transport
	var ok bool
	if htr, ok = tr.(*http.Transport); ok {
		// 与策略快照装载侧同形：mux 模板的 {param} 统一折算 snake_case
		// （历史路由 proto 字段名/OpenAPI json_name 拼写并存，见 authorizer.CanonicalizePathTemplate）。
		path = authzEngine.Resource(authorizer.CanonicalizePathTemplate(htr.PathTemplate()))
		action = authzEngine.Action(htr.Request().Method)
	}

	//log.Infof("Coming API Request: PATH[%s] ACTION[%s] USER ROLES[%v] USER ID[%d]",
	//	path, action, tokenPayload.GetRoles(), tokenPayload.UserId,
	//)

	authzClaims := authzEngine.AuthClaims{
		Subjects: trans.Ptr(tokenPayload.GetRoles()),
		Action:   trans.Ptr(action),
		Resource: trans.Ptr(path),
	}

	ctx = authz.NewContext(ctx, &authzClaims)

	// ABAC 条件收窄上下文：请求级属性（租户/用户/方法/路径/IP/时间）。
	// 仅当授权引擎挂了条件索引时才会被使用；无条件策略时无副作用。
	ac := &authorizer.AuthContext{
		TenantID: int64(tokenPayload.GetTenantId()),
		UserID:   int64(tokenPayload.GetUserId()),
		Method:   string(action),
		Path:     string(path),
		// 路由路径模板（如 /admin/v1/users/{id}）用于 ABAC 条件匹配。
		// 条件索引按 Provider 的 path（路由模板）装载，二者必须同形。
		Attributes: make(map[string]string),
		Time:       time.Now(),
	}
	ac.Attributes["route"] = string(path)
	if htr, ok := tr.(*http.Transport); ok {
		if req := htr.Request(); req != nil {
			ac.IP = clientIPFromRequest(req)
			// 透传全部请求头为条件属性（键小写，前缀 header_）。
			for k, vs := range req.Header {
				if len(vs) > 0 {
					ac.Attributes["header_"+strings.ToLower(k)] = vs[0]
				}
			}
		}
	}
	ctx = authorizer.WithAuthContext(ctx, ac)

	return ctx, nil
}

// clientIPFromRequest 取客户端 IP：优先 X-Forwarded-For 首段，其次 X-Real-IP，最后 RemoteAddr。
func clientIPFromRequest(req *nethttp.Request) string {
	if xff := req.Header.Get("X-Forwarded-For"); xff != "" {
		if i := strings.Index(xff, ","); i > 0 {
			return strings.TrimSpace(xff[:i])
		}
		return strings.TrimSpace(xff)
	}
	if xri := req.Header.Get("X-Real-IP"); xri != "" {
		return strings.TrimSpace(xri)
	}
	host, _, err := net.SplitHostPort(req.RemoteAddr)
	if err == nil {
		return host
	}
	return req.RemoteAddr
}

func setRequestOperationId(req interface{}, payload *authenticationV1.UserTokenPayload) error {
	if req == nil {
		return ErrInvalidRequest
	}

	v := reflect.ValueOf(req).Elem()
	field := v.FieldByName("OperatorId")
	if field.IsValid() && field.Kind() == reflect.Ptr {
		field.Set(reflect.ValueOf(&payload.UserId))
	}

	return nil
}

func setRequestTenantId(req interface{}, payload *authenticationV1.UserTokenPayload) error {
	if req == nil {
		return ErrInvalidRequest
	}

	v := reflect.ValueOf(req).Elem()
	// 字段名必须用导出形式 "TenantId"：FieldByName 对非导出名恒返回 invalid Value、注入被静默跳过
	field := v.FieldByName("TenantId")
	if field.IsValid() && field.Kind() == reflect.Pointer && field.CanSet() {
		// payload.TenantId 本身就是 *int64（proto optional 字段），
		// 再取地址会得到 **int64，reflect.Set 直接 panic。
		field.Set(reflect.ValueOf(payload.TenantId))
	}

	return nil
}

// requestURL 还原请求的绝对 URI（DPoP htu 校验用）。
func requestURL(r *nethttp.Request) string {
	if r == nil {
		return ""
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	if v := r.Header.Get("X-Forwarded-Proto"); v != "" {
		scheme = v
	}
	host := r.Host
	if host == "" {
		host = r.URL.Host
	}
	return scheme + "://" + host + r.URL.Path
}
