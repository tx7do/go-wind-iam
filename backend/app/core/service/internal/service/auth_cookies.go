package service

import (
	"context"
	"fmt"
	"github.com/go-kratos/kratos/v2/log"
	"net/http"
	"strings"
	"time"

	ktransport "github.com/go-kratos/kratos/v2/transport"
	khttp "github.com/go-kratos/kratos/v2/transport/http"
	"github.com/tx7do/go-utils/timeutil"
	"github.com/tx7do/go-utils/trans"
	"google.golang.org/protobuf/types/known/fieldmaskpb"

	identityV1 "go-wind-iam/api/gen/go/identity/service/v1"

	"go-wind-iam/app/core/service/internal/data"
)

const (
	refreshTokenCookieName = "refresh_token"
	refreshExpCookieName   = "refresh_exp"
	refreshCookiePath      = "/admin/v1/refresh-token"
)

func resolveCookieSecure(htr *khttp.Transport) bool {
	req := htr.Request()
	if req == nil {
		return true
	}
	if req.TLS != nil {
		return true
	}
	return strings.EqualFold(req.Header.Get("X-Forwarded-Proto"), "https")
}

func setRefreshCookies(ctx context.Context, refreshToken string, refreshExpiresInSeconds int64) {
	tr, ok := ktransport.FromServerContext(ctx)
	if !ok {
		return
	}
	htr, hok := tr.(*khttp.Transport)
	if !hok {
		return
	}
	header := htr.ReplyHeader()
	cookieSecure := resolveCookieSecure(htr)

	// HttpOnly refresh token cookie：Path 收窄到刷新端点（纵深防御，仅刷新请求携带）
	rtCookie := &http.Cookie{
		Name:     refreshTokenCookieName,
		Value:    refreshToken,
		Path:     refreshCookiePath,
		MaxAge:   int(refreshExpiresInSeconds),
		Secure:   cookieSecure,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	}
	header.Add("Set-Cookie", rtCookie.String())

	// 非 HttpOnly 过期时间戳 cookie（只含 Unix 秒，无敏感信息）。
	// Path 必须为 /：前端 JS（bootstrap 静默恢复/刷新定时器）在任意页面路径读取
	// document.cookie 判断续期窗口——收窄到刷新端点会导致普通页面读不到、刷新即丢会话。
	expCookie := &http.Cookie{
		Name:     refreshExpCookieName,
		Value:    fmt.Sprintf("%d", time.Now().Unix()+refreshExpiresInSeconds),
		Path:     "/",
		MaxAge:   int(refreshExpiresInSeconds),
		Secure:   cookieSecure,
		HttpOnly: false,
		SameSite: http.SameSiteLaxMode,
	}
	header.Add("Set-Cookie", expCookie.String())
}

func clearRefreshCookies(ctx context.Context) {
	tr, ok := ktransport.FromServerContext(ctx)
	if !ok {
		return
	}
	htr, hok := tr.(*khttp.Transport)
	if !hok {
		return
	}
	header := htr.ReplyHeader()
	cookieSecure := resolveCookieSecure(htr)

	// 两个 cookie 的 Path 不同（refresh_token 收窄到刷新端点、refresh_exp 为 /），
	// 清除时须各自匹配原 Path，否则浏览器因属性不匹配拒绝删除。
	for name, path := range map[string]string{
		refreshTokenCookieName: refreshCookiePath,
		refreshExpCookieName:   "/",
	} {
		cookie := &http.Cookie{
			Name:     name,
			Value:    "",
			Path:     path,
			MaxAge:   -1,
			Secure:   cookieSecure,
			HttpOnly: true,
			SameSite: http.SameSiteLaxMode,
		}
		header.Add("Set-Cookie", cookie.String())
	}
}

func recordUserLastLogin(ctx context.Context, log *log.Helper, userRepo data.UserRepo, userID int64, clientIP string) {
	if userID == 0 || userRepo == nil {
		return
	}
	mask, err := fieldmaskpb.New(&identityV1.User{}, "last_login_at", "last_login_ip")
	if err != nil {
		log.Errorf("build last-login fieldmask failed: %s", err.Error())
		return
	}
	uerr := userRepo.Update(ctx, &identityV1.UpdateUserRequest{
		Id: userID,
		Data: &identityV1.User{
			LastLoginAt: timeutil.TimeToTimestamppb(trans.Ptr(time.Now())),
			LastLoginIp: trans.Ptr(clientIP),
		},
		UpdateMask: mask,
	})
	if uerr != nil {
		log.Errorf("record last login for user [%d] failed: %s", userID, uerr.Error())
	}
}
