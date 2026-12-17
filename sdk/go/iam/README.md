# GoWind IAM SDK for Go

Go 服务端接入 SDK:OIDC 客户端(授权码+PKCE / refresh / userinfo / id_token 本地验签)
+ Kratos 中间件(资源端零回查校验)。

## 安装

```bash
go get go-wind-iam/sdk/go/iam
```

## 快速开始

```go
c, err := iam.New(ctx, iam.Config{
    Issuer:       "https://auth.example.com",
    ClientID:     "my-app",
    ClientSecret: "your-secret",
    RedirectURI:  "https://my-app.example.com/callback",
    Scopes:       []string{"openid", "profile", "email"},
})

// 1. 登录跳转:落会话保存 (state, verifier),302 到 authURL
authURL, state, verifier, _ := c.AuthURLPair()
http.Redirect(w, r, authURL, http.StatusFound)

// 2. 回调:校验 state 后兑换(授权码 + PKCE)
tokens, err := c.Exchange(ctx, r.URL.Query().Get("code"), verifier)

// 3. id_token 本地验签(JWKS 自动缓存,零回查)
claims, err := c.VerifyIDToken(ctx, tokens.IDToken)
// claims.PreferredUsername / Roles / TenantID ...

// 4. userinfo / 刷新(旋转:旧 refresh 即刻失效)
info, err := c.Userinfo(ctx, tokens.AccessToken)
tokens, err = c.Refresh(ctx, tokens.RefreshToken)
```

## Kratos 中间件(资源端接入)

```go
import iamkratos "go-wind-iam/sdk/go/iam/kratos"

srv.Use(iamkratos.Server(c, iamkratos.WithWhiteList(
    "admin.service.v1.AuthenticationService/Login",
)))

// 业务里取已验签的 claims:
claims, ok := iamkratos.IDClaimsFromContext(ctx)
```

## 设计约定

- **Discovery 驱动**:只依赖 issuer,端点/JWKS 全自动发现并缓存(JWKS 每小时刷新);
- **零回查**:id_token/access_token 一律本地 RS256 验签(签发面 `pkg/oidc` 与 SDK
  的 claims 契约由金样测试对齐);
- **不代管令牌**:Tokens 由调用方持有与存储,SDK 不落任何状态;
- **旋转语义**:Refresh 返回新 refresh 后旧值立即失效,务必持久化新值。

## 提交前自查

1. `go build ./... && go test ./...` 全绿(单测含 PKCE RFC 7636 附录 B 金样);
2. 改了 claims 结构(types.go)→ 同步 `backend/pkg/oidc/token.go` 签发端字段;
3. `gofmt -w .`;AGENTS.md 与 README 同步更新。

详见 [AGENTS.md](./AGENTS.md)。
