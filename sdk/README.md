# GoWind IAM SDK

GoWind IAM 统一认证中心的多语言接入 SDK。布局遵循家族规范 `sdk/<语言>/<产品>/`。

| 目录 | 语言 | 形态 | 状态 |
|---|---|---|---|
| [go/iam](./go/iam/README.md) | Go | OIDC 客户端 + Kratos 中间件（服务端接入） | ✅ 可用 |

## 共同契约（改契约先改 proto 再同步全部 SDK）

- 契约唯一真相源：`backend/api/protos/`（admin BFF 的 REST 面与 OIDC 协议端点）；
- OIDC 协议面走 Discovery 自动发现（`/.well-known/openid-configuration`），
  SDK 不硬编码端点路径（规范路径常量在 `pkg/oidc`，SDK 仅引用 issuer）;
- 每端 SDK 带"契约金样测试"：对跑真实 backend 的流程测试，字段漂移即失败；
- 各端自带 README（接入）与 AGENTS.md（权威约定 + 提交前自查）。

## 接入速览（以 Go 服务端为例）

```go
conf := iam.Config{
    Issuer:       "https://auth.example.com",
    ClientID:     "my-app",
    ClientSecret: "your-secret",
    RedirectURI:  "https://my-app.example.com/callback",
    Scopes:       []string{"openid", "profile", "email"},
}
c, err := iam.New(ctx, conf) // 自动 Discovery + JWKS 预取

// 1. 登录跳转
url, state := c.AuthURL(state)

// 2. 回调兑换(授权码 + PKCE verifier)
tokens, err := c.Exchange(ctx, code, verifier)

// 3. id_token 验签(本地 JWKS,零回查) / userinfo
claims, err := c.VerifyIDToken(ctx, tokens.IDToken)
info, err := c.Userinfo(ctx, tokens.AccessToken)

// 4. 刷新 / 登出
tokens, err = c.Refresh(ctx, tokens.RefreshToken)
```
