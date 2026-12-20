# GoWind IAM SDK

GoWind IAM 统一认证中心的接入 SDK。布局遵循家族规范 `sdk/<语言>/<产品>/`；
语言面按需扩展（判据见下文「语言扩展策略」），当前覆盖 Go 服务端与浏览器 SPA
两条第一方接入路径。

| 目录 | 语言 | 形态 | 状态 |
|---|---|---|---|
| [go/iam](./go/iam/README.md) | Go | OIDC 客户端 + Kratos 中间件（服务端接入） | ✅ 可用 |
| [web/iam](./web/iam/README.md) | TypeScript | OIDC 授权码 + PKCE 客户端（SPA 接入，零运行时依赖） | ✅ 可用 |

## 共同契约（改契约先改 proto 再同步全部 SDK）

- 契约唯一真相源：`backend/api/protos/`（admin BFF 的 REST 面与 OIDC 协议端点）；
- OIDC 协议面走 Discovery 自动发现（`/.well-known/openid-configuration`），
  SDK 不硬编码端点路径（规范路径常量在 `pkg/oidc`，SDK 仅引用 issuer）;
- 每端 SDK 带"契约金样测试"，字段漂移即失败：
  go 端 `client_test.go`（fixture 单测 + 对跑真实 backend 的 E2E 流程）；
  web 端 `src/contract.test.ts`（对齐 `pkg/oidc` 签发端的 fixture 金样，`pnpm test`）；
- 各端自带 README（接入）与 AGENTS.md（权威约定 + 提交前自查）。

## 语言扩展策略（按需触发，不预铺）

- Go + Web 两端已覆盖全部**第一方**消费者：家族内系统是 Go 栈，浏览器端 SPA 走
  web SDK；
- **第三方系统**（Grafana/GitLab/Jenkins 等）一律用其内置 OIDC 支持或所在生态的
  标准库（Node `openid-client`、Python `Authlib`、Java `pac4j`、移动端 `AppAuth`）
  接入协议面，IAM 不为其维护语言 SDK；
- 新增语言端须**同时满足**：① 出现真实第一方消费者（非 Go/TS 的家族系统或官方
  移动端立项）；② 其生态标准 OIDC 库验证不满足需求（如需要 IAM 特有 claims/
  中间件形态）；
- 立项时沿用家族规范：契约金样测试 + README/AGENTS.md + "改契约先改 proto 再
  同步全部 SDK"；
- 面向第三方多语言的公共投入走**协议面**（如 OIDC 集成调试器，依托管理台
  「接入应用」页）：一份投入服务所有语言，优于 N 份语言 SDK。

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
