# AGENTS.md — sdk/go/iam

独立 Go module(`go-wind-iam/sdk/go/iam`),零依赖倾向(仅 golang-jwt + testify)。
子包 `kratos/` 是独立 module(replace 指向父目录;依赖 kratos v2)。

## 文件布局(单层平铺,家族 SDK 规范)

| 文件 | 职责 |
|---|---|
| `config.go` | Config 结构与 HTTP 抽象接口 |
| `types.go` | Tokens/Claims/UserInfo/JWKS/统一 *Error |
| `client.go` | Client:Discovery/AuthURL/Exchange/Refresh/Userinfo/验签 |
| `client_test.go` | 单测(PKCE RFC 金样/JWKS 解析/discovery 解码) |
| `kratos/middleware.go` | Kratos Bearer 校验中间件(白名单 + 角色断言) |

## 铁律

1. **claims 契约对齐签发端**:types.go 的字段必须与 `backend/pkg/oidc/token.go`
   一一对应;改任一侧必须同步另一侧并跑金样测试(P2 起 E2E 对真实 backend 验证)。
2. **端点不硬编码**:一律 Discovery;规范路径常量只活在 backend/pkg/oidc。
3. **不引第三方 OIDC 库**(corelib/golang-jwt 之外);保持零依赖倾向。
4. 新增公开方法必须带错误语义注释(返回 *Error,OAuthCode 用协议码或 "sdk")。

## 验证

```bash
go build ./... && go test ./...        # 本目录
cd kratos && go build ./...            # 中间件子包
```

E2E(对跑真实 IAM,见 backend/AGENTS.md 冒烟节):登录页拿 code →
`sdktest`(tests 目录外的临时工程)走 Exchange→Verify→Userinfo→Refresh 六步。
