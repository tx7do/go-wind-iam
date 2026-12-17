<div align="center">

# GoWind IAM

**go-wind 家族的独立统一认证中心：标准 OIDC / OAuth 2.0 协议 · 零适配接入 · 纯开源**

[![License](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Go Version](https://img.shields.io/badge/Go-1.26+-00ADD8?logo=go)](https://go.dev/)
[![OIDC](https://img.shields.io/badge/OIDC-Certified%20Flow-4B8BBE)](./docs/project_structure.md)
[![Tests](https://img.shields.io/badge/Tests-Passing-brightgreen)](./backend)
[![Last Commit](https://img.shields.io/github/last-commit/tx7do/go-wind-iam?style=flat-square)](https://github.com/tx7do/go-wind-iam/commits/main)
[![PRs Welcome](https://img.shields.io/badge/PRs-Welcome-brightgreen?style=flat-square)](https://makeapullrequest.com)

[English](./README.en-US.md) | **中文** | [日本語](./README.ja-JP.md)

</div>

---

`go-wind-iam` 是 [go-wind](https://github.com/tx7do/go-wind) 生态的统一身份认证中心（SSO）。
协议标准化优先——严格按 OIDC 规范实现授权码 + PKCE 流程，既服务家族内系统，也让
Grafana / GitLab / Jenkins 等第三方系统零适配接入单点登录。

**纯开源定位**（2026-12-17 起）：不做闭源版，全部能力直接进本仓库；原 Open-Core 接缝
（`pkg/{license,protocol,directory,risk,branding}`）保留为**模块化扩展点**，按需替换实现即可。

## 项目亮点

- **协议即产品**：授权码 + PKCE、Discovery / JWKS / UserInfo、refresh 旋转、
  Back-Channel Logout——按规范路径手写端点，第三方系统靠 Discovery 自动发现，无需适配代码
- **认证中心该有的安全语义**：TOTP 二段式登录、会话集中管理、open-redirect 防线、
  refresh token 一次性轮换，所有不确定态 fail-closed
- **授权内建**：租户 / 组织 / 用户 / 角色 / 权限 / 接入应用的完整领域模型，OPA 引擎
  按 (path, method) 策略快照鉴权，角色变更热更新、API 同步收敛
- **双服务可分可合**：`core`（协议端点 + 身份领域核心，独立域名高可用）与 `admin`
  （控制台 BFF，可内网低频部署）分离；单机体验用 docker compose 一键全起
- **SDK 先行**：`sdk/go/iam`（OIDC 客户端 + Kratos 中间件，服务端接入）与
  `sdk/web/iam`（PKCE SPA 接入），带契约金样测试，字段漂移即失败
- **与 go-wind-admin 解耦**：admin 保留本地鉴权，可配置切换到本系统（可分可合）

## 从这里开始

- **想直接跑起来**：读 [快速开始](#快速开始)，用 docker compose 起全套依赖，
  Discovery 文档即出。
- **想接入自己的应用**：先看 [SDK 接入](#sdk-接入)，Go 服务端与 SPA 两条路径都有现成客户端。
- **想理解设计取舍**：读 [docs/iam_products_analysis.md](./docs/iam_products_analysis.md)
  与 [docs/project_structure.md](./docs/project_structure.md)——领域模型、授权语义与
  接缝设计都在里面。

## 代码仓库

| 平台 | 地址 |
|------|------|
| GitHub | <https://github.com/tx7do/go-wind-iam> |
| Gitee | 同步中 |
| AtomGit | 同步中 |

## 快速开始

### 环境要求

| 工具 | 版本 |
|------|------|
| Go | 1.26+ |
| PostgreSQL | 12+ |
| Redis | 7+ |
| Docker + Compose | 仅单机体验模式需要 |

### 启动后端

```bash
cd backend
make build                                      # buf 生成 + 编译
docker compose -f docker-compose.libs.yaml up -d # 起 PostgreSQL / Redis 等依赖

cd app/core/service  && go run ./cmd/server -c ./configs   # 协议端点 :7790
cd app/admin/service && go run ./cmd/server -c ./configs   # 控制台 API :5600
```

建表由 Ent 自动迁移完成，默认数据（含管理员 `admin` / `Abcd@1234`）在空库首次启动时播种。

验证：

```bash
curl http://localhost:7790/.well-known/openid-configuration
```

### 启动控制台前端

```bash
cd frontend/admin
pnpm install && pnpm dev:antd    # :5888，代理到 :5600
```

### SDK 接入

服务端（Go）：

```go
conf := iam.Config{
	Issuer:       "https://auth.example.com",
	ClientID:     "my-app",
	ClientSecret: "your-secret",
	RedirectURI:  "https://my-app.example.com/callback",
	Scopes:       []string{"openid", "profile", "email"},
}
c, err := iam.New(ctx, conf)          // 自动 Discovery + JWKS 预取
url, state := c.AuthURL(state)        // 跳转登录
tokens, err := c.Exchange(ctx, code, verifier)
claims, err := c.VerifyIDToken(ctx, tokens.IDToken) // 本地 JWKS 验签，零回查
```

SPA 用 `@go-wind-iam/iam-sdk`（授权码 + PKCE，静默续期）；细节见
[sdk/README.md](./sdk/README.md)。

## 架构一览

```
┌──────────────────────────────────────────────────────────────┐
│  接入方：家族内系统（经 SDK）· 第三方（Grafana/GitLab/Jenkins）│
└──────┬───────────────────────────────┬───────────────────────┘
       │ OIDC 协议端点                  │ 管理面 REST（控制台）
┌──────▼───────────────────────────────┴───────────────────────┐
│  core（协议端点 + 身份领域核心，独立域名）                     │
│  /oauth2/v2/authorize · /token · /userinfo · /logout          │
│  /.well-known/openid-configuration · /jwks.json · 内置登录页   │
│  oidc_service · authn_service · identity_service              │
│  pkg/oidc（纯库）· OPA 策略快照 · 审计 · Asynq 异步            │
└──────▲───────────────────────────────────────────────────────┘
       │ gRPC（服务发现）
┌──────┴───────────────────────────────────────────────────────┐
│  admin（控制台 BFF：租户/用户/组织/角色/权限/接入应用/审计）   │
└──────────────────────────────────────────────────────────────┘
```

## 在 go-wind 家族中的位置

| 项目 | 关系 |
|------|------|
| [go-wind](https://github.com/tx7do/go-wind) | 微服务内核：本系统遵循其"积木盒"设计哲学 |
| [go-wind-admin](https://github.com/tx7do/go-wind-admin) | 中后台脚手架：默认本地鉴权，可配置切换到本系统（`auth.mode: external-iam`） |

## 文档

入口：[docs/README.md](./docs/README.md)

| 文档 | 主题 |
|------|------|
| [iam_products_analysis.md](./docs/iam_products_analysis.md) | 竞品分析：主流 IAM 产品的领域模型、授权语义、协议要点与十条设计启示 |
| [project_structure.md](./docs/project_structure.md) | 项目结构：产品定位、接缝边界、仓库结构、数据模型与实施路线图 |
| [backend/AGENTS.md](./backend/AGENTS.md) | 后端开发规范：分层、契约管线、CRUD 流程与提交前自查 |
| [sdk/README.md](./sdk/README.md) | SDK 规范：各端选型、共同契约、接入速览 |

## 路线图

P0–P8 已交付（双服务骨架、RBAC + OPA、OIDC Provider、refresh 旋转 + TOTP、两套 SDK、
Back-Channel Logout、控制台与通知/审计域）。规划中：WebAuthn/Passkey、SAML 2.0 / CAS、
LDAP 与飞书/钉钉同步、自适应风控、白标化——全部落在既有扩展点上，见
[docs/README.md](./docs/README.md)。

## License

[MIT](./LICENSE)
