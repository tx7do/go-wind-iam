<div align="center">

<img src="docs/brand/vortex-tile.svg" width="120" alt="GoWind IAM" />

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

## 界面预览

<table>
  <tr>
    <td width="50%"><img src="docs/screenshots/login.png" alt="登录页" /><br/><sub>内置登录页：密码 + 联邦登录入口 + 信任设备（30 天免验证码）</sub></td>
    <td width="50%"><img src="docs/screenshots/mfa-challenge.png" alt="两步验证" /><br/><sub>TOTP 两步验证：动态码 / 备份码 / Passkey 三种兑换方式</sub></td>
  </tr>
  <tr>
    <td><img src="docs/screenshots/dashboard.png" alt="控制台仪表盘" /><br/><sub>控制台概览：资源概况 / 近 7 天登录趋势与结果分布 / 最近登录与风控事件 / 快捷入口</sub></td>
    <td><img src="docs/screenshots/users.png" alt="用户管理" /><br/><sub>用户管理：多租户组织树 + 创建 / 批量导入 / 成员邀请</sub></td>
  </tr>
  <tr>
    <td><img src="docs/screenshots/roles.png" alt="角色管理" /><br/><sub>角色与权限：RBAC 角色管理，配套 ABAC 条件策略 / ReBAC 关系元组 / 动态组 / JIT 特权激活</sub></td>
    <td><img src="docs/screenshots/login-audit.png" alt="登录审计" /><br/><sub>登录审计：风险等级 / 地理位置与设备指纹 / 全量导出</sub></td>
  </tr>
  <tr>
    <td><img src="docs/screenshots/oidc-debug.png" alt="OIDC 集成调试" /><br/><sub>OIDC 集成调试（接入应用页）：一键模拟授权码流程（建码 → 兑令牌 → userinfo → 解 id_token claims），逐步耗时与协议错误</sub></td>
    <td></td>
  </tr>
</table>

> 更多管理页（条件策略 / 关系元组 / 动态组 / JIT 特权激活 / 事件钩子 / 风控策略 /
> 周期任务 / SCIM 出向推送等）见 [docs/screenshots/](./docs/screenshots/) 与
> [docs/gap_analysis.md](./docs/gap_analysis.md)。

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

## 功能列表

> 控制台各列表页支持按当前筛选条件导出，格式可选 XLSX / CSV。

### 认证协议与单点登录

| 功能 | 说明 |
|------|-----|
| OIDC Provider | 授权码 + PKCE、Discovery / JWKS / UserInfo 按规范路径手写端点，内置登录页；第三方系统（Grafana / GitLab / Jenkins）靠 Discovery 自动发现，零适配接入单点登录 |
| Token 端点加固 | refresh token 一次性轮换（重放即整链吊销）、DPoP-Nonce 挑战（Redis 存储多副本共享，`dpop_nonce_required` 配置开关）、mTLS 直连兜底、RFC 7009 吊销端点 |
| 令牌交换 | RFC 8693 Token Exchange：以一枚已验签的 access_token 换取目标 audience 的令牌，支持 refresh_token 交换 |
| Back-Channel Logout | 会话注销经 back-channel 通知全部接入应用，集中会话一并失效 |
| 联邦登录 | 上游 IdP 联邦：OIDC / OAuth2（GitHub / GitLab / Google 等社交登录）/ SAML 2.0 SP，回调验签后账号匹配或自动建号 |
| M2M / 令牌自检 | client_credentials 机器对机器令牌（sub=client_id）；RFC 7662 introspection（access/refresh 双通道）；RFC 7009 吊销端点（client 认证后主动吊销，refresh 删登记、access 凭 sid 断授权链）；应用级自定义 claims 注入 id_token / access_token（协议保留键不覆盖） |
| Device Flow | RFC 8628 设备授权流（智能电视 / CLI / 无键盘设备）：设备发码 → 内置验证页批准 → 轮询换令牌，slow_down 节流 |
| 对外 SAML IdP | SP-Initiated SSO：应用配置 saml_config_json 即注册 SP，AuthnRequest 校验 + ACS 在册校验（防混淆），RSA-SHA256 签名断言回 POST；/saml/v2/metadata 暴露 IdP 元数据；IdP-Initiated（unsolicited：RelayState=SP EntityID、SPRelayState 透传应用状态）；SAML SLO 接收侧（会话作废 + 参与方传播，Redis 多副本共享） |
| 动态客户端注册 | RFC 7591 /oauth2/v2/register 自助注册客户端（initial access token 可选门禁）；RFC 7592 registration_access_token 读 / 改 / 删 |
| CAS 服务端 | Apereo CAS 3.0：/cas/login（内置登录页回环）/ validate / serviceValidate / p3/serviceValidate（属性：uid、tenant_id、roles）/ proxyValidate / logout；service 复用接入应用白名单，ST 一次性 10s 取即删 |
| 社交登录预设 + HRD | 主流身份源（GitHub / Google / Gitee / Casdoor / Keycloak / Entra ID）端点与字段映射一键填充；登录名邮箱后缀命中身份源域名即自动路由 |
| OTP 验证码登录 | 邮箱 / 手机号收码验证码登录，走完整登录状态机（风控 / MFA / 网络策略同路径）；验证码缓存失败计数防暴力 |
| 推送授权请求 | RFC 9126 PAR：client 认证后先行 POST 授权参数换一次性 request_uri，浏览器 /authorize?request_uri= 续走原链路（带 uri 时忽略 query 其他参数防走私） |
| CIBA 后通道授权 | OpenID CIBA Core（poll 投递）：bc-authorize（login_hint 邮箱/手机号/用户名解析）→ auth_req_id → 本人在已登录会话确认页批准/拒绝 → token 端点轮询（pending/slow_down/expired，签发一次性消费防重放） |
| 单点登出 | OIDC Front-Channel Logout（iframe iss/sid 逐已授权 RP 通知）+ Back-Channel Logout（logout_token POST）；discovery 声明齐备 |
| 签名密钥轮换 | JWKS 双 kid 平滑过渡（新钥签发 + 旧钥仅验证），配置 prev 密钥文件即启用 |
| API 令牌 | Scoped 管理 API 令牌：at_ 前缀一次性明文（SHA-256 落库）、scope 为 API path 模式（精确 / /* 前缀 / * 通配），停用即失效；管理台可创建/启停/删除 |
| RADIUS 服务端 | VPN / NAS / 网络设备 PAP 接入：Access-Request → 本地用户凭据校验 → Access-Accept/Reject（authenticator.yaml radius 段，默认关闭，共享密钥必配） |
| LDAP 服务端 | 存量系统目录接入（glauth 同款库）：bind（uid=<username>,ou=users,<base_dn> 或裸用户名 + 平台密码，匿名浏览放行）+ search（uid/cn/mail 条目，等值过滤）；写操作一律拒绝（ldap 配置段默认关闭） |

### 登录与身份鉴别

| 功能 | 说明 |
|------|-----|
| 账号认证 | 账号密码登录；事务邮件验证码（找回密码、邮箱换绑等场景） |
| TOTP MFA | 二段式登录挑战，所有不确定态 fail-closed |
| WebAuthn / Passkey | 注册与断言 ceremony，无密码登录 |
| 登录策略 | 管理登录限制策略，配置目标用户的限制类型、限制方式、限制值与限制原因 |
| 认证流编排 | 租户级步骤开关（auth_flow_json）：captcha 可收敛关闭（GetBranding 同口径不下发 widget）、risk on/observe/off、mfa enforce（未绑定用户按强制注册引导）；缺省 inherit 沿用全局，配置读不到 fail-open 沿全局 |
| 会话管理 | 会话集中管理，支持查看在线会话与单会话强制下线 |
| 登录风控 | 评分型风控策略（管理台可改、热更新生效），风险事件台账可查询；含地理速达信号（观察窗口内来源国家变更加分） |
| 设备指纹 | 前端持久化设备 ID 随登录上报，风控「陌生设备」判定优先比指纹（UA 仅作缺失回退）；与信任设备令牌联动（命中免动态码） |
| 特权激活 | JIT / PIM 式特权角色按需激活，激活到期自动回收，到期前提醒 |
| Passkey 优先登录 | 登录页无用户名主入口（discoverable credential 反查用户），签名计数防克隆 |
| 密码策略 | 可配置强度策略热更新；HIBP 泄露库检测（k-anonymity，网络失败放行）；租户级策略覆盖 |
| IP 网络策略 | 登录入口 allow / deny CIDR（deny 命中或 allow 未命中即拒，配置读失败 fail-open） |
| SMS MFA 因子 | 短信验证码两步验证：绑定手机号（发码验证落库）→ 登录挑战向绑定号发码 → 验证通过签发令牌；与 TOTP 并列可选，SMS-only 用户解绑走口令 step-up |
| 登录人机校验 | Cloudflare Turnstile / hCaptcha siteverify（配置驱动，enabled 时密码登录强制校验）；site_key 随品牌端点下发渲染 widget；siteverify 网络失败 fail-open（可用性优先，暴力面由登录限流兜底） |
| 并发会话上限 | session.max_per_user 可配置（热改生效），超限按最后活跃时间逐最旧——淘汰而非拒绝新建，登录体验优先 |
| 会话空闲超时 | session.idle_timeout 可配置（懒淘汰，无需后台扫描）；固定 TTL 仍为绝对上限，两者独立生效 |
| 强制改密 | 管理员重置/初始密码后登录强制完成改密（must_change_password 引导 + 全局路由守卫），本人改密或邮箱验证码自助找回后清除 |
| 强制 MFA 策略 | mfa_enforcement 按租户/角色要求注册第二因子：未绑定用户登录响应带注册引导标志，全局路由守卫强制引导，绑定后回到常规二段挑战 |
| RT 重放检测 | 刷新令牌轮换 + 已消费指纹档案：被轮换的 RT 再次提交即判定泄露，全家撤销（攻击者与合法客户端一起重新认证） |
| OIDC Session Management | check_session_iframe（discovery 声明）+ 会话状态镜像 cookie：RP 隐藏 iframe postMessage 轮询会话状态，镜像读不到时保守回 changed（fail-safe） |
| 用户模拟登录 | 管理员排障通道：模拟目标用户建立会话（打 ImpersonatedBy 标记，会话列表可见、退出即清），默认管理员不可被模拟、不可模拟自己 |

### 组织与授权

| 功能 | 说明 |
|------|-----|
| 租户 / 组织 / 用户 | 租户管理、组织树、用户与职位管理；邀请成员加入（邀请邮件直发） |
| 角色 / 权限 | 角色层级、权限组 / 权限点 / 菜单 / 接口管理 |
| RBAC + OPA | OPA 引擎按 (path, method) 策略快照鉴权，角色变更热更新、API 同步收敛 |
| ABAC 条件收窄 | 权限点条件表达式策略（按 eval_order 合并），对 OPA 收窄生效，cache_ttl 结果缓存 |
| ReBAC 关系元组 | 关系元组管理，批量导入 / 导出与按对象反向查询 |
| 动态用户组 | 规则引擎驱动的用户组，成员按规则自动进出组 |
| 接入应用 | OIDC / OAuth2 客户端（接入应用）注册与管理 |
| 用户自定义属性 | sys_users JSON 属性列，管理台 / API 可读写，应用按需读取（Auth0 user_metadata 同类） |
| 我的授权应用 | 用户自助查看与吊销对第三方应用的授权（consent 底座） |
| 软删除回收站 | 用户 / 角色 / 租户 / 应用软删统一回收，可恢复与彻底删除；唯一索引部分化防同名重建冲突 |

### 目录与同步

| 功能 | 说明 |
|------|-----|
| SCIM 2.0 入站 | RFC 7644 用户 / 组管理端点，下游系统可经 SCIM 增删改查身份 |
| SCIM 出站供给 | Provision Target 推送：用户 / 组变更按对账推送到下游应用（存在则 PUT，否则 POST） |
| LDAP / AD 同步 | 目录 Connector 拉取组织与用户，增量水位断点续传，同步结果落操作审计 |
| SaaS 目录 Connector | 飞书 / 钉钉 / 企业微信通讯录拉取（tenant/access token、部门树递归、用户分页、离职/禁用映射），身份源 config 声明 `"connector":"feishu"/"dingtalk"/"wecom"` 即接入 |

### 通知与消息

| 功能 | 说明 |
|------|-----|
| 通知域 | 通知渠道 / 路由规则 / 模板 / 用户偏好四级管理，按事件规则投递 |
| 站内信 | 消息分类、发送与收件人已读跟踪 |
| 事务邮件 | 验证码、邀请等场景邮件（模板渲染直发） |

### 审计与日志

| 功能 | 说明 |
|------|-----|
| 六类审计日志 | 登录 / 操作 / API / 数据访问 / 权限变更 / 策略评估全覆盖，策略评估日志带 trace_id 关联排障 |
| 审计导出 | 各审计列表按当前筛选条件导出 XLSX / CSV |

### 平台与系统

| 功能 | 说明 |
|------|-----|
| 白标化 | 登录页与品牌信息定制，按租户生效 |
| Hook 事件 | 领域事件经 HTTP 动作外发（含 token.issued 令牌签发），派发历史持久化，支持按事件类型过滤回查；应用级自定义 claims 支持模板语法引用用户属性与 extra_attributes（`{{.Email}}` / `{{.Custom.dept}}`） |
| 任务调度 | Asynq 异步任务与周期任务（周期门控），任务运行日志可查 |
| 字典 / 语言 / 接口 | 数据字典（大类 + 小类）、多语言管理、接口清单管理 |
| 个人中心 | 个人信息与凭证管理、密码修改 |
| 控制台门户 | 导航菜单、权限码与初始上下文聚合下发 |
| Terraform Provider | terraform-provider-gowind：gowind_application 资源与数据源（client_id 签发只读、secret 一次性入状态、import 按 client_id） |
| 监控告警 | 指标告警规则（周期扫描），邮件 / 短信 / Webhook / 站内信四渠道投递，台账可查 |
| OIDC 集成调试器 | 应用级调试抽屉：服务端走真实协议链（建码 → 兑令牌 → userinfo → claims 解码）时间线呈现 |
| 租户配置导出/导入 | realm 式快照：租户白标 / 组织 / 职位 / 角色（权限码绑定）/ 接入应用 / 身份源一键导出 JSON；导入幂等 upsert（角色/应用/身份源，dry_run 校验），身份源凭据默认脱敏 |
| B2B 组织自助 | 组织级品牌覆盖（登录页展示名/主色，org > 租户，`?org=` 透传）与组织级身份源过滤（idp_filter_json 白名单，协议面 identity-sources 端点组织感知下发） |
| 业务指标 | /metrics 暴露登录尝试/耗时、OIDC 令牌签发/吊销计数（Prometheus 文本格式，零依赖注册表；密码/SSO/Passkey/RADIUS 全入口覆盖） |

---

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
| [terraform-provider-gowind/README.md](./terraform-provider-gowind/README.md) | Terraform Provider： Gowind 接入应用即代码（资源 / 数据源 / 用法示例） |

## 路线图

P0–P8 已交付（双服务骨架、RBAC + OPA、OIDC Provider、refresh 旋转 + TOTP、两套 SDK、
Back-Channel Logout、控制台与通知/审计域），其后追加：WebAuthn/Passkey（含无用户名
Passkey 优先登录）、SAML 2.0 SP / OAuth2 联邦登录（社交预设 + HRD）、SCIM 2.0 入站与
出站供给、LDAP 目录同步、ABAC 条件收窄 / ReBAC 元组、登录风控、白标化、JIT 特权激活、
软删除回收站、监控告警、OTP 验证码登录（邮箱 / 手机号）、M2M 令牌 / introspection /
自定义 claims、Device Flow（RFC 8628）、对外 SAML IdP、动态客户端注册（RFC 7591/7592）、
Terraform Provider（terraform-provider-gowind）、CAS 3.0 服务端、飞书 / 钉钉 / 企业微信
目录 Connector 与设备指纹（风控陌生设备判定）。四轮（对标主流补差）：RFC 7009 吊销端点、
风控地理速达信号、DPoP-Nonce Redis 存储（多副本）、管理员模拟登录、/metrics 业务指标、
token.issued 钩子 + claims 模板、租户配置导出/导入（realm 快照）、AD/LDAP 密码写回、
SAML IdP-Initiated SSO 与 SLO、RADIUS 服务端、Helm Chart 交付件、租户级认证流编排
（captcha/risk/mfa 步骤开关）、LDAP 服务端、B2B 组织自助（组织级品牌/身份源覆盖）。
后续候选（未排期）按既有扩展点落地，见 [docs/README.md](./docs/README.md)。

## License

[MIT](./LICENSE)
