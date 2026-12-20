# go-wind-iam 项目结构设计

> 日期：2026-12-17
> 通用骨架规范对齐 go-wind-admin 家族模板（`backend/{api,app,pkg,tools,sql}` + Kratos 三层 + 两层 proto）。
> 竞品与协议设计输入见 [iam_products_analysis.md](./iam_products_analysis.md)。

---

## 1. 产品定位与 Open-Core 边界

**定位（2026-12-17 更新）**：GoWind 产品矩阵的独立**纯开源**统一认证中心（SSO）——只做开源版，原 Open-Core 闭源边界作废，全部功能（SAML/CAS、LDAP/飞书/钉钉同步、风控、白标化、强审计）直接进本仓库；接缝六件套转为模块化扩展点。协议标准化优先——严格按 OIDC 规范实现授权码模式，既服务矩阵内系统，也让客户的 Grafana/GitLab/Jenkins 零适配接入。与 go-wind-admin 解耦：admin 保留本地鉴权，可配置切换到 go-wind-iam（可分可合）。

### 1.1 社区版 / 企业版功能边界

| 功能维度 | 社区版 (Community) | 企业版 (Enterprise) |
|---|---|---|
| 基础认证 | 账号密码、手机/邮箱验证码、TOTP MFA | WebAuthn/Passkey、自适应风控、设备指纹 |
| 标准协议 | OAuth 2.0、OIDC | SAML 2.0、CAS |
| 组织与同步 | 手动维护用户与部门、基础 RBAC | LDAP/AD 双向同步、飞书/钉钉/企微组织同步 |
| 租户与隔离 | 单租户 / 逻辑多租户 | 独立库/独立域名多租户、白标化登录页 |
| 合规与审计 | 基础登录日志 | 不可篡改操作审计、密码强合规、强制改密 |

### 1.2 边界必须映射为代码边界

三条结构性铁律：

1. **接缝（seam）先行**：企业能力在社区仓库只定义接口 + 默认 Noop 实现，能力常量只在企业侧定义；
2. **新增优先**：企业代码只加新文件/新目录，能不改 core 就不改；必须改的接缝回流上游；
3. **同 module fork**：企业仓库 = 社区仓库完整 fork + 闭源层，`git fetch oss && git merge oss/main` 同步，`deploy/CORE_VERSION` 记录同步点。

---

## 2. 顶层仓库结构

```
go-wind-iam/
├── AGENTS.md                  # AI 协作规范总入口（布局、铁律、门禁、文档索引）
├── CLAUDE.md                  # 仅一行 "@AGENTS.md" 引用（单一事实源）
├── README.md / README_en.md / README_ja.md   # 三语 README（结构严格对齐）
├── CHANGELOG.md               # Keep a Changelog 中文规范 + 语义化版本
├── CONTRIBUTING.md / SECURITY.md / LICENSE(MIT)
├── backend/                   # Go 后端（Kratos，双服务）
├── frontend/                  # 管理控制台（单端，vue-vben）
├── sdk/                       # 多语言接入 SDK
├── docs/                      # 文档（英文文件名 + 中文内容）
└── scripts/                   # README parity 检查等仓库级脚本
```

---

## 3. backend/ 结构设计

### 3.1 服务划分：admin + core 双服务

按家族多服务形态起步（admin 单体是它的历史包袱，IAM 从第一天双服务）：

| 服务 | 职责 | 面向 |
|---|---|---|
| `app/admin/service` | 管理控制台 BFF：用户/组织/角色/应用/审计的管理 API，gRPC 转发 core | 控制台前端、运维 |
| `app/core/service` | **认证协议端点 + 身份领域核心**：OIDC/OAuth2 端点、登录/同意/会话、领域服务 gRPC | 接入应用（SDK）、终端用户浏览器 |

双服务直接支撑"可分可合"与部署语义：core 独立部署在 `auth.example.com` 类域名（协议端点高可用），admin 低频操作可内网部署。单机体验模式用 docker-compose 一键全起。

### 3.2 目录树

```
backend/
├── api/
│   ├── protos/
│   │   ├── identity/service/v1/        # user / org_unit / tenant / machine_user / types.proto
│   │   ├── authentication/service/v1/  # authentication(登录流) / mfa / session / login_policy
│   │   ├── authorization/service/v1/   # role / permission / api(menu 归控制台域)
│   │   ├── application/service/v1/     # 接入应用注册(OIDC client) / 授权关系(app grant)
│   │   ├── audit/service/v1/           # 登录日志 / 操作日志
│   │   ├── notification/service/v1/    # 验证码渠道 / 消息模板
│   │   ├── dict/service/v1/            # 字典
│   │   └── admin/service/v1/           # BFF 层：i_<resource>.proto（google.api.http 注解）
│   ├── gen/go/<domain>/service/v1/     # buf 生成物（禁手改）
│   ├── buf.yaml / buf.gen.yaml
│   ├── buf.admin.openapi.gen.yaml
│   └── buf.vue-vben.admin.typescript.gen.yaml   # 单端 TS 生成模板
├── app/
│   ├── admin/service/
│   │   ├── app/                        # ★ 可导入装配包：app.go(RunApp) + wiring.go（手写 DI）
│   │   ├── cmd/server/main.go          # var version + RunApp(version)
│   │   ├── cmd/server-enterprise/      # 企业版入口（社区仓库仅占位说明或不存在）
│   │   ├── configs/ + configs_dev/     # YAML 按关注点拆分（server/auth/data/logger/oss/client）
│   │   └── internal/
│   │       ├── data/{ent/schema, *_repo.go}
│   │       ├── server/{rest_server.go, sse_server.go, asynq_server.go}
│   │       └── service/*_service.go    # 一资源一文件（user_service.go …）
│   └── core/service/                   # 与 admin 同构（app/ cmd/ configs/ internal/）
│       ├── app/{app.go, wiring.go}
│       ├── cmd/server/main.go
│       └── internal/
│           ├── data/{ent/schema, *_repo.go}
│           ├── server/
│           │   ├── rest_server.go      # 管理面 REST（转发 + 领域查询）
│           │   ├── protocol_server.go  # ★ OIDC/OAuth2 端点（按规范路径手写，非 buf 生成）
│           │   ├── sse_server.go
│           │   └── asynq_server.go     # token 清理 / 审计异步落库 / 同步任务
│           └── service/
│               ├── authn_service.go    # 登录/会话/flow 状态机
│               ├── oidc_service.go     # 授权码签发/校验/ Discovery/JWKS
│               └── identity_service.go # 用户/组织/角色领域逻辑（gRPC 供 admin 转发）
├── pkg/                                # 跨服务公共库
│   ├── license/                        # ★ 接缝①：Provider 接口 + SetProvider + NoopProvider（恒放行）
│   ├── protocol/                       # ★ 接缝②：协议扩展位（SAML/CAS 的 Verifier/SpInitiator 接口）
│   ├── directory/                      # ★ 接缝③：身份源同步接缝（LDAP/钉钉/飞书 Connector 接口 + Manual 默认实现）
│   ├── risk/                           # ★ 接缝④：风控/设备指纹接缝（AllowAll 默认实现）
│   ├── branding/                       # ★ 接缝⑤：白标化（主题/域名解析接口）
│   ├── oidc/                           # OIDC 协议实现库（纯库，可测试、可复用）
│   ├── constants/                      # 常量 + 默认数据播种（内置 org/admin 账号，count==0 守卫）
│   ├── entgo/ (+viewer/)               # Ent 公共 mixin（多租户 viewer）
│   ├── middleware/{auth, logging, ent}
│   ├── jwt/ metadata/ netutil/ mailtext/ task/ sseevent/ utils/
├── tools/
│   ├── register/                       # make register：CRUD 五处登记（wiring+server 锚点注释，幂等）
│   └── iam-tenant/                     # 运维 CLI：租户/应用管理（选配）
├── sql/postgresql/                     # 仅种子/演示数据（DDL 走 ent 自动迁移，migrate: true）
├── scripts/{deploy, docker, env}/
├── Makefile + app.mk                   # 根控聚合；app.mk 为每服务共享构建模板
├── Dockerfile                          # ARG SERVICE_NAME 出 admin/core 双镜像
├── docker-compose.yaml / docker-compose.libs.yaml
├── AGENTS.md / CLAUDE.md / README.md
```

要点说明：

- **两层 proto**（家族核心管线）：源领域层 `identity/.../user.proto` 定义 message + gRPC（无 HTTP 注解）；BFF 层 `admin/service/v1/i_user.proto` import 源消息、带 `google.api.http` 注解，REST 路径 `admin/v1/<kebab-resource>`，自定义动作冒号后缀（`admin/v1/audit-logs:export`）。`make api` 同步生成 Go + OpenAPI + 前端 TS。
- **协议端点不走 buf 生成**：`/oauth2/v2/authorize`、`/oauth2/v2/token`、`/.well-known/openid-configuration`、`/userinfo`、`/jwks.json` 按 OIDC 规范路径在 `protocol_server.go` 手写实现，逻辑收在 `pkg/oidc` 纯库里；管理面 CRUD 才走两层 proto 管线。
- **DI 手写 wiring**（家族已弃用 Wire）：`app/<svc>/service/app/wiring.go`，装配单向分层：基础设施 → 仓储 → 认证鉴权 → 服务 → 传输。`make register` 辅助 CRUD 登记。
- **迁移方案**：Ent schema + `data.yaml` `migrate: true` 启动期自动迁移；系统默认数据 Go 侧播种（`pkg/constants/default_data.go`）；`sql/` 只放演示数据——与家族一致，不引独立 migrations 目录。
- **middleware 链序**（照抄 admin 实测）：recovery → securityHeaders → logging → 审计日志（asynq 异步优先）→ validate → selector(auth + authz)。
- **端口**（家族惯例 7788/7789 段）：admin REST `:7788` + SSE `:7789`；core REST `:7790` + gRPC `:7791`（实现时可调，写入根 AGENTS.md 后不再改）。前端 dev 用 15xxx 段避开姐妹仓。

### 3.3 技术栈（对齐家族现行选型）

| 类别 | 选型 |
|---|---|
| 框架 | Kratos v2（kratos-bootstrap 全家桶：bootstrap/api/config/logger/cache/database/transport） |
| ORM | Ent（`tx7do/go-crud/entgo` 泛型仓储 + mixin/viewer 多租户） |
| DI | 手写 wiring.go |
| 存储 | PostgreSQL（pgx）+ Redis |
| 异步 | Asynq（token 清理、审计落库、组织同步任务） |
| 认证 | tx7do/kratos-authn（JWT RS256）+ golang-jwt/v5 |
| 授权 | 基础 RBAC 自研 + tx7do/kratos-authz 中间件（Casbin 引擎可选） |
| MFA | pquerna/otp（TOTP）+ go-utils/captcha |
| OIDC 协议 | 自研 `pkg/oidc`（社区版不引重量级库；实现参考OIDC 规范 + ffquip/ory 实现思路） |
| API | Protobuf + buf + protoc-gen-validate + protoc-gen-go-errors |

### 3.4 核心数据实体（ent schema 初稿，一个实体一文件）

```
users, machine_users        # 人的用户与机器用户统一建模（ZITADEL）
tenants(orgs)               # 租户/组织：owner/name 复合键语义 或 全表 tenant_id（二选一在 P0 定死）
org_units                   # 部门树
roles, permissions          # org/应用两级角色 + permission(operation+object)；支持复合角色
user_roles, role_permissions
applications                # 接入应用（OIDC client：redirect_uris/grant_types/secret）
app_grants                  # 应用授予其他租户（Project Grant 式，P1 预留表）
idp_providers               # 身份源（社区版：内置密码源；企业版：LDAP/钉钉/飞书 Connector）
consents, sessions, flows   # 授权同意 / 全局会话 / 认证流程状态机（Kratos 式 flow 对象）
login_policies              # 登录策略（密码强度、MFA 策略、会话时长——逐租户覆盖）
audit_logs                  # 登录日志/操作日志（企业版升级不可篡改链）
```

---

## 4. sdk/ 结构设计

IAM SDK 是**调用 API 的客户端**，布局采用 `sdk/<语言>/<产品>/` 二级规范：

```
sdk/
├── README.md              # 各端选型表 + 共同契约 + 语言扩展策略 + "改契约先改 proto 再同步全部 SDK" 铁律
├── go/iam/                # 服务端 SDK + Kratos 中间件形态（接入 GoWind 矩阵的主力）
│   ├── go.mod             # module go-wind-iam/sdk/go/iam
│   ├── client.go / config.go / types.go / utils.go + *_test.go   # 单层平铺
│   └── kratos/            # kratos-authn 中间件封装：token 校验 + 权限检查（可分可合的切换件）
├── web/iam/               # TS SDK（Vue3/React 通用）：登录跳转/回调/code 兑换/静默续期
│   └── package.json       # 包名 @go-wind-iam/iam-sdk；src/contract.test.ts 契约金样
└── python/iam/            # （按需触发，未立项）pyproject.toml，包名 gowind-iam-sdk
```

- **契约金样机制**（家族验证过的防漂移方案）：契约唯一真相源在 `backend/api/protos` 的 `json_name`；每端 SDK 带"契约金样测试"，字段漂移即失败；每端自带 README + AGENTS（+CLAUDE）三文档。
- 已交付：Go（矩阵接入）→ Web（控制台与自研前端）。其余语言端（Python/Node/移动端）**按需触发**：出现真实第一方消费者、且其生态标准 OIDC 库验证不满足需求时再立项（判据见 sdk/README.md「语言扩展策略」）；第三方系统一律走 OIDC 协议面及其生态标准库，不为其维护语言 SDK——多语言公共投入走协议面（如 OIDC 集成调试器）。

---

## 5. frontend/ 结构设计

单端起步（家族"adopt-one-frontend"口径），选 **vue-vben v5**（与 admin 三端中的 vben 同基座，未来可反向移植）：

```
frontend/admin/                 # pnpm + turbo
├── apps/admin/                 # 唯一应用（dev :15966，避开姐妹仓）
│   └── src/generated/api/      # buf 生成的 TS 客户端（禁手改）
├── internal/{lint-configs, vite-config, tsconfig, ...}
└── packages/{constants, locales, stores, types, utils, ...}
```

控制台页面域：租户/组织与部门、用户与机器用户、角色与权限、接入应用（client 配置 + 接入文档）、会话与登录日志、审计、系统设置（登录策略/品牌基础）。登录页本身由 core 服务提供（可定制模板），不属于控制台前端——白标化接缝在此生效。

---

## 6. Open-Core 工程化（企业版仓库）

企业仓库 = 社区仓库完整 fork：

```
go-wind-iam-enterprise/            # 私有仓库
├── ENTERPRISE.md                  # 决策记录 + 上游分叉清单（编号、冲突解法）+ 铁律
├── Makefile / Dockerfile.enterprise / docker-compose.enterprise.yaml   # 企业构建三件套
├── .github/workflows/ci.yml       # go build/vet/test 全量
├── deploy/
│   ├── CORE_VERSION               # 上游同步点 commit hash
│   ├── examples/                  # 策略/同步配置示例
│   └── keys/                      # license 密钥对 + 客户 license（gitignore）
└── backend/
    ├── pkg/licensing/             # ED25519 离线 license（bootstrap/sign/verify/reload）
    │                              #   注意：不叫 pkg/license，避免 Windows 大小写与 LICENSE 文件冲突
    ├── pkg/saml/ pkg/cas/         # 实现 pkg/protocol 接缝
    ├── pkg/directory/{ldap, dingtalk, feishu, wecom}/   # 实现 pkg/directory 接缝
    ├── pkg/risk/                  # 实现 pkg/risk 接缝（自适应风控/设备指纹）
    ├── pkg/branding/              # 实现 pkg/branding 接缝（白标）
    ├── tools/iam-license/         # keygen / issue / inspect CLI
    └── app/*/service/cmd/server-enterprise/main.go      # 企业入口：license 门闩(fail-closed) → RunApp
```

- 企业入口仅数行：`licensing.MustBootstrapFromEnv()` → `defer lic.StartReloader(24h)` → `app.RunApp(version)`——社区侧从第一天抽出的 `app/` 装配包使"同一份装配、两种形态"零成本。
- 能力开关：社区代码用 `license.Enabled/Require` 判断能力，不在入口层特判；前端经 `/capabilities` 感知（如含 `saml` 才显示 SAML 配置页）。
- 版本：企业版 `-e1` 后缀；CHANGELOG 逐字节随上游；根 LICENSE=专有声明、backend/LICENSE=MIT 原文（版权归属保留）。
- 分叉清单三类：接缝点修改（回流上游）/ 纯新增（永不冲突）/ 根文件解法表（LICENSE 取企业版、README 取上游）。

### 接缝总表（社区仓库 ↔ 企业仓库）

| 接缝（社区 pkg） | 接口语义 | Noop 默认实现 | 企业实现 |
|---|---|---|---|
| `pkg/license` | 能力门闩 Provider（Valid/Allows/Capabilities） | 恒放行、企业能力恒关 | `pkg/licensing`（ED25519） |
| `pkg/protocol` | SAML/CAS 协议插件位 | 仅 OIDC/OAuth2 注册 | `pkg/saml` `pkg/cas` |
| `pkg/directory` | 身份源 Connector（拉取/推送用户与组织） | 手动维护（内置源） | ldap/dingtalk/feishu/wecom |
| `pkg/risk` | 认证风险判定（是否要求增强认证） | AllowAll | 自适应风控/设备指纹 |
| `pkg/branding` | 租户级登录页主题/域名 | 内置默认主题 | 白标化引擎 |

### 与 go-wind-admin 的集成（可分可合）

- admin 保留现有内置 JWT 本地鉴权（单机体验零依赖）；
- 增加配置段（如 `auth.mode: local | external-iam`）切到外部认证中心：走 SDK Go 端的 Kratos 中间件（OIDC 发现 + token 校验 + 权限检查）；
- 切换配置与 SDK 中间件是 P4 交付物，admin 侧改动收敛在一个配置文件 + 一个中间件装配分支。

---

## 7. 治理文件与文档体系

| 文件 | 规范（家族现行标准） |
|---|---|
| `AGENTS.md`（根） | 项目定义 → 仓库树 → 模块速记表 → 数据流图 → 全仓铁律（契约唯一真相源在 proto、生成物禁手改、三语 README 同步 checklist、提交前分模块自查） |
| `CLAUDE.md` | 每目录一份，仅一行 `@AGENTS.md` 引用 |
| `README` 三语 | `README.md`（中文主文档）/ `README_en.md` / `README_ja.md` 结构严格对齐 |
| `CHANGELOG.md` | Keep a Changelog 中文规范 + 语义化版本，仅记使用者可感知变更 |
| `SECURITY.md` | 私下上报渠道 + SLA（3 日确认 / 7 日反馈） |
| `docs/` | 英文文件名 + 中文内容：`architecture.md`、`development_guide.md`、`tutorial.md`（编号章节 `01-*.md`）、`sdk_integration.md`、`protocol_oidc.md`、`deploy_guide.md` + 本两篇调研/结构设计 |

---

## 8. 实施路线图

| 阶段 | 交付物 | 对应验证 |
|---|---|---|
| **P0 骨架** | 双服务目录 + buf 管线 + ent schema 基础实体 + Makefile/Dockerfile + AGENTS.md 体系 | `make api/build` 通过；ent 自动迁移建表 |
| **P1 领域核心** | 用户/组织/部门/角色/权限 CRUD + RBAC 鉴权 + 默认数据播种 + admin BFF | 控制台可管理用户角色（此时可先复用 admin 前端模板） |
| **P2 协议（战略第一优先）** | `pkg/oidc`：授权码+PKCE、Discovery/JWKS/UserInfo、会话 + 登录 flow 状态机 + TOTP MFA + 登录日志 | 用 Grafana/GitLab 实测 OIDC SSO 接入（开源发布的试金石） |
| **P3 控制台** | vue-vben 单端控制台全部页面域 + `/capabilities` | 三端→单端 typecheck 门禁 |
| **P4 SDK 与集成** | sdk/go/iam（+kratos 中间件）、sdk/web/iam；admin 切换配置 | go-wind-admin 以 external-iam 模式接入实测 |
| **P5 企业层** | fork 企业仓库 + 接缝五件套填充 + license CLI + 构建三件套 | 企业入口 fail-closed 门闩测试 |

社区版首发（P0–P4）即为完整可用的 OIDC 认证中心——协议能力全量在社区版，这是与 Casdoor/ZITADEL 竞争的入场券，也是矩阵内账号互通的基础。

---

## 附：关键参考文件

- `D:/GoProject/go-wind-admin/backend/AGENTS.md` —— 家族后端规范（两层 proto、wiring、CRUD 十步流程）
