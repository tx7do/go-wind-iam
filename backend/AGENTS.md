# Backend Agent Guide — go-wind-iam

本文件是 AI 编码助手(以及新人)在本目录 `backend/` 下工作时的权威指南。
请先通读,再动手。

本仓库是 GoWind 家族项目(通用骨架规范对齐 `go-wind-admin` 家族模板)。
**工作流铁律:拷贝 → 阉割 → 修改 → 添加功能;不要自创结构。**
任何新文件先问"母本里有没有对应物":有则拷贝后裁剪,没有才新建。

## 1. 定位与 Open-Core 边界

go-wind-iam 是 GoWind 矩阵的统一认证中心(SSO),**纯开源项目(2026-12-17 起
不做闭源版)**:全部功能直接进本仓库——OIDC/OAuth2、SAML/CAS、LDAP/飞书/钉钉
同步、自适应风控、白标化、强审计等。第 7 节接缝接口保留为**模块化扩展点**
(Noop 默认实现由本仓逐步替换为真实实现),不再是版本切分边界。

| 功能模块 | 现状 | 规划(全部进本仓) |
|---|---|---|
| 基础认证 | 账号密码/验证码/TOTP 二段式 ✅ | WebAuthn/Passkey、自适应风控(接缝已留)、设备指纹 |
| 标准协议 | OAuth 2.0 + OIDC ✅ | SAML 2.0、CAS(走 pkg/protocol 接缝) |
| 组织与同步 | 手动维护 + 基础 RBAC ✅ | LDAP/AD 双向同步、飞书/钉钉/企微同步(走 pkg/directory 接缝) |
| 租户与隔离 | 单租户/逻辑多租户 ✅ | 独立库/独立域名多租户、白标化(走 pkg/branding 接缝) |
| 合规与审计 | 登录/操作/权限/数据访问审计 ✅ | 不可篡改审计链、密码强合规、强制改密 |

## 2. 技术栈

| 维度 | 选型 |
|---|---|
| 语言 | Go 1.26.4 |
| 微服务框架 | [Kratos v2](https://go-kratos.dev/) `go-kratos/kratos/v2` |
| ORM | [Ent](https://entgo.io/) `entgo.io/ent`(泛型仓储 `tx7do/go-crud/entgo`) |
| 依赖注入 | 手写装配(wiring.go,无 DI 框架,make register 辅助登记) |
| 业务库 | PostgreSQL(`lib/pq`、`jackc/pgx`) |
| 缓存/队列 | Redis(`redis/go-redis/v9`)、[Asynq](https://github.com/hibiken/asynq) 任务队列 |
| 鉴权 | JWT(`golang-jwt/jwt/v5`、`tx7do/kratos-authn`)、Casbin/OPA(`tx7do/kratos-authz`) |
| API 协议 | Protocol Buffers(`api/protos/`)→ 生成 Go HTTP/gRPC + OpenAPI |
| 构建/工具链 | Makefile + [buf](https://buf.build/) + 一系列 `protoc-gen-*` 插件 |

## 3. 仓库结构

```
backend/
├── api/
│   ├── protos/          # .proto 契约(唯一真相源,按业务域分目录)
│   │   ├── identity/    # 租户/用户/组织单元/岗位
│   │   ├── authentication/ # 登录/MFA/登录策略/凭证
│   │   ├── permission/  # 角色/权限/权限组
│   │   ├── resource/    # 菜单/API 资源
│   │   ├── dict/ audit/ task/ # 字典/审计/任务
│   │   └── admin/service/v1/  # BFF REST 契约(i_*.proto)
│   └── gen/             # 生成产物 —— 禁止手改
├── app/                 # 两个可独立部署的微服务
│   ├── admin/           # 管理控制台 BFF(REST :5600 + SSE :5601,gRPC 转发 core)
│   └── core/            # 领域核心(gRPC 服务 + ent 持久化;OIDC 端点后续加在此)
├── pkg/                 # 跨服务复用的基础库
│   ├── license/ sso/ protocol/ directory/ risk/ branding/  # ★ Open-Core 接缝
│   └── constants/ entgo/ jwt/ mailtext/ masking/ metadata/ middleware/ netutil/ serviceid/ task/ utils/
├── sql/postgresql/      # 种子/示例数据(DDL 走 ent 自动迁移)
├── scripts/             # 部署、docker、env 脚本
└── Makefile + app.mk    # 顶层编排(api / ent / register / build / ...)
```

### 单服务 DDD 分层(`app/<svc>/service/`)

```
├── app/           # ★ 可导入装配包:app.go(RunApp) + wiring.go(手写 DI)
│                  #   企业版入口复用同一份装配(先注入 license,再 RunApp)
├── cmd/server/    # 入口(main.go,仅 var version + RunApp)
├── configs/       # YAML 配置(按关注点拆分)
└── internal/
    ├── data/      # 数据访问层(ent/schema + *_repo.go + client/)
    ├── server/    # 传输层(admin: rest/sse;core: grpc/asynq)
    └── service/   # 业务用例层(<域>_service.go)
```

admin 是 BFF:不直连数据库,仓储层由对 core-service 的 gRPC 客户端替代
(服务发现经 etcd,见 `configs/registry.yaml` 与 `pkg/serviceid`)。

## 4. 核心工作流(务必按顺序)

### 改 API 契约
1. 编辑 `api/protos/<domain>/.../*.proto`(唯一真相源)。源领域层不带 HTTP 注解;
   BFF 的 REST 契约在 `api/protos/admin/service/v1/i_*.proto`(import 源领域消息,
   按需裁剪 RPC 面)。
2. `make api` —— buf + protoc 插件重生成 `api/gen/`;`make openapi` 生成 OpenAPI。
3. **绝对不要手改 `api/gen/` 下任何文件。** 生成结果不对,回去改 proto 或插件配置。

### 改数据模型(Ent)
1. 改 `app/core/service/internal/data/ent/schema/`(一个实体一个文件,家族 mixin:
   `AutoIncrementId64/TimeAt/OperatorID64/Remark` + 本仓 `SoftDelete`)。
2. `make ent`(或 `cd app/core/service && ent generate --feature privacy --feature entql
   --feature sql/modifier --feature sql/upsert --feature sql/lock ./internal/data/ent/schema`)。
3. DDL 由 `data.yaml` 的 `migrate: true` 启动期自动迁移,不维护独立 migrations 目录。

### 改依赖装配
1. core 在 `app/core/service/app/wiring.go`、admin 在 `app/admin/service/app/wiring.go`
   对应分层小节追加构造行(CRUD 标准形态可用 `make register` 注入)。
2. 装配严格单向分层:基础设施 → 仓储/客户端 → 服务 → 传输;漏登记编译期报错。

### 构建 / 运行
- 顶层:`make build`(含 api/openapi 生成)/ `make build_only`。
- 本地依赖:`docker compose -f docker-compose.libs.yaml up -d`(etcd/jaeger/redis/postgres)。
- 单服务:`cd app/<svc>/service && go run ./cmd/server -c ./configs`。
- 常用:`make help`。

## 5. 必须遵守的约定

1. **生成代码神圣不可侵犯。** `api/gen/`、`internal/data/ent/` 非 schema 文件全是产物。
2. **错误用 Kratos errors**(proto 定义错误码,`protoc-gen-go-errors` 生成)。
3. **配置走 YAML**,敏感项走环境变量;不要把密钥写进 yaml。
4. **仓储骨架照 `go-crud` 泛型签名**(10 个类型参数,顺序固定),必须注册
   `copierutil.NewTimeStringConverterPair()` + `NewTimeTimestamppbConverterPair()`,
   enum 字段注册 `mapper.NewEnumTypeConverter`。
5. **注释中英双语**;日志用 `ctx.NewLoggerHelper("模块/子模块")`。
6. **软删除语义**:删除 = 停车(`SetDeletedAt` + 状态拨 OFF);回收站读已删行走
   `schema.SkipSoftDelete(ctx)` 旁路。
7. **提交前自查:** `go build ./...` + `go vet ./...` + `go test ./...` 全绿;
   改了 proto/ent 必须重新生成并提交生成物。

## 6. 常用命令速查

```bash
make help            # 列出全部目标
make api             # proto → go + tag 生成
make openapi         # OpenAPI 文档 → app/admin/service/cmd/server/assets
make ent             # ent 代码生成
make register        # 新模块装配登记
make build           # 构建全部服务
make test            # 单测
make lint            # golangci-lint
```

## 7. Open-Core 接缝(pkg/ 六件套)

社区版只定义接口 + 默认实现;能力字符串常量只在企业侧定义;
业务代码用 `license.Enabled/Require` 判能力,不在入口层特判;
前端经 `/admin/v1/capabilities` 感知能力清单。

| 接缝包 | 接口语义 | 社区默认实现 | 企业版实现 |
|---|---|---|---|
| `pkg/license` | 能力门闩 Provider(Valid/Allows/Capabilities/Limits) | `NoopProvider`(恒放行、能力恒关) | ED25519 离线 license |
| `pkg/sso` | 外部 SSO 校验器(AuthorizeURL/Verify) | 未装配 = 入口返回不可用 | OIDC 校验器 |
| `pkg/protocol` | 附加协议插件注册位(SAML/CAS) | 空注册表(仅内置 OIDC) | `pkg/saml` `pkg/cas` |
| `pkg/directory` | 身份源 Connector(Pull 快照) | 空(手动维护) | ldap/feishu/dingtalk/wecom |
| `pkg/risk` | 登录风险判定(Evaluate) | `AllowAllEvaluator` | 自适应风控/设备指纹 |
| `pkg/branding` | 登录页品牌解析(Resolve) | `NoopProvider`(回退租户字段) | 白标化引擎 |

企业版仓库工作流:本仓库整体拷贝到 go-wind-iam-enterprise → 二开闭源功能;
新增企业特性只加新文件/新目录,必须改 core 的接缝改动回流上游;
企业入口 `licensing.MustBootstrapFromEnv()`(fail-closed)→ `app.RunApp(version)`。

## 8. 调试提示

- `wiring.go` 漏登记在调用处直接编译报错 → 对照「改依赖装配」补构造行。
- admin 起不来/转发 503 → 确认 etcd 与 core-service 已起(注册名
  `gowind-iam/core-service`,见 `pkg/serviceid`)。
- 登录密码是 AES-128-CBC 信封(key `f51d66a73d8a0927`,前端加密,`NeedDecrypt=true`);
  本地 curl 冒烟用 `base64(AES(key,iv=key,plain))` 构造。
- 空库首次部署:默认管理员 `admin`,默认密码在 `pkg/constants/default_data.go`
  (`DefaultUserPassword`),种子数据由各服务懒创建。

## 8. RBAC 授权引擎(P1 已接线)

admin BFF 挂 OPA 引擎(`configs/auth.yaml` 的 `authz.type`,默认 opa)做 (path, method) 级鉴权:

- **策略快照**:`RoleService.ListRoleApiEndpointPolicies`(core gRPC)返回全量角色的
  端点绑定快照;admin 的 `internal/data/authorizer_provider.go` 拉取后装载进引擎
  (绑定存 (path, method),端点删除/重建不影响策略有效性)。
- **装载时机**:admin 启动期(wiring)+ 角色变更后(BFF RoleService.resetPolicies 热更新,
  无需重启/重登录即生效)。
- **同步即收敛**:core 的 `ApiService.SyncApis` 成功后自动把两个模板权限的端点绑定
  刷新到语义化全集(platform:admin=全部端点;tenant_manager=全集−黑名单,
  见 `constants.TenantManagerDeniedApiPrefixes`)。空库播种时序:core 先播种权限
  (绑当时可能为空的全集)→ admin 起来同步 API → SyncApis 收敛补全。
- **authorizer 引擎**在 `pkg/authorizer`(自 go-utils/authorizer 拷贝进仓,消除
  kratos-bootstrap/logger 版本冲突;OPA 模型解析失败时 fail-closed 全量拒绝)。
- **策略拉取的调用身份**:core 的 ent viewer 中间件要求 operator 元数据,
  provider 里用 `metadata.NewContext` 注入系统身份(平台管理员 0 + ALL scope)。
- **登录门槛**:core 登录链路要求用户角色持有 `sys:access_backend` 权限,
  否则 403 insufficient authority(造测试用户时必须带上)。
- **排查**:`reloaded policy rules [N]` 缺失 = 策略没装载;401 metadata 报错 =
  系统身份调用缺 operator 元数据。

## 9. OIDC Provider(P2 已接线)

core-service 的 REST(:7790,`server.yaml` 的 `server.rest`)承载 OIDC 端点,
规范路径(第三方系统 Discovery 自动发现,零适配接入):

- `/.well-known/openid-configuration` / `/jwks.json` —— 发现与公钥
- `GET /oauth2/v2/authorize` —— 授权端点(浏览器流;强制 PKCE,无会话跳内置登录页)
- `POST /oauth2/v2/login` —— 内置登录页表单(明文密码,HTTPS 部署;与控制台 AES 信封是两条链路)
- `POST /oauth2/v2/token` —— 授权码 + PKCE verifier 兑换(令牌集:id_token/access_token/refresh_token)
- `GET /userinfo` —— Bearer access_token 按 scope 裁剪 claims
- `GET /oauth2/v2/logout` —— 清 IAM 会话

**架构**:签名细节在 `pkg/oidc` 纯库(discovery/keys/token/pkce/errors + devkey);
流程编排 `app/core/service/internal/service/oidc_service.go`;
HTTP 装配 `internal/server/protocol_server.go`(手写路由,不走 buf 生成)。

**数据**:`iam_applications`(client 注册:client_id 唯一,secret sha256 hash 存储,
redirect_uris/grant_types/scopes JSON 数组)+ `iam_authorization_codes`(一次性授权码)。

**安全语义(改动前必读)**:
- redirect_uri 白名单精确匹配;错误回跳只在回调已过白名单(redirectTrusted)时发生,
  否则直接 400——open redirect 防线,勿删;
- 授权码一次性(used 标记,重放拒绝);
- PKCE 强制(S256/plain;verifier 语法校验 43~128);
- 登录门槛与控制台同口径(需 sys:access_backend);
- 协议端点的 repo 调用统一 SystemViewerContext(ent 隐私中间件要求);
  BFF→core 的策略/元数据系统身份调用需 metadata.NewContext 注入 operator。

**配置**:issuer 走 `OIDC_ISSUER`(默认 http://localhost:7790,生产必须 HTTPS 域名);
签名密钥走 `OIDC_SIGNING_KEY_FILE`(PEM 文件;未配置用 pkg/oidc 内置开发密钥并启动告警,
私钥随源码分发无保密性,生产必须覆盖)。

**管理面(P2.5 已接线)**:`/admin/v1/applications` BFF 域(仅平台管理员):
创建即签发 client_id(slug+随机后缀)与 client_secret(明文仅返回一次,服务端存
sha256 hash);`POST .../{id}/secret:reset` 重置(旧密钥立即失效);client_id 为协议
身份键不可改。域端点已入 TenantManagerDeniedApiPrefixes(平台专属)。

**refresh 旋转(P3)**:refresh token 为 opaque(32B),服务端 Redis 登记
(`iam:oidc:rt:<token>`,TTL 8h);grant_type=refresh_token 兑换即旋转(旧的立即失效,
重用拒绝),范围不放大。吊销入口 RevokeRefreshToken(logout/改密后调用)。

**TOTP 二段式(P3)**:登录两步——密码通过后若用户有 ENABLED 的 TOTP 因子
(`sys_user_mfa_factors`,status=ENABLED)不签发令牌,只返回 `mfa_operation_id`
(挑战上下文存 Redis,含已装配 payload),前端跳动态码页;`totp.ValidateCustom`
(±1 窗口)校验。挑战失败 3 次作废、同码窗口内重放拒绝、通过后复核用户状态。

**MFA 闸门位置(改动前必读)**:闸门在 `issueTokensForUser` 中、`resolveUserAuthority`
**之后**——权限/租户/后台权限全过才发挑战,避免「密码对但无后台权限」的用户白过动态码。
闸门依赖注入的 `mfaFactorRepo`/`mfaChallengeCache`,构造函数漏赋值会静默直通
(鉴权路径无 nil 报错,只是永不触发),改动构造函数后必须跑一次绑定 TOTP 的登录冒烟。

**MFA 因子唯一真相源**:`sys_user_mfa_factors` 是 MFA 的唯一事实表,控制台管理面
与 OIDC 内置登录页(`OidcService.enabledTotpSecret`)都读它。早期登录页读
`sys_user_credentials` 的 TOTP 行,导致控制台绑定后协议登录页完全不要求动态码
——新增 MFA 入口时必须确认两侧同表。登录页错码留在动态码页(密码经隐藏字段接力),
错密码才回密码页。

**MFA enroll 管理面(P9)**:`/admin/v1/mfa/*`(status/methods/enroll:start/enroll:confirm/
disable/DELETE {id}/verify)已落地,`verify` 在鉴权白名单内。enroll 30s 冷却、
已绑定拒绝重复注册、解绑需 step-up 动态码。TOTP secret 经全局 AES-256-GCM
加密器落库(`ENCRYPTION_KEY`),**启用加密后不可更换 key**,否则已存 secret 无法解密。

**SDK(P4)**:`sdk/go/iam`(独立 module):OIDC 客户端(Discovery 驱动/授权码+PKCE/
refresh 旋转/userinfo/id_token 与 access_token 本地 JWKS 验签)+ `kratos/` 中间件
(资源端零回查,Bearer 校验 + 角色断言 + claims 注入 context)——GoWind 矩阵
external-iam 接入的切换件。claims 契约与签发端(pkg/oidc)对齐,金样测试兜底。
**fresh 部署顺序约束**:admin 的策略装载必须晚于 apiService.init(空库首启时
API 同步→模板权限收敛→装载),否则首轮策略为空全端点 403(wiring 已固定顺序)。

**back-channel logout(P5)**:application 注册 backchannel_logout_uri;会话记录
授权过的 client(login/authorize 发码时);logout 时向各 client POST logout_token
(规范 events claim,无 nonce;fire-and-forget,失败仅审计日志)。注意:通知 URL
本地冒烟须显式 127.0.0.1(Windows localhost 解析 IPv6 会被 mock 的 IPv4 绑定静默挂起)。

**待办**:登录 flow 状态机对象化;WebAuthn/Passkey 与备份码(proto 已留);
python/iam SDK。
