# 与一线 IAM 产品的功能差距与补齐路线图

> 建立日期：2026-12-17
> 定位：对标 Keycloak / ZITADEL / Casdoor / Auth0 / Okta / Ory 的**公开能力面**，逐项标注 go-wind-iam 现状。
> 用法：选型对外宣传口径前必读——**别把「proto 有声明」当「已实现」**；排期按本文的分级优先级走。
> 相关：[iam_products_analysis.md](./iam_products_analysis.md)（设计输入）、[project_structure.md](./project_structure.md)（结构约束）。

---

## 0. 读法约定

| 标记 | 含义 |
|---|---|
| ✅ | 已实现且有 E2E 或单测覆盖 |
| 🟡 | 部分实现：主链路能用，缺关键分支/边界/管理面 |
| 📝 | 仅 proto / 表结构有声明，**无实现**（对外不可宣称） |
| ❌ | 完全没有 |

差距分级：**A = 一线产品的地板线**（缺了没法同台竞争）；**B = 招投标/企业采购常见硬指标**；
**C = 差异化加分项**。级别决定排期先后，不是「想不想做」。

---

## 1. 能力矩阵

### 1.1 协议与联邦

| 能力 | Keycloak | ZITADEL | Auth0 | 本仓 | 级 |
|---|---|---|---|---|---|
| OIDC 授权码 + PKCE | ✅ | ✅ | ✅ | ✅ | — |
| Discovery / JWKS / UserInfo | ✅ | ✅ | ✅ | ✅ | — |
| refresh 旋转 | ✅ | ✅ | ✅ | ✅ | — |
| Back-channel logout | ✅ | ✅ | ✅ | ✅ | — |
| **SAML 2.0 SP 接入** | ✅ | ✅ | ✅ | ❌ | **A** |
| **社交 / 企业 IdP 联邦（身份代理）** | ✅ | ✅ | ✅ | ❌ | **A** |
| **账号链接（同一人多身份源）** | ✅ | ✅ | ✅ | ❌ | **A** |
| **SCIM 2.0 出入向** | ✅ | 🟡 | ✅ | ❌ | B |
| **LDAP / AD 用户联邦** | ✅ | 🟡 | ✅ | ❌ | B |
| RFC 8693 Token Exchange | 🟡 | ✅ | 🟡 | ❌ | C |
| DPoP / mTLS 持有者绑定 | 🟡 | 🟡 | 🟡 | ❌ | C |

> **A 级缺口的杀伤力**：没有 SAML 进不了政企存量系统；没有社交登录，CIAM 场景注册转化直接砍半。这两项是「能否被称作 IdP」的分水岭。

### 1.2 认证与 MFA

| 能力 | Keycloak | ZITADEL | Auth0 | 本仓 | 级 |
|---|---|---|---|---|---|
| 密码登录 + 二段式 | ✅ | ✅ | ✅ | ✅ | — |
| TOTP | ✅ | ✅ | ✅ | ✅ | — |
| **备份码** | ✅ | ✅ | ✅ | 📝 | **A** |
| **WebAuthn / Passkey** | ✅ | ✅ | ✅ | 📝 | **A** |
| **自助注册** | ✅ | ✅ | ✅ | 🟡（仅 API，无邮件验证/防刷） | **A** |
| **找回密码 / 邮箱验证** | ✅ | ✅ | ✅ | ❌ | **A** |
| 短信 / 邮件 OTP | ✅ | ✅ | ✅ | 📝（通道有，OTP 无） | B |
| 会话管理面（列表 / 踢出 / 并发限制） | ✅ | ✅ | ✅ | 🟡（Redis 有会话，无管理面） | **A** |
| 记住设备 / 信任设备 | ✅ | ✅ | ✅ | ❌ | B |
| 暴力破解锁定 | ✅ | ✅ | ✅ | 🟡（登录策略有 IP/时间限制，无失败计数锁定） | **A** |
| 条件访问 / 自适应风控 | 🟡 | 🟡 | ✅ | 🟡（`pkg/risk` 接缝 Noop） | C |

### 1.3 授权与权限

| 能力 | Keycloak | ZITADEL | Auth0 | 本仓 | 级 |
|---|---|---|---|---|---|
| RBAC（角色 / 权限 / 分配） | ✅ | ✅ | ✅ | ✅ | — |
| OPA 策略引擎 + 热更新 | — | — | — | ✅（本仓强项） | — |
| 角色继承 / 复合角色 | ✅ | 🟡 | 🟡 | 🟡 | B |
| 权限进 token claim | ✅ | ✅ | ✅ | ✅ | — |
| **ReBAC 对象级授权** | 🟡 | ✅ | 🟡 | ❌（`authorizer` 接缝预留） | C |
| ABAC 条件收窄 | ✅ | ✅ | ✅ | ❌（策略里预留字段） | C |

### 1.4 身份生命周期

| 能力 | Keycloak | ZITADEL | Auth0 | 本仓 | 级 |
|---|---|---|---|---|---|
| 用户 / 组织 / 部门 CRUD | ✅ | ✅ | ✅ | ✅ | — |
| 多租户隔离 | 🟡（realm） | ✅ | ✅ | ✅ | — |
| **成员邀请（邮件 + 令牌）** | ✅ | ✅ | ✅ | ❌ | **A** |
| 批量导入导出 | ✅ | ✅ | ✅ | 🟡（审计有导出，用户无导入） | B |
| **自助资料 / 改密 / 解绑** | ✅ | ✅ | ✅ | 🟡（资料有，改密走策略） | B |
| 账号注销（GDPR 删除权） | ✅ | ✅ | ✅ | ❌ | B |
| 动态组成员 | ✅ | 🟡 | ✅ | ❌ | C |
| JIT 特权激活（PIM 式） | 🟡 | 🟡 | 🟡 | ❌ | C |

### 1.5 运维与治理

| 能力 | Keycloak | ZITADEL | Auth0 | 本仓 | 级 |
|---|---|---|---|---|---|
| 审计日志（登录 / 操作 / 数据访问） | ✅ | ✅ | ✅ | ✅（三域 + 导出） | — |
| 登录策略（IP / 时间 / 地区） | ✅ | ✅ | ✅ | ✅ | — |
| 管理控制台 | ✅ | ✅ | ✅ | ✅（vue-vben） | — |
| **同意管理（consent 记录 / 撤销）** | ✅ | ✅ | ✅ | ❌ | **A** |
| **会话与设备可见性** | ✅ | ✅ | ✅ | ❌ | **A** |
| 多语言界面 | ✅ | ✅ | ✅ | ✅（三语） | — |
| 品牌定制（登录页白标） | ✅ | ✅ | ✅ | 🟡（`pkg/branding` 接缝，Noop） | B |
| Hook / Action 扩展 | ✅ | ✅ | ✅ | ❌ | C |
| 指标 / 健康检查端点 | ✅ | ✅ | — | 🟡 | B |

---

## 2. 差距结论

**总账**：A 级 9 项、B 级 10 项、C 级 7 项。

已建成的部分是**硬底子**（协议规范度、OPA 授权、三域审计、多租户、完整控制台），这些恰好是多数开源 IAM 的软肋，不能丢。但 A 级缺口全在**"用户从哪来、怎么进得来、出事怎么管"**三条线上：

1. **进得来**：没有自助注册闭环、找回密码、社交/SAML 联邦 → 只能靠管理员手工建号，CIAM 场景基本不可用；
2. **管得住**：没有会话管理面、没有失败锁定、没有 consent 记录 → 出了事只能翻日志，不能踢人；
3. **够得着**：没有 SAML/SCIM/LDAP → 政企存量系统接不进来，也进不了采购清单。

所以补齐顺序按 A → B → C，且 A 级内部再按「无它则整类场景不可用」排序。

---

## 3. 路线图（P11 起）

> 每阶段收尾都必须：`go build/vet/test` 全绿 + 前端 `vue-tsc` 全绿 + 该阶段 E2E 脚本入仓 + 文档更新。契约改动一律 proto → `make api`。

### P11 — 会话与设备可见性（A，最小代价最大收益）— ✅ 已完成

一线产品的「设备/会话管理」是安全事件的第一响应面。

- [x] 会话列表（设备 UA、IP、最后活跃、登录方式）
- [x] 单会话踢出 / 全部踢出 / 踢出其他会话
- [x] 管理面「某用户的会话」视图（管理员代踢，强制下线）
- [x] 用户自助「我的登录设备」页（个人中心 → 登录设备）
- [x] 控制台登录（密码 / 密码+动态码）与 OIDC 授权页登录**均**落会话，
      「当前设备」由前端 `X-Session-Id` 头标记
- [x] 会话并发上限策略（单用户 10 个，超出按最后活跃踢最旧）
- [x] 地理位置解析（IP → 国家/省/市，内网显示「局域网」）

**验收（已通过）**：A 设备登录 → B 设备在列表中可见且非当前 → 「踢出其他设备」
后仅剩 A；踢出会话连带吊销其 refresh token 并回登录页。

**实现要点**：Redis 裸 key + ZSET 索引（score = lastSeen，`sessionTTL` 8h）；
删除会话时清索引、删 key、吊销 refresh、back-channel 通知。控制台登录补建会话
是刻意为之——否则「登录了后台却看不见这台机器」，用户会以为功能坏了。

IP 由 admin 网关写入 gRPC 元数据 `x-client-real-ip` 透传给 core——core 只有 gRPC
上下文，拿不到 HTTP 头，不透传则 IP/地理位置永远是空的。地理位置用内嵌库数据，
解析失败静默降级（只是展示项，不能拖累登录）。

并发上限取**淘汰最旧**而非拒绝新建：登录体验优先，用户总能在新设备上登进来。

### P12 — 自助注册与找回闭环（A，CIAM 入场券）✅ 已完成

- [x] 注册：邮箱验证码校验 → 建号（分配默认角色 `federation:user`）→ 可直接登录
- [x] 找回密码：邮箱验证码 → 限时一次性 → 重置后全端下线
- [x] 注册防刷：验证码 + IP 每小时频控 + 同邮箱 60s 重发节流 + 失败 5 次作废
- [x] 邮箱变更双向确认：新邮箱验证码确认 + 旧邮箱变更通知
- [ ] 手机验证码注册/找回（SMS 渠道已具备，待按需接入）

**验收（已通过）**：全流程无管理员介入；验证码重放拒绝；改密后旧 refresh 全失效。

**实现要点**
- 验证码缓存 `VerificationCodeCache`（`app/core/service/internal/data/verification_code_cache.go`）：
  Redis 按 `verify:code:<scene>:<target>` 存码，Lua 原子「比较+取即删」防并发双花；
  `verify:attempt:` 失败计数（5 次作废）、`verify:resend:` 60s 重发节流、`verify:ip:` 每 IP 每小时 20 次。
  场景隔离：`register` / `reset_password` / `email_bind` 三套独立，不能串用。
- 6 个 RPC（`authentication.proto` + admin `i_authentication.proto`）：
  `SendRegisterCode`/`RegisterByCode`、`SendPasswordResetCode`/`ResetPasswordByCode`、
  `SendEmailBindCode`/`ConfirmEmailBind`；前 4 个进 admin 白名单（公开），后 2 个需登录。
- 邮件发送：`NotificationChannelRepo.GetFirstEnabledEmailChannel` 取首个启用 EMAIL 渠道，
  经 `tx7do/go-utils/mailer` 直发（不走通知路由，避免关键路径被路由配置拖累）；
  文案走 `pkg/mailtext`（`RegisterCode`/`PasswordResetCode`/`ContactBindCode`/`EmailChangedNotice`），
  找回密码与邮箱换绑可被 `sys_notification_templates`（`pwd_reset_code`/`contact_bind_code`）覆写。
- **改密全端下线**：`ResetPasswordByCode` 同时做两件事——
  `oidcService.RevokeAllSessions`（OIDC 授权码流程会话 + 其 refresh token）与
  `authenticator.RevokeUserToken`（admin/client 两种 clientType 的 `userTokenCache` 令牌）。
  前者删 Redis `iam:oidc:sess:*` 与 `iam:oidc:sessrt:*`，后者清 `iam:authn:*` 的 access/refresh 集合。
- 注册默认角色：环境变量 `REGISTER_DEFAULT_ROLE_CODES`（缺省 `federation:user`），
  复用 P14 种子化的非模板角色，避免无权限 403。
- 前端：注册页 / 找回密码页（倒计时重发）、登录页开放「找回密码」入口、
  个人中心「账号绑定」tab 新增「邮箱换绑」卡片。

### P13 — 备份码 + WebAuthn/Passkey（A，MFA 完备性）✅ 已完成

proto 已声明 `BACKUP_CODE`/`WEBAUTHN`，只有 TOTP 落地。

**备份码实现要点（已完成）**
- 表 `sys_user_backup_codes`：一码一行，`code_hash` 存 HMAC-SHA256 十六进制，`batch_id` 支持整批作废，`used_at` 标记已用
- 生成 `POST /admin/v1/mfa/backup-codes`：一次 10 个、明文仅返回一次；新批落库后才删旧批（中途失败只残留旧码，不会「一个都没有」）
- 校验：登录挑战的 `totp_code` 字段兼收备份码，TOTP 不中再回退备份码，走同一失败计数与限流；消费靠「条件更新 + 影响行数」防并发双花
- 前端：安全设置页显示剩余数/生成时间，重新生成前二次确认，弹窗仅显示一次并支持一键复制；登录页动态码框放宽到 9 位并提示可填备份码

**WebAuthn/Passkey 实现要点（已完成）**
- 表 `sys_user_webauthn_credentials`：一人多凭据，`credential_id` 全局唯一；记 `sign_count`/`transports`/`aaguid`/`backup_eligible`/`backup_state`/`last_used_at`（不复用 `sys_user_mfa_factors`，其 `(tenant,user,method)` 唯一约束装不下多凭据）
- 依赖 `github.com/go-webauthn/webauthn`；RP 配置走 `conf.proto` 的 `WebAuthn`（`rp_id`/`rp_display_name`/`origins`），本地为 `localhost`
- 注册：`BeginRegistration` 落 ceremony 缓存（`mfa:webauthn:reg:<op>`，取即删防重放），ResidentKey=Required、UV=Preferred、排除已有凭据；`FinishRegistration` 校验 attestation 后落库，独立 `label` 参数作为凭据显示名
- 登录：`StartMFAChallenge`（免鉴权，`PeekLoginChallenge` 定位用户）返回断言 options；`VerifyMFAChallenge` 走 WebAuthn 回退分支，凭据归属校验 `ownerID == 挑战用户`，`sign_count` 回退只 Warn 不拒，成功后置 `last_used_at`
- 两个 operationId 各司其职：`operation_id` 定位登录挑战，`webauthn_operation_id` 定位断言 ceremony
- 凭据管理：`ListEnrolledMethods` 追加 `passkey.all` 汇总行（`Passkey × N`）；`RevokeMFADevice` 支持 `passkey.<credential_id>` 单删与 `passkey.all` 全删
- 契约：`DELETE /admin/v1/mfa/{id}`（路径变量统一 `{id}`，`RevokeMFADeviceRequest.id`）；`POST /admin/v1/mfa/challenge` 免鉴权并入 rest_server 白名单
- 登录审计：`VerifyMFAChallenge` 纳入登录审计，请求体含 webauthn 时 `login_method` 记为 `FIDO2`
- 前端：`utils/webauthn.ts` 封装 base64url 与凭证创建/断言；登录页 Passkey 按钮；安全设置页 Passkey 卡片（添加/全部解绑）

- 备份码：生成 10 组、仅一次明文、哈希存储、用一废一、用尽提醒 ✅
- WebAuthn：注册（attestation 校验）/ 断言登录 / 凭据管理 / 单凭据删除 ✅
- 二段式挑战支持多方法择优，全部因子丢失时的恢复路径 ✅（备份码）

**验收**：TOTP 丢失后可用备份码登录；Passkey 在真实浏览器完成注册与登录。

### P14 — 身份联邦：社交登录 + SAML 2.0 SP（A，政企与 CIAM 双入口） ✅ 已完成

- 身份源 Provider 抽象（`pkg/federation` 落地）：OIDC / OAuth2 社交 / SAML 2.0
  - `sys_identity_providers`（name/type/display_name/icon_url/config JSON/enabled）
  - `sys_user_identities`（tenant+provider+external_id 唯一），一人多身份源
  - OIDC 与 OAuth2 共用同一 Provider 实现，`oauth2_only` 开关区分
  - state 存 Redis 取即删（Lua 原子 GET+DEL），TTL 10 分钟防重放
- 账号链接：首次登录按邮箱自动匹配，匹配不到自动建号并链接；
  自动建号分配 `FEDERATION_DEFAULT_ROLE_CODES`（默认 `federation:user`，
  非模板角色，绑 `sys:platform_admin` 覆盖后台初始化接口）
- SAML SP：Metadata 导出（`MetadataXML`，SP EntityID 未配置时由 `<acsUrl>/metadata` 派生）、
  断言签名校验（crewjam/saml，从 SAMLResponse 提取 InResponseTo 作 possibleRequestIDs）、
  属性映射（email/username/displayName/avatar）
- 联邦登录进审计：回调操作纳入登录审计中间件，`login_method=OIDC_SOCIAL`，
  用户名/用户 ID 从响应体补全，与本地登录同口径
- 前端：登录页身份源按钮、联邦回调页（含 MFA 二段）、身份源管理页、
  个人中心「外部身份绑定」（列表/解绑）
- 回调成功后 302 回前端 SPA，令牌放 hash 路由 query（`#/auth/federation-callback?access_token=...`）

**验收**：Mock SAML IdP + Mock OAuth2 IdP 全链路通过（含浏览器 302 回跳落会话）；
联邦登录进登录审计（`OIDC_SOCIAL`/SUCCESS）；自动建号分配 `federation:user` 角色。

### P15 — 同意管理 + 失败锁定（A，合规与抗爆破） ✅ 已完成

**consent（同意管理）**
- 表 `sys_oauth_consents`（user_id / client_id / scope / granted_at，tenant+user+client 唯一），
  `OAuthConsentRepo`：`Get`/`Grant`（存在则更新 scope+granted_at）/`Revoke`（删行）/`ListByUser`。
- `ScopeCovered(granted, requested)` 做增量授权判定：已同意的 scope 覆盖本次请求即免询问。
- `OidcService.ConsentRequired(tenant, user, req, prompt)`：`prompt` 含 `consent` 强制重问；
  无记录或 scope 未覆盖 → 需要同意。`prompt=none` 且需交互时回跳 `interaction_required`
  （`pkg/oidc/errors.go` 新增 `ErrInteractionRequired`）。
- 协议端点 `GET/POST /oauth2/v2/consent`（`PathConsent`）：同意页展示客户端名与 scope 中文说明，
  「同意」→ `GrantConsent` 后 302 回 `/authorize` 重入发码（发码逻辑只在一处，避免与 `handleAuthorize` 漂移）；
  「拒绝」→ 回跳 `error=access_denied`。`handleLogin` 登录后同样过一次 consent 判定。
- 管理面：core `ListOAuthConsents`/`RevokeOAuthConsent` → admin BFF `GET /admin/v1/consents`、
  `DELETE /admin/v1/consents/{id}`（`id` 即 client_id）；安全设置页「已授权应用」卡片可逐条撤销。

**失败锁定**
- `LoginLockoutCache`（Redis）：`login:fail:acct:<tenant>:<username>` / `login:fail:ip:<ip>` 计数，
  `login:lock:acct:...` / `login:lock:ip:...` 锁标记；账号 + IP 双维度，任一达阈值即锁。
  计数窗口每次失败续期；达阈值写锁并清计数（解锁后从 0 重新计）。
- 策略来自 `AuthenticatorOption.lockout`（`max_failures`/`duration`/`window`，`max_failures=0` 关闭），
  `authenticator.yaml` 配 5 次 / 15 分钟 / 15 分钟窗口。
- `doGrantTypePassword`：先查 `Locked()` 再校验密码（锁定期间不再比对密码，防响应快慢探测）；
  密码错才 `RecordFailure`（账号不存在不计数，防探测用户名）；密码正确 `Reset` 账号维度
  （IP 维度不重置）。被锁返回 `ErrorLocked`（**HTTP 429**，见下）。
- **`LOCKED` 的 HTTP 码用 429 而非 423**：423 不在 kratos 的 HTTP↔gRPC 状态码映射表里，
  经 core→admin 的 gRPC 传输后退化成 500；429 能完整往返，语义也贴合「失败过多被限流」。
- 解锁入口：`GetLoginLockout`（公开 `POST /admin/v1/login/lockout/query`，登录页提示剩余时间）、
  `UnlockLoginLockout`（`POST /admin/v1/login/lockout/unlock`，管理员解锁）。
- 前端登录失败经 `reportLoginFailure` 直接展示后端 message（如「账号已被临时锁定，请约 10 分钟后再试」）。

**验收**：连续错密 5 次 → 锁定（`{"locked":true,"remainingSeconds":901}`）；正确密码登录被拒 429；
解锁后恢复（400 表示需 MFA）；首次授权出同意页 → 同意后发码 → 再次授权免询问 → `prompt=consent`
强制重问 → 拒绝回跳 `access_denied` → 撤销 consent 后必须重新授权。

### P16 — 企业目录同步（B）— ✅ 已完成

**已完成：SCIM 2.0 服务端（Okta / Azure AD / Entra ID 接入）**

- 协议层 `pkg/scim/scim.go`：User / Group / ListResponse / Error / PatchOp 类型、
  `ParseFilter`（仅 `attr eq "value"`）、`NormalizePath`、`BuildLocation`；单测 `scim_test.go`。
- 数据模型（ent 自动建表）：
  - `sys_scim_tokens`：SCIM 客户端令牌（sha256 哈希存储、明文只返回一次、`scim_`+48 hex 前缀、启用/过期/最后使用时间，租户绑定）。
  - `sys_scim_external_ids`：SCIM `externalId` ↔ 平台资源映射（唯一键 `(tenant_id, resource_type, external_id)`），用于增量对账，不污染用户表。
- core `ScimService`：令牌 CRUD + `VerifyScimToken`；SCIM User 映射 `sys_users`（userName/displayName/email/mobile/title/active），
  SCIM Group 映射 `sys_org_units`（`DEPARTMENT`）+ `sys_user_org_units`（成员关系全量替换）；分页按 SCIM `startIndex`（从 1 起）/`count`。
- admin BFF 手写路由 `/scim/v2/*`（**SCIM Token 鉴权**，不走平台 JWT，端点 operation 进白名单后由 handler 自校验）：
  `Users` / `Groups` 的 GET(单条/列表+filter) / POST / PUT / PATCH / DELETE，
  以及发现端点 `ServiceProviderConfig` / `ResourceTypes` / `Schemas`。
- 令牌管理面 `admin.service.v1.ScimTokenService`（proto `i_scim.proto`，走平台 JWT + OPA）：
  `POST/GET /admin/v1/scim/tokens`、`DELETE /admin/v1/scim/tokens/{id}`（明文令牌只返回一次）。
- PATCH 支持 `add/replace/remove`，path 归一化（去 schema 前缀/数组下标），无 path 时按对象逐字段应用；
  Group PATCH 支持 `members` 全量替换与 `remove` 清空。

**验收**（E2E 已通过）：创建令牌 → `GET /scim/v2/Users`（ListResponse，totalResults=5）→
`POST /scim/v2/Users`（201，externalId 保留）→ `filter=userName eq "..."` 精确命中 →
PATCH 改 displayName + `active=false` → GET 单条 → `DELETE` 204 → 再 GET 404；
Group 创建带成员 → 读回成员 → PATCH 缩减成员 → DELETE 204；发现端点三个均 200。

**已完成：LDAP / AD 惰性导入（`pkg/directory` 接缝）**

- `pkg/directory/ldap.go`：内置 LDAP/AD 连接器（实现 `Connector.Pull(ctx, since)` 快照拉取）。
  `LDAPConfig`（json）作为身份源 `config` 保存：`url` / `bind_dn` / `bind_password` / `base_dn` /
  `user_filter`（默认 `(objectClass=person)`）/ `group_filter`（默认 `(objectClass=groupOfNames)`）/
  `user_attributes` / `group_attributes` / `start_tls` / `insecure_skip_verify` / `timeout_seconds`。
  支持 `ldap://` 与 `ldaps://`（TLS 1.2+）、StartTLS、连接超时；`entryUUID`/`objectGUID` 作 externalId 兜底取 DN；
  `memberOf` DN 的 `cn`/`ou` 映射到 `RemoteUser.OrgUnitExternalIDs`；`userAccountControl` 判禁用。
- core `DirectorySyncService`（proto `identity/service/v1/directory.proto`）：
  `ListDirectoryConnectors`（已注册连接器名，诊断）、`SyncDirectory`（按 `provider_id` 拉快照对账）。
  对账语义（幂等，重复同步不重复建号/建部门）：
  - `RemoteOrgUnit` → `sys_org_units`（按 `external_id` 对账；名称变更则更新）
  - `RemoteUser` → `sys_users`（按 `user_identities.external_id` → 邮箱/用户名认领 → 新建三级匹配）
    + `sys_user_identities` 建账号链接（`links_created`）
  - 成员关系按 `memberOf` 落 `sys_user_org_units`
  - 返回 `org_units_created/updated`、`users_created/updated/disabled`、`links_created`、`errors`
- 身份源新增 `ldap` 类型（`federation.TypeLDAP`；不参与联邦登录跳转，仅目录同步用）。
- admin BFF `admin.service.v1.DirectorySyncService`（proto `i_directory.proto`，平台 JWT + OPA）：
  `GET /admin/v1/directory/connectors`、`POST /admin/v1/directory/sync`。
- E2E：mock LDAP（`tools/mockldap`，:1389）→ 建 `ldap` 身份源 → 首次同步建 2 用户 + 2 组 + 2 链接 →
  再同步幂等（全 0 新建、用户被更新）→ 落库校验（用户/组织单元/成员关系/账号链接全部正确）。

**已完成：出向推送（Outbound Provisioning）**

- `pkg/scim/client.go`：SCIM 2.0 客户端（出向推送用）：按 `userName` / `displayName` 查下游（对账）、
  `POST/PUT/DELETE` Users 与 Groups；Bearer Token 鉴权；404 语义化返回 nil。
- 数据模型 `sys_scim_provision_targets`：下游 SCIM 端点（`name` / `base_url` / `token` / `enabled` /
  `org_unit_id` 推送范围 / `last_synced_at` / `last_error`，租户唯一 name）。
- core `ScimService` 出向推送 RPC：`CreateProvisionTarget` / `ListProvisionTargets` /
  `DeleteProvisionTarget` / `SetProvisionTargetEnabled` / `PushUserToTargets` / `PushGroupToTargets` /
  `PushAllToTarget`（全量对账推送）。推送按下游 `userName` / `displayName` 对账：存在则 PUT、否则 POST（幂等）。
- admin BFF `ScimTokenService` 新增出向推送端点（平台 JWT + OPA）：
  `POST/GET /admin/v1/scim/provision-targets`、`DELETE /admin/v1/scim/provision-targets/{id}`、
  `PUT /admin/v1/scim/provision-targets/{id}/enabled`、
  `POST /admin/v1/scim/provision-targets/push-user`、`.../push-group`、
  `POST /admin/v1/scim/provision-targets/{id}/push-all`。
- E2E：mock 下游 SCIM 服务端（`tools/mockscimtarget`，:18200）→ 建目标 → 推用户 200（pushed=1）→
  再推幂等（下游仍 1 条）→ 推组 200 → 全量推送 200（pushed=9 = 7 用户 + 2 组）→
  下游实收 7 用户 + 2 组、`last_synced_at` 已更新、`last_error` 空。

**剩余（可选）**：前端 SCIM 令牌管理页 / 出向推送目标管理页（当前仅有 API）。

### P17 — 生命周期与治理（B）

成员邀请、批量导入、账号注销、品牌白标落地、指标与健康端点、自助资料完善。

### P18 — 差异化（C）

ReBAC（对接 OpenFGA 或自研 Zanzibar 子集）、ABAC 条件、Token Exchange、DPoP、动态组、JIT 特权激活、Hook 扩展点。

---

## 4. 与旧路线图的关系

`project_structure.md` §8 的 P0–P5 是**建设期**划分（骨架→领域→协议→控制台→SDK→企业层），已基本交付。
本文件接管**对标期**排期，P11 起接续现有编号；旧表保留作历史，不再追加。

原「企业版专属」的 SAML / LDAP / WebAuthn / 白标，在纯开源定位下全部转入 A/B 级正面清单。
