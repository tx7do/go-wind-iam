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
| **SAML 2.0 SP 接入** | ✅ | ✅ | ✅ | ✅（SP metadata 导出 + 断言验签） | **A** |
| **社交 / 企业 IdP 联邦（身份代理）** | ✅ | ✅ | ✅ | ✅（OIDC / OAuth2 / SAML Provider） | **A** |
| **账号链接（同一人多身份源）** | ✅ | ✅ | ✅ | ✅（sys_user_identities + 邮箱自动认领） | **A** |
| **SCIM 2.0 出入向** | ✅ | 🟡 | ✅ | ✅（SCIM 2.0 服务端 + 出向推送目标） | B |
| **LDAP / AD 用户联邦** | ✅ | 🟡 | ✅ | ✅（内置 LDAP 连接器 + 入向目录同步） | B |
| RFC 8693 Token Exchange | 🟡 | ✅ | 🟡 | ✅（scope 收窄 + act 委托链） | C |
| **RFC 7009 令牌吊销端点** | ✅ | ✅ | ✅ | ✅（P21；refresh 删登记 / access 凭 sid 断授权链） | **A** |
| **RADIUS 服务端** | ❌ | ✅ | 🟡 | ✅（P21；PAP + 本地凭据校验） | B |
| DPoP / mTLS 持有者绑定 | 🟡 | ✅ | ✅ | ✅（dpop / mtls 令牌绑定 + 证明校验） | C |

> **A 级缺口的杀伤力**：没有 SAML 进不了政企存量系统；没有社交登录，CIAM 场景注册转化直接砍半。这两项是「能否被称作 IdP」的分水岭。

### 1.2 认证与 MFA

| 能力 | Keycloak | ZITADEL | Auth0 | 本仓 | 级 |
|---|---|---|---|---|---|
| 密码登录 + 二段式 | ✅ | ✅ | ✅ | ✅ | — |
| TOTP | ✅ | ✅ | ✅ | ✅ | — |
| **备份码** | ✅ | ✅ | ✅ | ✅（10 组一次明文、哈希存储、用一废一） | **A** |
| **WebAuthn / Passkey** | ✅ | ✅ | ✅ | ✅（注册 / 断言登录 / 凭据管理） | **A** |
| **自助注册** | ✅ | ✅ | ✅ | ✅（邮箱验证码 + 频控 + 默认角色） | **A** |
| **找回密码 / 邮箱验证** | ✅ | ✅ | ✅ | ✅（验证码 + 改密全端下线） | **A** |
| 短信 / 邮件 OTP | ✅ | ✅ | ✅ | ✅（通道 + 验证码场景） | B |
| 会话管理面（列表 / 踢出 / 并发限制） | ✅ | ✅ | ✅ | ✅（设备列表 / 踢出 / 并发上限 / 地理） | **A** |
| 记住设备 / 信任设备 | ✅ | ✅ | ✅ | ✅（remember_device 签发 device_token，30 天内免 MFA） | B |
| 暴力破解锁定 | ✅ | ✅ | ✅ | ✅（账号 + IP 双维度计数锁定） | **A** |
| 条件访问 / 自适应风控 | 🟡 | 🟡 | ✅ | ✅（评分型评估器：失败 / 多 IP / 陌生设备 + MFA 升级 + 拒绝） | C |

### 1.3 授权与权限

| 能力 | Keycloak | ZITADEL | Auth0 | 本仓 | 级 |
|---|---|---|---|---|---|
| RBAC（角色 / 权限 / 分配） | ✅ | ✅ | ✅ | ✅ | — |
| OPA 策略引擎 + 热更新 | — | — | — | ✅（本仓强项） | — |
| 角色继承 / 复合角色 | ✅ | 🟡 | 🟡 | ✅（父子角色 + 权限集继承 + 防环校验） | B |
| 权限进 token claim | ✅ | ✅ | ✅ | ✅ | — |
| **ReBAC 对象级授权** | 🟡 | ✅ | 🟡 | ✅（Zanzibar 子集：元组 + userset + parent 继承） | C |
| ABAC 条件收窄 | ✅ | ✅ | ✅ | ✅（条件 DSL + 条件索引 + 引擎包装） | C |

### 1.4 身份生命周期

| 能力 | Keycloak | ZITADEL | Auth0 | 本仓 | 级 |
|---|---|---|---|---|---|
| 用户 / 组织 / 部门 CRUD | ✅ | ✅ | ✅ | ✅ | — |
| 多租户隔离 | 🟡（realm） | ✅ | ✅ | ✅ | — |
| **成员邀请（邮件 + 令牌）** | ✅ | ✅ | ✅ | ✅（邀请令牌 + 落地页接受） | **A** |
| 批量导入导出 | ✅ | ✅ | ✅ | ✅（用户 CSV 导入 + 审计导出） | B |
| **自助资料 / 改密 / 解绑** | ✅ | ✅ | ✅ | ✅（资料 / 改密 / 邮箱换绑） | B |
| 账号注销（GDPR 删除权） | ✅ | ✅ | ✅ | ✅（状态标记 CLOSED） | B |
| 动态组成员 | ✅ | 🟡 | ✅ | ✅（属性规则 + 自动绑定） | C |
| JIT 特权激活（PIM 式） | 🟡 | 🟡 | 🟡 | ✅（申请→审批→限时生效→到期回收） | C |

### 1.5 运维与治理

| 能力 | Keycloak | ZITADEL | Auth0 | 本仓 | 级 |
|---|---|---|---|---|---|
| 审计日志（登录 / 操作 / 数据访问） | ✅ | ✅ | ✅ | ✅（三域 + 导出） | — |
| 登录策略（IP / 时间 / 地区） | ✅ | ✅ | ✅ | ✅ | — |
| 管理控制台 | ✅ | ✅ | ✅ | ✅（vue-vben） | — |
| **同意管理（consent 记录 / 撤销）** | ✅ | ✅ | ✅ | ✅（同意页 + 增量授权 + 撤销） | **A** |
| **会话与设备可见性** | ✅ | ✅ | ✅ | ✅（设备列表 / 踢出 / 管理面） | **A** |
| 多语言界面 | ✅ | ✅ | ✅ | ✅（三语） | — |
| 品牌定制（登录页白标） | ✅ | ✅ | ✅ | ✅（租户白标字段 + 品牌公开接口 + 接缝） | B |
| Hook / Action 扩展 | ✅ | ✅ | ✅ | ✅（事件钩子注册表 + HTTP 回调动作） | C |
| 指标 / 健康检查端点 | ✅ | ✅ | — | ✅（/healthz /readyz /metrics） | B |

---

## 2. 差距结论

**总账**：能力矩阵已**全绿**（A/B/C 级缺口全部补齐，P11–P18 路线图已落地，P19 运维收尾与 P20 代码侧清偿亦已闭环，无 🟡）：

1. **条件访问 / 自适应风控**（C）已补齐：`pkg/risk` 接缝之上实现社区版评分型评估器
   （失败次数 / 多来源 IP / 陌生设备 / 陌生 IP 累加打分，达阈值要求 MFA 或直接拒绝），
   信号存 Redis、`risk:` 配置段可调、未启用时等同 AllowAll。

**角色继承 / 复合角色**（B）已补齐：角色支持 `parent_id` 父子层级，子角色自动继承父角色的权限集
（令牌权限、授权引擎端点快照、菜单可见性统一按 `RoleRepo.ExpandRoleIDs` 沿父链上溯展开，
带 32 层深度上限与已访问集合防环；绑定侧有同租户 + 权限集包含 + 防环三重校验）。

**已建成的硬底子**（协议规范度、OPA 授权、三域审计、多租户、完整控制台）继续保留；
后续迭代方向为上述一项 + 各阶段「未做（留待后续）」列出的运维类增强（定时任务、管理前端页等）。

原 A 级三条线的缺口（进得来 / 管得住 / 够得着）均已关闭：

- **进得来**：自助注册、找回密码、社交/SAML 联邦、成员邀请 ✅
- **管得住**：会话与设备可见性、失败锁定、同意管理、MFA（备份码 / Passkey）✅
- **够得着**：SAML 2.0 SP、SCIM 2.0 出入向、LDAP / AD 目录同步 ✅

---

## 3. 路线图（P11 起）

> 每阶段收尾都必须：`go build/vet/test` 全绿 + 前端 `vue-tsc` 全绿 + 该阶段 E2E 脚本入仓 + 文档更新。契约改动一律 proto → `make api`。

### P21 — 四轮对标收尾（2026-12-21）— ✅ 已完成（12/12 项，代码侧全部闭环）

针对「对标主流产品是否还有差距」复评（RFC 7009 缺口为代码核实漏报，其余为行级矩阵未覆盖面）：
10 项已交付，2 项留设计待下一批。

| # | 项 | 级 | 状态 |
|---|---|---|---|
| 1 | RFC 7009 吊销端点 `/oauth2/v2/revoke` + discovery 声明 + access_token sid 吊销句柄 | A | ✅ |
| 2 | 风控地理速达信号（impossible travel：观察窗口内来源国家变更，粗粒度启发式） | C | ✅ |
| 3 | DPoP-Nonce Redis 存储（`gw:iam:dpopn:*`，GetDel 原子消费）+ `protocol.dpop_nonce_required` 配置接线 | P2 | ✅ |
| 4 | 管理员模拟登录 Impersonation | P2 | ✅（此前的 359ae20 已交付，本轮核实入账） |
| 5 | /metrics 业务指标：登录尝试/耗时、OIDC 令牌签发/吊销（pkg/metrics 零依赖注册表；顺修 passkey method 误标） | P2 | ✅ |
| 6 | token.issued 钩子事件 + 应用 claims 模板（`{{.Email}}`/`{{.Custom.*}}` 引用户属性与 extra_attributes，渲染失败保留原值） | P1 | ✅ |
| 7 | 租户配置导出/导入（realm 快照：自包含消息防 proto 引用环；角色/应用/身份源幂等 upsert + dry_run；org/职位仅导出；IdP 凭据默认脱敏） | B | ✅ |
| 8 | AD/LDAP 密码写回（身份源 `writeback_password`；RFC 3062 ext-op + AD unicodePwd 双路径；明文通道拒绝） | B | ✅ |
| 9 | SAML IdP-Initiated SSO（unsolicited，RelayState=SP EntityID / SPRelayState 分离）+ SLO 接收侧（SessionInvalidator + SessionParticipantTracker，Redis 参与方记录） | B | ✅ |
| 10 | RADIUS 服务端 MVP（layeh.com/radius：PAP + 本地凭据校验，`radius` 配置段，默认关闭） | B | ✅ |
| 11 | Helm Chart（deploy/helm/gowind-iam：core/admin 双 Deployment + 外部 PG/Redis + 可选双域名 Ingress；模板未经 helm CLI 本地渲染验证） | B | ✅ |
| 12 | **认证流可编排 MVP**（`sys_tenants.auth_flow_json` + pkg/authflow；captcha 收敛门控/risk off·observe/mfa enforce；租户抽屉三步骤 Select；见下） | P1 | ✅ |
| 13 | **LDAP 服务端**（nmcclain/glauth 同款库：bind=平台凭据+匿名浏览，search=uid/cn/mail 只读面；写操作拒绝；`ldap` 配置段默认关闭） | B | ✅ |

| 14 | **B2B 组织自助**（评估漏排项，补上）：组织级品牌覆盖 + 组织级身份源过滤（idp_filter_json 白名单）；`OrgUnitService.GetByCode` + 协议面 `/oauth2/v2/identity-sources?tenant=&org=` + 登录页 `?org=` 透传 | P1 | ✅ |

**OIDF conformance 认证**为线下组织动作（非代码侧）：本轮已把协议面补齐到可跑套件的
程度（吊销端点、SAML 双向、PAR/CIBA/Device Flow 齐备），建议在 staging 环境跑
OpenID Foundation conformance suite 后申请认证，替换 README 徽章的链接指向。

**P21-12 认证流可编排 MVP（已实现）**：
`sys_tenants.auth_flow_json`（ent schema 字段，JSON：`{"captcha":"inherit|on|off","risk":"inherit|on|observe|off","mfa":"inherit|enforce"}`）——
- risk 映射到既有 `TenantRiskOverride` 接缝（EffectiveFor 已存在）；
- mfa=enforce 复用既有 mfa_enforcement 按 per-tenant 语义；不提供「 outright 关闭 MFA」
  （安全反模式）；
- captcha 门控作用域=内建登录页路径（tenant 经 `?tenant=` 可解析；控制台登录为全局
  captcha，租户感知需把校验移到用户解析之后——实现时注意顺序）；
- 管理面：租户管理抽屉追加三个步骤 Select + 双语 i18n；写路径注意 go-crud 显式
  setter 链（新增列必须手动补，否则「200 但零写入」）。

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

### P16 — 企业目录同步（B）— ✅ 已完成（含前端管理页）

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

**已完成：前端管理页面（vben-admin）**

- 菜单：`系统管理 → 企业目录同步`（`/system/scim`，`authority: sys:platform_admin / sys:tenant_manager`），
  三个子页（路由 `router/routes/modules/app/system.ts`，i18n `menu.system.scim*`）：
  - `SCIM 令牌`（`/system/scim/tokens`）：令牌列表（名称 / 令牌前缀 / 状态标签：启用中·已禁用·已过期 / 最后使用 / 过期时间 / 创建时间）、
    新建令牌抽屉（名称 + 过期时间可选）、**明文令牌一次性展示**（Alert + 复制按钮，仅创建时返回）、删除（Popconfirm）。
  - `出向推送目标`（`/system/scim/provision-targets`）：目标列表（名称 / 下游 SCIM 地址 / 推送范围组织单元 / 启用 Switch 即时启停 /
    最后同步 / 最近错误 Tooltip）、新建目标抽屉（名称、baseUrl（校验 http(s)://）、下游 Bearer Token、推送范围 OrgUnit 下拉、启用）、
    删除、**全量对账推送**（`push-all`，结果摘要展示 pushed/failed/首条错误）。
  - `入向目录同步`（`/system/scim/directory-sync`）：目录连接器下拉（`ListDirectoryConnectors`）、全量对账开关（`full`）、
    立即同步（`SyncDirectory`），结果以 Descriptions 展示组织单元/用户/链接的新增·更新·停用数 + 错误列表。
- API 封装 `api/composables/scim.ts`（经 `api/composables/index.ts` 统一导出）：`listScimTokensApi` / `createScimTokenApi` /
  `deleteScimTokenApi`、`listProvisionTargetsApi` / `createProvisionTargetApi` / `deleteProvisionTargetApi` /
  `setProvisionTargetEnabledApi` / `pushUserToTargetsApi` / `pushGroupToTargetsApi` / `pushAllToTargetApi` / `formatPushResult`、
  `listDirectoryConnectorsApi` / `syncDirectoryApi`。
- 生成客户端 `generated/api/admin/service/v1/index.ts` 经 `buf generate --template buf.admin.typescript.gen.yaml` 重新生成，
  补齐 `ScimTokenService`（令牌 + 出向推送）与 `DirectorySyncService` 的类型与 ApiClient 方法。
- 顺带修复：`views/app/log/operation_audit_log/index.vue` 存在重复 `#action` 插槽（Vue 编译期 "Duplicate slot names" 导致 vite build 失败），
  操作列插槽改名为 `#operation`（列定义 `slots.default: 'operation'`）。
- 菜单种子 `backend/pkg/constants/default_data.go`：`DefaultMenus` 新增 `ScimManagement`（目录，id 68，path `scim`）
  + 3 个子菜单（id 69/70/71：`tokens` / `provision-targets` / `directory-sync`，组件 `app/system/scim/*.vue`）。
  **注意**：后端菜单来自 `GetNavigation`（DB 种子，非静态路由）；`MenuService.init` 原先只在 count==0 时播种，
  已有库拿不到新菜单，故新增 `syncDefaultMenus` 增量补齐缺失的默认菜单（按 ID / 路径幂等，不覆盖已有菜单）。
- 验证：`go test ./pkg/constants/` 通过；`pnpm -F @vben/web-antd run typecheck` 通过；`eslint` 新增/改动文件零告警；
  `pnpm -F @vben/web-antd run build` 通过（先 `pnpm -r --filter "./packages/**" run build` 构建内部包）。

### P17 — 生命周期与治理（B）— ✅ 已完成

成员邀请、批量导入、账号注销、品牌白标落地、指标与健康端点、自助资料完善。

**已完成：登录页白标（`pkg/branding` 接缝落地）**

- core 侧新增 `BrandingService`（`app/core/service/internal/service/branding_service.go`）：
  `Resolve(ctx, tenantCode)` 先以系统视图查租户表 `Name`/`LogoUrl` 作基线，再叠加 `branding.Provider`
  （企业版经 `branding.SetProvider` 注入，社区版默认 Noop）覆盖 `DisplayName`/`LogoURL`/`PrimaryColor`/`LoginDomain`；
  解析失败**静默回退默认主题**，不阻断登录。未认证态只返回展示类字段（`appViewer.NewSystemViewerContext` 绕租户过滤）。
- `TenantRepo.GetByCode(ctx, code)`（系统视图，`tenant.CodeEQ(code)`）。
- 内置 OIDC 登录页（`app/core/service/internal/server/protocol_server.go`）接入品牌：
  `renderLoginPage` / `renderMfaLoginPage` 增加 `brandingService` 参数；新增 `resolveBrandTheme` 产出
  标题 / Logo HTML / 主色；租户码取 `?tenant=` 查询参数，其次 `IAM_TENANT` cookie；
  模板新增 `.brand` 样式、`<title>%s - 登录</title>`、Logo `<img>` 注入、输入框 focus 与按钮主色；
  默认标题 `GoWind IAM`、默认主色 `#165dff`。
- 装配 `app/core/service/app/wiring.go`：`NewBrandingService(ctx, tenantRepo)` → `NewProtocolServer(ctx, oidcService, brandingService)`。
- 单测：`branding_service_test.go`（无租户码 / Provider 覆盖 / Provider 报错静默回退）；
  `protocol_server_test.go`（默认主题 / `?tenant=acme` 品牌应用含 Logo 与主色 / 错误信息 HTML 转义）。
- 顺带修复：admin BFF 登录与 MFA 转发把入站 HTTP 的 `User-Agent` 经 gRPC 元数据
  `x-client-user-agent` 透传给 core（`withClientMeta` 替代 `withClientIP`，`mfa_service.go` 同步）；
  core 侧新增 `clientUserAgentFromContext`（元数据优先、HTTP 头回落），`startConsoleSession` 与
  `MfaService.VerifyMFAChallenge` 的 `SessionMeta.UserAgent` 改用它——此前 core 只有 gRPC 上下文，
  取不到 HTTP 头，设备会话 UA 恒为空。单测 `client_meta_test.go`。
- 验证：`go build ./...`、`go vet ./...`、`go test ./app/... ./pkg/... -count=1` 全绿。

**已完成：指标与健康端点**

- core 侧新增手写路由（`app/core/service/internal/server/health_http.go`，挂在协议端口 :7790，匿名可访问）：
  - `GET /healthz`：存活探针，永远 200，不依赖任何外部组件。
  - `GET /readyz`：就绪探针，检查 DB（`PingContext`）与 Redis（`Ping`），任一失败返回 503 并列出 `failures`。
  - `GET /metrics`：Prometheus 文本格式最小指标集（`iam_up` / `iam_ready` / `iam_uptime_seconds` / `iam_build_info`），
    不引 prometheus 客户端库。
- `NewHealthChecker(entClient, redisClient)` 从启动期基础设施构造探针；`wiring.go` 装配 `RegisterHealthRoutes(protocolServer, ...)`。
- 单测 `health_http_test.go`（存活 / 就绪正常 / 就绪降级 503 / 指标格式 / 指标就绪位）。

**已完成：批量导入用户（CSV）**

- 后端：admin `UserService` 新增 `BatchCreate`（proto `i_user.proto` → `POST /admin/v1/users/batch`，
  已 `make api` / `make ts` 重生 Go 与 TS 客户端）。逐条复用 `Create`（席位配额 / 操作者 / 角色校验），
  部分失败不影响已成功项；全部失败返回 BadRequest。
- 前端：`api/composables/user.ts` 新增 `batchCreateUsersApi`；新增弹窗组件
  `views/app/opm/user/user-import-modal.vue`：下载带 BOM 的 CSV 模板、选择文件解析（支持引号包裹/逗号转义）、
  预览表格、解析错误提示、统一分配角色（多选）、提交后展示成功/失败计数。
- 用户列表页（`user-list.vue`）工具栏新增「批量导入」按钮，导入成功自动刷新表格。
- 文案：`locales/langs/{zh-CN,en-US}/page.json` 新增 `user.button.import`。
- 验证：`pnpm -F @vben/web-antd run typecheck` / eslint / build 全绿。

**已完成：`cookieSecure()` 环境变量化**

- `IAM_COOKIE_SECURE`（`1`/`true`/`yes`/`on`）驱动会话 Cookie 的 `Secure` 标记，默认 false 兼容本地 HTTP；
  单测 `TestCookieSecure`。

**已完成：账号注销**

- proto：`identity/service/v1/user.proto` 新增 `CloseAccount(CloseAccountRequest) → Empty`；
  `admin/service/v1/i_user_profile.proto` 新增 `POST /admin/v1/me/close`（已 `make api` / `make ts` 重生）。
- core `UserService.CloseAccount`：把用户状态置为 `CLOSED`（保留数据，不删行）；默认超级管理员（id=1）禁止注销；
  幂等（已 CLOSED 直接成功）；`remark` 可选写入备注。
- admin BFF `UserProfileService.CloseAccount`：以操作者自身为对象调用 core，随后吊销 admin/client 两类客户端令牌
  （含当前会话），注销后旧令牌立即失效。
- 前端：`api/composables/user-profile.ts` 新增 `closeMyAccount` / `useCloseAccount`；
  个人中心「安全设置」新增「注销账号」卡片与确认弹窗（可填注销原因），成功后 `authStore.reauthenticate()` 引导重登。

**已完成：自助资料完善**

- 头像：`UserProfileService.UploadAvatar` 新增 `image_base64` 支持（无对象存储时以 data URL 形式存入 `avatar` 字段）；
  `base-setting-page.vue` 头像区由占位改为真实实现：Avatar 展示 / 首字母兜底、Upload 选图（JPG/PNG/GIF/WebP、2MB 限制、
  前端转 Base64 上传）、删除头像；并展示邮箱/手机号绑定状态标签。
- 邮箱换绑：`UserProfileService.BindContact` 邮箱分支在携带 `verification_code` 时改走 core
  `ConfirmEmailBind` 链路（校验验证码 + 更新邮箱 + 通知原邮箱）；`account-bind-page.vue` 换绑卡片展示当前邮箱，
  换绑成功后刷新。
- `UserProfileService.UpdateUser` 增加 `req/data` 空值守卫。
- 单测 `user_close_account_test.go`（非法请求 / 默认管理员拒绝 / 置 CLOSED 并写 remark / 幂等）。
- 验证：`go build ./...`、`go vet ./...`、`go test ./app/... ./pkg/... -count=1`；
  `pnpm -F @vben/web-antd run typecheck` / eslint / build 全绿。

**已完成：成员邀请**

- 后端（core）：`authentication/service/v1/authentication.proto` 新增 `SendInvitationMail`；core `AuthenticationService`
  新增该方法（复用「启用的 EMAIL 渠道 + mailtext 文案」发信链路）；`pkg/mailtext` 新增 `Invitation(ctx, inviter, link)` 文案
  （中英双语）。
- 后端（identity/admin）：
  - `identity/service/v1/user.proto` 新增 `Invitation`、`CreateInvitationRequest/Response`、`GetInvitationRequest`、
    `AcceptInvitationRequest/Response`、`RevokeInvitationRequest` 消息；
  - 新增 `admin/service/v1/i_invitation.proto`（`InvitationService`）：`POST /admin/v1/invitations`、
    `GET /admin/v1/invitations/{token}`、`POST /admin/v1/invitations/{token}/accept`、
    `DELETE /admin/v1/invitations/{token}`（已 `make api` / `make openapi` / `make ts` 重生）；
  - admin BFF 新增 `InvitationService`（`app/admin/service/internal/service/invitation_service.go`）+ Redis 邀请事实缓存
    （`app/admin/service/internal/data/invitation_cache.go`，7 天 TTL、消费即删、防重放）；
  - `AcceptInvitation` 复用 `identity.UserService.Create` 建号（令牌 → 建号 → 消费令牌），邮箱为唯一身份约束；
  - `GET /admin/v1/invitations/{token}` 与 `POST .../accept` 已加入 admin REST 白名单（受邀人未登录）。
- 前端：`api/composables/invitation.ts`（`createInvitationApi` / `getInvitationApi` / `acceptInvitationApi` /
  `revokeInvitationApi` / `buildInviteLink`）；用户列表页工具栏新增「邀请成员」按钮与
  `views/app/opm/user/user-invite-modal.vue`（选角色/组织、可选发信、创建后展示邀请链接可复制/撤销）；
  新增邀请落地页 `views/_core/authentication/invite.vue`，路由 `/auth/invite/:token`。
- 单测：`app/admin/service/internal/data/invitation_cache_test.go`（签发/读取/消费即失效/撤销/过期/空令牌）、
  `app/admin/service/internal/service/invitation_service_test.go`（参数校验 + 邀请链接拼接）、
  `app/core/service/internal/service/invitation_mail_test.go`（发信参数校验）。
- 验证：`go build ./...`、`go vet ./...`、`go test ./app/... ./pkg/... -count=1`；
  `pnpm -F @vben/web-antd run typecheck` / eslint / build 全绿。

**P17 全部完成**：品牌白标、设备会话 UA 透传、`cookieSecure()` 环境变量化、健康/就绪/指标端点、
批量导入用户、账号注销、自助资料完善、成员邀请。

### P18 — 差异化（C）

ReBAC（对接 OpenFGA 或自研 Zanzibar 子集）、ABAC 条件、Token Exchange、DPoP、动态组、JIT 特权激活、Hook 扩展点。

**P18 进度**：ABAC 条件 ✅、ReBAC（Zanzibar 子集）✅、Token Exchange ✅、DPoP ✅、mTLS ✅、
动态组 ✅、JIT 特权激活 ✅、Hook / Action 扩展点 ✅、白标持久化与钩子可观测（P18-9 补强）✅、
LDAP / AD 目录同步打通（P18-10 补强）✅、信任设备（P18-11 补强）✅、
角色继承（补强）✅、自适应风控（补强）✅、asynq 周期任务（补强）✅、管理前端页（补强）✅、
钩子可观测管理面（补强）✅、
钩子配置管理面（去环境变量，补强）✅、风控策略配置管理面（补强）✅。**P18 全部完成**。

#### P18-1 ABAC 条件收窄 — ✅ 已完成

**语义**：RBAC 决定「谁能访问哪个端点」，ABAC 在其上叠加**条件收窄**——角色授权仍是必要条件，
但还需满足附加条件（租户/用户/时间窗/来源 IP/HTTP 方法/请求头等）才放行。

- **条件 DSL**（`backend/pkg/authorizer/abac.go`）：`field op value`，运算符 `==` `!=` `in`（逗号列表）
  `contains` `>` `>=` `<` `<=` `between`（`lo,hi`）；`&&` 为 AND、`||` 为 OR 组。
  可用属性：`tenant_id` `user_id` `method` `path` `ip` `time` `hour` `weekday` `route` 及
  `header_<name>`（请求头，键小写）。**未知运算符 fail-closed**（占位条件恒假，避免误放行）。
- **条件存储**：`sys_permission_policies`（既有表，`definition` JSON 的 `condition` 字段；多策略按
  `eval_order` 升序以 `&&` 合并）；`definition` 也兼容裸表达式字符串。
- **数据访问**：`PermissionPolicyRepo`（core `internal/data`）— `List/Get/Create/Update/Delete` +
  `GetByPermissionID` / `ListByPermissionIDs` / `ListAllEnabled`。
- **策略装载**：`RoleService.ListRoleApiEndpointPolicies` 为每个端点附 `condition`（经
  `PermissionRepo.ListApiEndpointEntriesByPermissionIDs` 取带权限ID的端点快照，按权限合并条件）；
  admin `AuthorizerProvider` 把 `condition` 写入 `PermissionData.Condition`。
- **条件索引与执行**：`Authorizer.ResetPolicies` 每次重载重建 `ConditionIndex`；
  `Authorizer.Engine()` 返回 `NewABACAwareAuthorizer`（RBAC 通过后再求值条件，无条件时等价原引擎）。
  条件按 `(subject, resource, action, project)` 索引，无主体命中时退到 `(resource, action, project)`。
- **上下文注入**：`pkg/middleware/auth/processAuthz` 同时注入 `authorizer.AuthContext`
  （租户/用户/方法/路由模板/IP/时间/请求头属性）；有条件但无上下文时**保守拒绝**。
- **管理面**：core `PermissionPolicyService`（proto `permission/service/v1/permission_policy.proto`）；
  admin BFF `PermissionPolicyService`（`/admin/v1/permission-policies` GET/POST/PUT/DELETE，写操作后
  触发 `roleService.resetPolicies` 热重载）。
- **测试**：`pkg/authorizer/abac_test.go`（DSL/求值/OR 组/fail-closed/Domain 拆分）、
  `abac_engine_test.go`（包装层 9 用例：无条件/RBAC 拒绝/条件通过/条件失败/无上下文拒绝/时间窗/
  多条件 AND/资源键兜底）、`core/service/internal/service/permission_policy_service_test.go`
  （definition 校验 + 条件提取 + CRUD 参数校验）。

**未做（留待后续）**：OPA rego 内置策略未读条件（包装层对两种引擎都生效）；`cache_ttl` 结果缓存；
条件策略的管理前端页。

#### P18-2 ReBAC（Zanzibar 子集）— ✅ 已完成

**语义**：关系元组 `(object, relation, user)`，如 `document:readme#viewer@user:42`；
授权判定 = 关系图上的可达性，支持**直接命中 / userset 组展开 / parent 继承**（递归、环安全）。

- **关系引擎**（`backend/pkg/authorizer/rebac.go`）：`NewZanzibarEngine()` 实现 kratos-authz
  `engine.Engine`；`zanzibar` 配置项从 `nil` 占位变为真实引擎（`Authorizer.newEngineZanzibar`）。
  - `SetPolicies(policies, roles)`：`policies["tuples"]` 装载元组；`roles` 装载「角色 → 路由策略」
    （`(path, method, domain)` 匹配，支持 `*` 通配与 `{id}`/`:id` 占位）。
  - `IsAuthorized`：先做对象级 `Check(subject, action, resource)`，未命中再走角色路由判定；
    主体支持 `role:<code>` 前缀。
  - `Check(user, relation, object)` / `Tuples()` / `ProjectsAuthorized` / `FilterAuthorizedPairs` /
    `FilterAuthorizedProjects` 完整实现。
- **持久化**：ent schema `relation_tuple.go` → 表 `sys_relation_tuples`（object/relation/user/tenant_id
  + 索引：`(object,relation)`、`(user,relation)`、`(object,relation,user)` 唯一、`tenant_id`）；
  已 `make ent` 生成 `ent/relationtuple*`。
- **数据访问**：`RelationTupleRepo`（core `internal/data`）— `List/Get/Create/Update/Delete` +
  `ListAllEnabled` + `Check`（图遍历，含环检测）+ 纯函数 `checkTuples`（单测直接覆盖遍历语义）。
- **服务与 BFF**：core `RelationTupleService`（proto `permission/service/v1/relation_tuple.proto`，
  `List/Get/Create/Update/Delete/Check`）；admin BFF `RelationTupleService`
  （`/admin/v1/relation-tuples` GET/POST/PUT/DELETE + `GET /admin/v1/relation-tuples/check`），
  写操作后 `roleService.resetPolicies` 热重载。
- **策略装载链路**：`ListRoleApiEndpointPoliciesResponse` 新增 `relation_tuples` 字段；
  core `RoleService` 随快照下发全部启用元组；admin `AuthorizerProvider` 把它们挂到
  `PermissionDataMap[authorizer.ZanzibarTuplesKey]`；`Authorizer.generateZanzibarTuples/Roles`
  提取元组与角色路由。
- **测试**：`pkg/authorizer/rebac_test.go`（引擎 9 组：直接元组 / userset 组展开 / parent 继承 /
  环安全 / 路由策略 / 对象级检查 / Projects+Filter / `parseTupleString` / `pathMatch` /
  `Authorizer` 端到端 + 保留键）、`core/.../data/relation_tuple_repo_test.go`（纯函数 5 例）、
  `core/.../service/relation_tuple_service_test.go`（参数校验 8 例）。

**未做（留待后续）**：关系元组的批量导入/导出、按对象列举「谁有权限」的反向查询 API、
关系变更的实时推送；管理前端页。

#### P18-3 Token Exchange（RFC 8693）— ✅ 已完成

**语义**：以一枚已验签的 `access_token` 换取「身份不变、权限只减不增」的新令牌，
用于下游服务调用 / 服务间委托。

- **协议库**（`backend/pkg/oidc/exchange.go`）：
  - 常量 `GrantTypeTokenExchange = "urn:ietf:params:oauth:grant-type:token-exchange"`、
    `TokenTypeAccessToken = "urn:ietf:params:oauth:token-type:access_token"`；
  - `ValidateTokenExchangeRequest`：`subject_token` 必填，`subject_token_type` /
    `requested_token_type` 缺省为 access_token，非该类型即拒绝；
  - `TokenIssuer.ExchangeAccessToken(srcClaims, req, now)`：`sub`/`tenant_id`/`roles` 沿用源令牌，
    `scope` 只收窄（`ScopeSubset` 校验，出现源 scope 之外即报错）、`audience` 可重设、
    `resource` 透传；新令牌附 **`act`（RFC 8693 §4.1 委托链）** 与 `exchange=true` 标记；
  - `NarrowScope` / `ScopeSubset` 工具函数；`WriteTokenExchangeResponse`（no-store）。
- **发现文档**：`SupportedGrantTypes()` 加入 token-exchange；
  Discovery 增 `token_endpoint_auth_methods_supported`、`token_exchange_supported`、
  `token_types_supported`。
- **服务**：`OidcService.TokenExchange`（客户端认证 → 协议校验 → 源令牌验签（`ParseAccessToken`，
  要求 `typ=access_token`）→ 过期复检 → 签发）；`ExchangeAuthorizationCode` 按 `grant_type`
  路由到 `RefreshGrant` / `TokenExchange`。
- **端点**：`POST /oauth2/v2/token` 表单解析新增 `subject_token` / `subject_token_type` /
  `requested_token_type` / `audience` / `scope` / `resource`；并支持 RFC 6749 §2.3.1 的
  **HTTP Basic 客户端认证**（`client_secret_basic`，与 `client_secret_post` 并存）。
- **测试**：`pkg/oidc/exchange_test.go` 6 例（协议校验 / scope 收窄 / 默认沿用 / 收窄+audience /
  scope 放大拒绝 / 空 claims / grant_type 注册）；`oidc_token_exchange_test.go` 覆盖服务侧前置校验。

**未做（留待后续）**：`refresh_token` 类型的 `subject_token`、跨租户 `actor_token` 委托、
交换令牌的独立吊销列表。

#### P18-4 DPoP 持有者绑定（RFC 9449）— ✅ 已完成

**语义**：把访问令牌绑定到客户端持有的一把非对称密钥（`cnf.jkt` = RFC 7638 JWK thumbprint），
令牌被盗也无法在别的客户端使用——每次使用必须附带证明持有私钥的 DPoP 证明 JWT。

- **协议库**（`backend/pkg/oidc/dpop.go`）：
  - 常量 `HeaderDPoP="DPoP"`、`HeaderDPoPNonce="DPoP-Nonce"`、`DPoPJWTType="dpop+jwt"`、
    `DPoPProofLifetime=5min`；类型 `DPoPProof{JKT,JTI,HTM,HTU,IAT,ATH,PublicKey}`；
  - `ParseDPoPProof(proof, method, uri, now)`：仅接受 `ES256`/`RS256`，`typ=dpop+jwt`，
    用 header 内嵌 `jwk` 构造公钥自签验签；`htm` 大小写不敏感、`htu` 归一化（去 query/fragment
    与尾斜杠）比对；`iat` 偏差 ≤ 5 分钟；`jti` 必填；
  - `VerifyAccessTokenHash(proof, accessToken)`：校验 `ath` = SHA-256(access_token) 的 Base64URL；
  - `JWKThumbprint(publicKey)`：RFC 7638 规范化 JSON（EC `{crv,kty,x,y}` / RSA `{e,kty,n}`）取 SHA-256；
  - 客户端侧工具：`NewDPoPKey()`（P-256）、`SignDPoPProof(key, htm, htu, jti, ath, now)`、`MarshalJWK`。
- **令牌绑定**：
  - `user_token.proto` `UserTokenPayload` 增 `dpop_jkt`（字段 30）；`pkg/jwt` 增
    `ClaimFieldConfirmation = "cnf"`，签发时写 `{"jkt": "..."}`、解析时还原（两值断言，类型不符跳过）；
  - `authentication.proto`：`LoginRequest.dpop_jkt`、`LoginResponse.dpop_jkt`、
    `TokenType.dpop` 枚举值，`ValidateTokenRequest` 增 `dpop_proof`/`dpop_htm`/`dpop_htu`；
  - `AuthenticationService.issueTokensForUser` 透传 `dpop_jkt`（密码登录 / SSO 登录 / 刷新令牌
    沿用或替换绑定），绑定令牌返回 `token_type = dpop`。
- **校验**：
  - `Authenticator.Authenticate`（core `internal/data`）：令牌带 `cnf.jkt` 时必须携带匹配证明，
    校验 htm/htu/签名/指纹，并用 Redis `SetNX`（`gw:iam:dpop:{jti}`，5 分钟）做 **jti 重放防护**
    （`UserTokenCache.ConsumeDPoPProof`，存储不可用时降级放行）；
  - `pkg/middleware/auth`：`WithDPoPEnabled(true)` 开关（默认关闭，关闭时绑定令牌一律拒绝），
    中间件层再校验 `DPoP` 头与 `cnf.jkt` 一致，新增错误 `ErrMissingDPoPProof` /
    `ErrInvalidDPoPProof` / `ErrDPoPKeyMismatch` / `ErrDPoPReplay`；
    admin BFF `rest_server.go` 已开启 `auth.WithDPoPEnabled(true)`。
- **测试**：`pkg/oidc/dpop_test.go`（ES256/RS256 证明、方法/URI/过期不匹配、篡改签名、htu 归一化、
  EC+RSA 指纹）；`pkg/jwt/user_token_payload_test.go`（`cnf.jkt` 往返）；`pkg/middleware/auth`
  4 例 DPoP 绑定分支；`app/core/service/internal/data/authenticator_dpop_test.go`（签发→校验全链路、
  非绑定令牌行为不变）。

**未做（留待后续）**：`DPoP-Nonce` 挑战（服务端下发随机 nonce 强制轮换）。

#### P18-5 mTLS 持有者绑定（RFC 8705）— ✅ 已完成

**语义**：把访问令牌绑定到客户端 TLS 客户端证书（`cnf["x5t#S256"]` = 证书 DER 的
SHA-256 Base64URL），令牌被复制到别处也无法使用——每次使用必须出示同一张证书。

- **协议库**（`backend/pkg/oidc/mtls.go`）：
  - 证书头解析（`ClientCertThumbprintFromHeaders`）：依次识别 `X-Forwarded-Client-Cert`
    （Envoy XFCC，支持 `Cert="<pem>"` 与 `Hash=<b64 sha256>`、引号内分号不切分）、
    `X-Client-Cert`（PEM / base64 DER）、`X-SSL-Client-Cert`（nginx，去制表符）、`X-Client-Cert-Der`；
  - `CertThumbprint(der)` = SHA-256 → Base64URL（无 padding）；`VerifyCertThumbprint(bound, presented)`；
  - `WithClientCertThumbprint(ctx, ...)` / `ClientCertThumbprintFromContext(ctx)` 上下文传递。
- **令牌绑定**：
  - `user_token.proto` `UserTokenPayload.mtls_x5t_s256`（31）；`pkg/jwt` 的 `cnf` 对象同时支持
    `jkt`（DPoP）与 `x5t#S256`（mTLS）共存，签发/解析双向；
  - `authentication.proto`：`LoginRequest`/`SsoLoginRequest`/`LoginResponse` 增 `mtls_x5t_s256`、
    `TokenType.mtls`、`ValidateTokenRequest.mtls_x5t_s256`；
  - `AuthenticationService` 三条签发路径（密码 / SSO / 刷新）透传绑定，返回 `token_type=mtls`。
- **校验**：
  - `Authenticator.Authenticate`：令牌带 `cnf.x5t#S256` 时必须提供一致的证书指纹，否则拒绝；
  - `pkg/middleware/auth`：`WithDPoPEnabled` 开关下再从请求头提取证书指纹比对，新增
    `ErrMissingClientCert` / `ErrClientCertMismatch` / `ErrInvalidClientCert`；
    `TokenChecker` 把 `DPoP` 头与证书指纹一并透传给 core 的 `ValidateToken`；
  - 协议面 `GET /oauth2/v2/userinfo`：从转发头提取证书指纹放进 context，
    `OidcService.GetUserinfoByAccessToken` 对绑定令牌校验（不匹配返回 `invalid_token`）。
- **测试**：`pkg/oidc/mtls_test.go`（指纹计算、XFCC/PEM/base64-DER/nginx 头、无证书、比对）、
  `pkg/middleware/auth` 4 例 mTLS 分支、`authenticator_dpop_test.go` 增
  `TestAuthenticator_MTLSValidate`、`pkg/jwt` 增 `TestUserTokenPayload_MTLSRoundTrip`。

**未做（留待后续）**：TLS 直连（不在网关终结）时的 `r.TLS.PeerCertificates` 兜底、
证书吊销（CRL/OCSP）检查、`/oauth2/v2/token` 的 `tls_client_auth` 客户端认证。

#### P18-6 动态组成员 — ✅ 已完成

**语义**：动态组 = 一组用户属性谓词的与/或组合；命中规则的用户自动成为该组成员，
无需手工分配。成员身份以**角色绑定**（`sys_user_roles.source = DYNAMIC`）承载，
手工绑定（`MANUAL`）与动态绑定互不干扰。

- **规则引擎**（`core/.../data/dynamic_group_rule.go`）：
  - 规则 JSON：`{"match":"all|any","conditions":[{"field":"email","op":"ends_with","value":"@example.com"}]}`
  - 支持字段：`id` / `username` / `nickname` / `realname` / `email` / `mobile` / `telephone` /
    `status` / `gender` / `org_unit_id(s)` / `position_id(s)` / `role_id(s)` / `tenant_id`
  - 支持运算符：`eq` / `ne` / `in` / `not_in` / `contains` / `starts_with` / `ends_with` /
    `exists` / `gt` / `gte` / `lt` / `lte` / `regex`
  - `match=all` 全满足、`match=any` 任一满足；空规则/无字段/非法运算符/非法 JSON 一律拒绝（fail-closed）；
    字段缺失时 `ne` 视为不相等、其余运算符不命中
- **持久化**：
  - ent schema `dynamic_group.go` → 表 `sys_dynamic_groups`（`name`/`code`/`description`/`rule`/
    `role_id`/`status`/`tenant_id`/`last_reconciled_at`/`member_count` + 索引 `(tenant_id, code)` 唯一）；
  - `sys_user_roles` 新增 `source` 枚举（`MANUAL` 默认 / `DYNAMIC`），区分手工与动态绑定；
  - `DynamicGroupRepo`：List/Get/Create/Update/Delete + `ListAllEnabled` / `MarkReconciled` /
    `ListUsersByTenant`（带角色ID）/ `GetUser`
- **服务**（`core/.../service/dynamic_group_service.go`）：
  - `Reconcile`：按规则重算单个动态组 → 命中用户写入 `source=DYNAMIC` 的角色绑定，
    并清理不再命中的动态绑定（`prune` 默认 true），记录 `member_count`/`last_reconciled_at`；
  - `ReconcileAll`：重算全部启用动态组；
  - `ReconcileUser`：**用户属性变化后实时重算该用户**的动态绑定（新增/移除动态绑定）；
  - `Preview`：按规则预演命中用户（不落库）；
  - `ListGroupsForUser`：查询某用户当前命中的动态组
- **增量触发**：`UserService.Update` 成功后调用 `ReconcileUser`（失败仅记日志不阻断用户更新）
- **管理面**：admin BFF `i_dynamic_group.proto` →
  `GET/POST/PUT/DELETE /admin/v1/dynamic-groups`、`POST .../{id}/reconcile`、
  `POST .../reconcile-all`、`POST .../preview`、`GET .../user/{user_id}`、
  `POST .../user/{user_id}/reconcile`；写操作后 `roleService.resetPolicies(ctx)` 热重载策略
- **测试**：`dynamic_group_rule_test.go`（解析校验 7 例 + 求值 10 例 + 字段缺失 `ne` 语义）、
  `dynamic_group_service_test.go`（参数校验 14 例）
- **生成物**：`make api` / `make openapi`（含 8 处 `/admin/v1/dynamic-groups`）/ `make ts`

**未做（留待后续）**：定时全量重算（asynq 周期任务）、管理前端页、动态组嵌套（组中包含组）、
按动态组下发 ReBAC 元组（当前只落角色绑定）。

#### P18-7 JIT 特权激活（PIM 式）— ✅ 已完成

**语义**：用户平时只有基础角色，需要时临时「申请」一个高权限角色，经审批（可选）后
在限定时间窗内生效，到期自动回收。生效期间以**带有效期的角色绑定**
（`sys_user_roles.source = JIT`，`start_at`/`end_at` 限定窗口）落库，
到期后该角色自然失效——无需改动鉴权链路。

- **持久化**：
  - ent schema `privilege_elevation.go` → 表 `sys_privilege_elevations`
    （`tenant_id`/`user_id`/`role_id`/`status`/`reason`/`approve_comment`/`approver_id`/
    `approved_at`/`start_at`/`expires_at`/`duration_minutes`/`require_approval`
    + 索引 `(tenant_id,user_id,status)`、`(status,expires_at)`、`role_id`）；
  - `sys_user_roles.source` 枚举新增 `JIT`（与 `MANUAL`/`DYNAMIC` 并存），
    回收时只删 `source=JIT` 的绑定，不影响手工/动态绑定；
  - `PrivilegeElevationRepo`：List/Get/Create/`UpdateStatus`/`ListActiveForUser`/
    `ListExpired`/`ListByStatus`/`ListByUser`/`ListPendingByUser`/`ListByStatuses`/
    `ListByTenant`/`ListAll`/`CountByStatuses`/`HasPending`/`ExistsActive`/`Delete`/`WithTx`
- **服务**（`core/.../service/privilege_elevation_service.go`）：
  - `Create`：提交申请（`duration_minutes` 缺省 60、上限 24h）；`require_approval=false`
    时申请即生效（直接落临时角色绑定），否则 `PENDING` 等审批；同角色已有待审批申请时拒绝
  - `Approve`：批准 → 计算 `start_at`/`expires_at` → 写 `APPROVED` → 下发临时角色绑定；
    驳回 → `REJECTED`；非 PENDING 状态拒绝
  - `Revoke`：置 `REVOKED` 并回收临时角色绑定
  - `Expire`：扫描 `APPROVED` 且 `expires_at <= now` 的激活 → 置 `EXPIRED` 并回收绑定，
    返回本次回收数量与 ID 列表
  - `ListActiveForUser`：查询某用户当前生效中的激活
  - `SyncTemporaryRole`：临时角色下发/回收（内部调用）
  - 下发语义：`grant` 时若该用户已有同角色绑定（手工/动态）则保留原绑定（仅 JIT 绑定时续期），
    否则新增 `source=JIT` + `start_at`/`end_at` 的绑定
- **令牌联动**：`ListRoleCodesByIds` 新增 `for_user_id`，`RoleRepo.ListRoleCodesByIdsForUser`
  只返回该用户当前生效中的绑定角色；`AuthenticationService` 三处签发/刷新路径改用该过滤，
  保证**到期后的 JIT 角色不再进入令牌**（无需重算策略）
- **管理面**：admin BFF `i_privilege_elevation.proto` →
  `GET/POST /admin/v1/privilege-elevations`、`GET .../{id}`、
  `POST .../{id}/approve`、`POST .../{id}/revoke`、
  `GET .../user/{user_id}/active`、`POST .../expire`；写操作后 `roleService.resetPolicies(ctx)`
- **测试**：`privilege_elevation_service_test.go`（参数校验 15 例）、
  `privilege_elevation_repo_test.go`（nil 请求 + 构造）、admin BFF 校验 11 例
- **生成物**：`make api` / `make openapi`（含 6 处 `/admin/v1/privilege-elevations`）/ `make ts`

**未做（留待后续）**：定时到期回收（asynq 周期任务，目前靠 `Expire` 手动/接口触发）、
管理前端页（申请/审批/我的激活）、审批人指定与多级审批、到期前提醒通知。

#### P18-8 Hook / Action 扩展点 — ✅ 已完成

**语义**：在 IAM 关键业务事件发生时触发外部「动作」（HTTP 回调 / 自定义回调）。
钩子是**旁路增强**——fail-open：不阻塞主流程、不回滚业务、单个动作失败只记日志。

- **事件钩子包** `backend/pkg/hook/`：
  - `EventType`（13 种）：`user.created/updated/deleted`、`login.succeeded/failed`、`logout`、
    `role.assigned/unassigned`、`dynamic_group.reconciled`、
    `elevation.requested/approved/revoked/expired`
  - `Action` 接口（`Name()` + `Execute(ctx, Event) error`）+ `ActionFunc` 函数式动作
  - `Registry`：注册表（按名称去重、可 `RegisterFor(events, action)` 只关心指定事件、
    `Unregister`、`SetEnabled` 全局开关）
  - `Handler.Dispatch`：并发执行匹配动作、**panic 兜底**、单动作超时（默认 10s）、
    返回每个动作的 `Result{Action, Err, Duration}`；全局开关关闭或无匹配动作时零开销
  - `HTTPAction`：把 `Event` JSON POST 到外部端点，带 `X-Iam-Event` 事件头；
    配置 `secret` 时附带 `X-Iam-Signature`（HMAC-SHA256，`ts + "." + body`）与
    `X-Iam-Timestamp`，并提供 `VerifySignature` 供对端验签
  - 配置：`configs/authenticator.yaml` 的 `hooks` 段（`hooks_json` JSON 数组，每条
    `{name, event, url, secret, headers, timeout_ms}`，另有 `enabled` 全局开关），
    `LoadConfigs` / `BuildRegistry` 解析；**配置非法时 fail-open 不阻断启动**；
    `IAM_HOOKS` 环境变量仍可用（`LoadConfigsFromEnv` 保留，作为兜底）
- **派发点**（core 服务）：
  - `UserService`：`Create`/`Update`/`Delete` → `user.created/updated/deleted`
  - `AuthenticationService`：密码错误 → `login.failed`；密码登录成功 / SSO 登录成功 →
    `login.succeeded`；`Logout` → `logout`
  - `RoleService`：`AssignRolesToUser`/`AssignUsersToRole` → `role.assigned`；
    `UnassignRolesFromUser`/`UnassignUsersFromRole` → `role.unassigned`
  - `DynamicGroupService`：`reconcileGroup` 完成 → `dynamic_group.reconciled`
  - `PrivilegeElevationService`：`Create` → `elevation.requested`；`Approve`（含驳回）→
    `elevation.approved`；`Revoke` → `elevation.revoked`；`Expire` → `elevation.expired`
  - 各服务通过 `SetHookHandler(*hook.Handler)` 注入（wiring 在构造完成后统一注入）
- **测试**：`pkg/hook/hook_test.go`（注册表/分发/隔离/panic 兜底/HTTP 动作/验签/配置解析 10 例）、
  `app/core/.../service/hook_wiring_test.go`（5 个服务的事件派发 5 例）
- **未做（留待后续）**：管理前端页（钩子配置 CRUD）、钩子持久化表与动态热加载、
  异步队列派发（当前同步并发，靠超时保护）、重试与死信、按租户启用/过滤。

#### P18-9 白标持久化 + 品牌公开接口 + 钩子可观测（补强）— ✅ 已完成

把 P17/P18 的接缝能力补齐成「开箱即用 + 可观测」：

- **白标字段持久化**（不再只靠企业版接缝）：
  - `sys_tenants` 新增 `brand_display_name` / `brand_primary_color` / `brand_login_domain`
    （ent schema + `identity.Tenant` proto 字段 15/16/17）
  - `BrandingService.Resolve` 解析顺序：租户名称/Logo → **租户白标字段覆盖** → `pkg/branding` 接缝覆盖
    （企业版仍可覆写）；登录前只返回展示类字段
  - 租户管理抽屉新增「登录页展示名 / 主色 / 独立登录域名 / LOGO 地址」表单项（中英双语文案）
- **品牌公开接口**（登录前匿名可读）：
  - 协议面 `GET /oauth2/v2/branding?tenant=<code>`（`oidc.PathBranding`），返回
    `{tenantCode, displayName, logoUrl, primaryColor, loginDomain}`，`Cache-Control: public, max-age=60`
  - 管理面 `GET /admin/v1/branding?code=<code>`（`TenantService.GetBranding`，已入白名单），
    只暴露展示类字段、租户不存在返回空对象（前端回退默认主题）
  - 前端登录页 `onMounted` 按 `?tenant=` 拉品牌：渲染展示名/Logo，并把主色写入
    `--brand-primary-color` 变量；失败静默回退默认主题
- **钩子可观测**：`hook.Registry` 原子计数（`Dispatched`/`Succeeded`/`Failed`/`Actions`），
  `/metrics` 新增 `iam_hook_actions`、`iam_hook_events_dispatched`、
  `iam_hook_action_succeeded`、`iam_hook_action_failed`（`HealthChecker.Hooks` 回调注入，server 不依赖 hook 包）
- **测试**：`branding_service_db_test.go`、`tenant_service_test.go`（GetBranding 空参回退）、
  `hook_test.go` 新增 `TestRegistry_Metrics`、`health_http_test.go` 新增 `TestMetrics_Hooks`
- **未做（留待后续）**：独立登录域名路由（按 Host 解析租户）、白标主题资源上传（当前仅 URL）、
  主色在前端主题系统的全局注入（目前为 CSS 变量 + 局部着色）。

#### P18-10 LDAP / AD 目录同步打通（补强）— ✅ 已完成

把此前「接缝在、入口在、但社区版点不动」的 LDAP 目录同步补成可用闭环：

- **连接器注册**：`pkg/directory` 新增 `Register`/`Registered`；core wiring 启动时
  `directory.Register(&directory.LDAPConnector{})`，使 `GET /admin/v1/directory/connectors`
  在开源构建下返回 `["ldap"]`（此前恒为空数组，前端页面显示「尚未注册任何目录连接器」）
- **连接器解析**：`DirectorySyncService.SyncDirectory` 抽出 `resolveDirectoryConnector`：
  - provider.config 里 `"connector":"<name>"` → 用已注册的同名连接器（企业版可注入自定义实现）；
  - 否则按 LDAP 字段构造内置连接器；`base_dn` 缺省时从 URL 主机名派生（`ldap://dc.example.com` → `dc=dc,dc=example,dc=com`）
  - 非法 JSON / 缺 `url` 统一返回 400
- **前端修正**：`views/app/system/scim/directory-sync.vue` 原先把「连接器名」当 `providerId` 传给
  `POST /admin/v1/directory/sync`（必然对不上），改为下拉选择**身份源**（`ListProviders`），
  连接器名只作为标签展示；身份源抽屉的类型选项新增 `LDAP / AD（目录同步）` 及配置模板
- **测试**：`app/core/.../service/directory_sync_service_test.go`（4 例：内置 LDAP、按名解析、
  base_dn 派生、非法配置 400）
- **未做（留待后续）**：周期自动同步（asynq 定时任务）、增量水位（`since` 当前忽略）、
  目录侧删除/离职的回收策略（目前仅按 `Disabled` 停用）、映射字段可配置（部门/岗位）。

#### P18-11 信任设备（记住本设备）— ✅ 已完成

把能力矩阵中最后一项 B 级 🟡「记住设备 / 信任设备」补上，形成「二次登录免 MFA」闭环：

- **契约**：`LoginRequest` 新增 `remember_device = 63`、`device_token = 64`；
  `LoginResponse` 新增 `device_token = 12`（`make api` / `make ts` 已重生成）
- **缓存**：`data/trusted_device_cache.go` —— 32 字节随机令牌 → Redis `mfa:trusted:<token>`
  映射 `tenant_id:user_id`，TTL 30 天；`Issue` / `Match` / `Revoke`（令牌与主体绑定，换账号不互认）
- **登录链路**：`doGrantTypePassword` 把 `device_token` 传入
  `issueTokensForUserWithDevice` → `isMfaPendingForDevice` 命中即跳过 TOTP 挑战；
  登录成功且 `remember_device=true` 时签发 `device_token` 回传（签发失败只告警不影响登录）
- **前端**：登录页新增「记住本设备」勾选框；`authentication.state.ts` 登录成功把
  `device_token` 存 `localStorage`，下次登录在 `device_token` 里带上
- **测试**：`data/trusted_device_cache_test.go`（4 例：签发 / 命中 / 注销 / TTL / nil 安全）、
  `service/trusted_device_test.go`（2 例）
- **未做（留待后续）**：信任设备列表与「不再信任」管理面、按用户 / 租户的策略开关与时长配置、
  设备指纹绑定（当前只按令牌 + 主体校验）。

#### 角色继承（补强）— ✅ 已完成

把能力矩阵中 B 级 🟡「角色继承 / 复合角色」补上，让角色层级真正产生权限传递：

- **语义**：角色以 `parent_id` 挂到父角色下（0 = 根）。子角色自动继承父角色的**全部权限**，
  授权判定、令牌权限码、授权引擎端点快照、菜单可见性都按同一套展开逻辑生效
- **展开**：`data/role_repo.go` 新增 `ExpandRoleIDs(ctx, roleIDs)` —— 沿 `parent_id` 逐层上溯
  （自身 + 全部祖先），已访问集合防环、32 层深度上限（脏数据成环时安全终止）
- **收口点**：`ListPermissionIDsByRoleIDs` / `ListPermissionIDsByRoleCodes` /
  `ListPermissionIDsByUserID` / `GetRolePermissionApiEndpointEntries` /
  `GetRolePermissionApiEndpoints` / `GetRolePermissionMenuIDs` / `GetRolesPermissionMenuIDs`
  统一改走 `ExpandRoleIDs`，调用方（登录装令牌、OIDC `hasBackendAccess`、`ListRoleApiEndpointPolicies`
  策略快照、`GetRolePermissions`）无需改动即获得继承语义
- **约束（绑定侧，已存在）**：`validateParentBinding` 要求父角色存在、同租户、
  子角色权限集 ⊆ 父角色已绑定权限集；`ensureNoRoleCycle` 拒绝成环
- **测试**：`data/role_repo_test.go`（4 例，内存 SQLite + enttest）——
  链式展开、多起点去重、成环终止、子角色权限含父权限；
  `service/role_hierarchy_test.go`（2 例）—— 父角色绑定三重约束、沿父链防环
- **未做（留待后续）**：角色树管理前端页（当前前端仅有父角色下拉）、
  按继承链的权限差异视图、父角色权限变更时对子角色的级联提示

#### 自适应风控（补强）— ✅ 已完成

把能力矩阵最后一项 🟡「条件访问 / 自适应风控」补上，让 `pkg/risk` 接缝有社区版可用实现：

- **评分型评估器**：`pkg/risk/scoring.go` —— `Signals{FailedAttempts, DistinctIPs, NewDevice, NewIP}`
  累加打分（失败次数 × `fail_weight`，封顶 `fail_cap` 次；每个额外来源 IP × `distinct_ip_weight`；
  陌生设备 × `new_device_weight`；陌生 IP × `new_ip_weight`），按 `ThresholdMFA`（默认 40）/
  `ThresholdDeny`（默认 80）分档：`LevelNone/Low` 放行、`Medium` 要求 MFA、`High` 要求 MFA + 拒绝
- **信号存储**：`data/login_risk_cache.go` —— Redis 存「同账号短窗口来源 IP 集合」
  （`risk:ips:<tenant>:<username>`，30 分钟窗口、封顶 32 个）与「最近成功登录画像」
  （`risk:last:<tenant>:<username>`，IP / UserAgent，30 天 TTL）；失败次数复用既有
  `LoginLockoutCache.FailureCount`；Redis 异常一律 fail-open（返回零信号）
- **登录链路接入**：`AuthenticationService.evaluateLoginRisk` 在**密码校验通过后**评估
  （密码登录 `doGrantTypePassword` 与 `SsoLogin` 两条路径），信号经 `risk.WithSignals` 放入 context
  交给 `ScoringEvaluator`；`Deny` 直接返回 Forbidden + 派发 `EventLoginFailed`；
  `RequireMFA` 走 `isMfaPendingForDevice(..., force=true)`，**未绑定 TOTP 的用户也进 MFA 挑战**；
  登录成功后 `recordLoginRiskProfile` 记录本次画像
- **配置**：`api/protos/authentication/service/v1/conf.proto` 新增 `AuthenticatorOption.risk`
  （`RiskPolicy` 8 个字段）；`data/authenticator.go` `RiskPolicy()` 读取；
  `configs/authenticator.yaml` 新增 `risk:` 段（默认 `enabled: false`）；
  wiring 仅在 `enabled: true` 时 `risk.SetEvaluator(NewScoringEvaluator(...))`，
  未启用等同 AllowAll（行为不变）
- **评估器语义**：`ScoringEvaluator.Evaluate` 的信号来源优先级 = 注入的 `Signals` 采集函数 >
  context 里的 `Signals` 快照（`WithSignals`）> 零值（恒放行）；`Signals` 为空时不改变既有登录行为
- **测试**：`pkg/risk/scoring_test.go`（6 例：打分 / 分档 / 关闭 / 评估器 / context 信号 / 快照转换）、
  `data/login_risk_cache_test.go`（5 例）、`data/authenticator_risk_test.go`（2 例）、
  `service/login_risk_test.go`（3 例：未装配恒放行 / 信号升级到 MFA 与拒绝 / 强制 MFA 分支）
- **未做（留待后续）**：管理面风控策略配置页与按租户开关、设备指纹绑定（`DeviceFingerprint` 仍留空）、
  风控事件审计与 `RISK_ALERT` 通知派发、按策略「仅记录不拦截」的观察模式、评估器热更新

#### asynq 周期任务（补强）— ✅ 已完成

把三个差异化能力此前「只能手动调接口收敛」的缺口补上，统一注册成 asynq 常驻周期任务
（不写入 `sys_tasks` 表，与通知台账清扫 `AsyncDeliverySweep` 同构）：

- **任务常量** `pkg/task/periodic_housekeeping.go` —— 三个任务类型 + cron + 载荷：
  `DynamicGroupReconcileTaskType`（`*/10 * * * *`，载荷 `{prune}`）、
  `PrivilegeElevationExpireTaskType`（`*/2 * * * *`）、
  `DirectorySyncTaskType`（`0 * * * *`）
- **动态组全量重算** `DynamicGroupService.AsyncReconcileAll` —— 系统 viewer 上下文调
  `ReconcileAll(prune=true)`，按最新规则重算全部启用动态组并回收不再命中的成员绑定
- **JIT 特权激活到期回收** `PrivilegeElevationService.AsyncExpire` —— 系统 viewer 上下文调
  `Expire`，到期激活置 `EXPIRED` 并回收临时角色绑定（`source=JIT`）
- **LDAP / AD 目录周期同步** `DirectorySyncService.AsyncSyncAll` —— 新增
  `IdentityProviderRepo.ListAllEnabled`（跨租户列全部启用身份源），逐个调 `SyncDirectory`，
  单个失败只记日志不影响其他
- **装配**：`server.NewAsynqServer` 新增三个服务参数，`app/core/service/app/wiring.go` 传入
  `dynamicGroupService` / `privilegeElevationService` / `directorySyncService`；
  `asynq_server.go` 内 `RegisterSubscriber` + `NewPeriodicTask` 各三组
- **测试**：`service/periodic_tasks_test.go`（3 例，内存 SQLite + enttest）——
  到期回收（到期行置 EXPIRED、未到期行保持 APPROVED）、动态组空跑、目录同步空跑 +
  单个身份源缺 config 时 fail-soft
- **未做（留待后续）**：动态组/目录同步的 cron 表达式与开关可配置化（当前写死在代码里，
  管理页不可见不可停）、JIT 到期提醒通知、目录同步结果落审计

#### 管理前端页（补强）— ✅ 已完成

P18 的四个差异化能力此前只有后端接口、没有管理界面，本轮补齐前端页（权限管理分组下）：

- **条件策略（ABAC）** `/permission/permission-policies` —— 列表 + 抽屉 CRUD；
  字段 permissionId / policyEngine（CASBIN/OPA/CEL/SQL）/ definition（ABAC 条件表达式或 rego）/ 
  evalOrder / cacheTtl / status
- **关系元组（ReBAC）** `/permission/relation-tuples` —— 列表 + 抽屉 CRUD + 工具栏「检查」
  （调 `Check` RPC，返回 allowed）；按 user / relation / object 三字段筛选；
  行内「检查」快捷入口
- **动态组** `/permission/dynamic-groups` —— 列表 + 抽屉 CRUD + 行内/工具栏「重算」
  （`Reconcile` / `ReconcileAll`，通知里展示 matched/added/removed）+ 抽屉内「预演」
  （`Preview`，展示命中人数与用户列表）；字段 name / code / roleId / rule / status / description
- **特权激活（JIT）** `/permission/privilege-elevations` —— 列表 + 申请抽屉（userId / roleId /
  durationMinutes / reason）+ 行内「批准 / 驳回 / 撤销」（`Approve` / `Revoke`）+ 工具栏
  「扫描到期」（`Expire`）；状态用彩色 tag 区分 PENDING/APPROVED/REJECTED/REVOKED/EXPIRED
- **新增 composables**：`api/composables/dynamic-group.ts`、`privilege-elevation.ts`、
  `permission-policy.ts`、`relation-tuple.ts`（均走 `apiClient.<service>.<Method>`，
  并在 `api/composables/index.ts` 导出）
- **路由**：`router/routes/modules/app/system.ts` 权限管理分组下新增 4 条路由（order 3–6，
  `authority: AUTH`）；**i18n**：`menu.json` 4 个菜单标题 + `page.json` 四个模块的文案（zh-CN/en-US）
- **未做（留待后续）**：风控策略配置页与按租户开关、角色树管理页、
  ABAC 条件的可视化编辑器（当前 definition 是纯文本）、ReBAC 元组的批量导入导出与反向查询

#### 钩子可观测管理面（补强）— ✅ 已完成

把 P18-8 的 Hook / Action 扩展点从「只写日志」补成「可在管理台查看」：

- **pkg/hook 观测能力**：
  - `Registry` 新增按动作统计 `ActionStats`（`Action` / `Succeeded` / `Failed` /
    `LastError` / `LastRunAt` / `LastDurationMS`），`ActionStats()` 按动作名排序返回
  - `Handler` 新增最近 100 条派发历史 `DeliveryRecord`（事件类型、租户、主体、时间、
    各动作结果），`History(limit)` 按时间倒序返回
  - 统计在 `Dispatch` 的每个动作 goroutine 内落账（互斥锁保护），历史在 `wg.Wait()` 后统一裁剪
- **admin BFF 观测端点**（`app/admin/service/internal/server/hook_http.go`，手写路由，
  走平台 JWT + OPA 鉴权，非 protobuf 生成）：
  - `GET /admin/v1/hooks` → `{enabled, actions, metrics, stats}`（总览）
  - `GET /admin/v1/hooks/stats` → 按动作统计数组
  - `GET /admin/v1/hooks/history?limit=N`（默认 20）→ `{items, limit, fetched_at}`
  - `HookSource` 抽象（`Metrics` / `Actions` / `Stats` / `History` / `Enabled` 函数字段），
    `NewHookSourceFromHandler(h)` 由 `app/admin/service/app/wiring.go` 的 `buildHookHandler` 构造；
    `rest_server.go` 的 `NewRestServer` 新增 `hookSource` 参数并调用 `RegisterHookRoutes`
- **管理前端页** `/system/hooks`（`views/app/system/hook/index.vue`，权限管理分组下 order 7）：
  - 顶部总览卡：全局开关、动作数、派发/成功/失败计数、已注册动作标签
  - 「按动作统计」表格（失败动作标红并提示「有失败」）+「最近派发记录」表格
    （事件类型 / 时间 / 租户 / 主体 / 各动作结果标签，hover 显示错误）
  - 新增 composable `api/composables/hook.ts`（`useHookOverview` / `useHookStats` /
    `useHookHistory` / `fetchHookOverview` / `fetchHookHistory`，走 `requestApi` 直连 REST）
- **测试**：`pkg/hook/hook_test.go` 新增 `TestRegistry_ActionStats` / `TestHandler_History` /
  `TestHandler_HistoryLimit`；`app/admin/service/internal/server/hook_http_test.go` 新增
  `TestHookList` / `TestHookStats` / `TestHookHistory` / `TestHookRoutes_NilSource`
- **未做（留待后续）**：Hook 配置的 CRUD 管理页（当前 `IAM_HOOKS` 仍只能环境变量配置）、
  历史记录持久化（当前仅进程内环形缓冲，重启即清空）、按事件类型过滤与分页

#### 钩子配置管理面（去环境变量，补强）— ✅ 已完成

把 Hook 配置从「只能 `IAM_HOOKS` 环境变量注入」改为「配置文件 + 管理台 CRUD」：

- **配置来源改为 yaml**：`api/protos/authentication/service/v1/conf.proto` 的
  `AuthenticatorOption` 新增 `Hooks hooks = 6`（`hooks_json` 字符串 + `enabled` 全局开关），
  配置写在 `app/core/service/configs/authenticator.yaml` 的 `authenticator.hooks` 段
  （`make api` 重新生成）。`pkg/hook/config.go` 新增 `newHTTPActionFromConfig` 与
  `EncodeConfigs`（配置 ↔ JSON 文本双向）。
- **pkg/hook 运行时能力**：`Registry` 新增 `ActionEnabled` / `SetActionEnabled` /
  `ActionEvents`；`Registration` 增加 `Name` / `Events` 字段；`Handler` 新增
  `RegisterConfig` / `UnregisterConfig` / `ReplaceConfigs`（先建后换）与 `SetEnabled`，
  并把注册表访问改为 `registryMu` 保护（支持运行时整体替换）。
- **配置持久化** `pkg/hook/config_store.go`（新增）+ `yaml.go`：
  - `ConfigStore`：`Load` / `LoadWithEnabled` 读 `authenticator.yaml` 的 hooks 段，
    `Save` / `SaveWithEnabled` 把 `hooks_json` + `enabled` 写回（YAML 通用 map 改写，
    只动这两个键，原子写：临时文件 + rename）；文件不存在返回空配置不报错
  - `ConfigManager`：`List` / `Get` / `Create` / `Update` / `Delete` / `Enabled` /
    `UpdateEnabled`，带重名校验与 `validateConfig`
- **admin BFF 配置端点**（`app/admin/service/internal/server/hook_http.go` 手写路由）：
  `GET/POST /admin/v1/hooks/configs`、`PUT/DELETE /admin/v1/hooks/configs/{name}`、
  `POST /admin/v1/hooks/toggle`；`HookSource` 新增 `Configs` / `CreateConfig` /
  `UpdateConfig` / `DeleteConfig` / `SetEnabled` / `Reload` 回调，写操作后调用
  `Reload`（`Handler.ReplaceConfigs`）让 admin 侧快照与配置一致；未注入回调时返回
  `HOOK_READONLY`
- **装配**：`app/admin/service/app/wiring.go` 用 `hook.NewConfigStore(authenticatorConfigPath(ctx))`
  （从 `-c/--conf` 启动参数定位 configs 目录，缺省 `../../configs`）构建 `ConfigManager`
  并接进 `HookSource`；`app/admin/service/app/app.go` 补 `RegisterCustomConfig("Authenticator", ...)`；
  `app/core/service/app/wiring.go` 的 `buildHookHandler` 改从 `AuthenticatorOption.Hooks` 读配置并应用 `enabled`
- **前端**：`api/composables/hook.ts` 新增 `HookConfig` / `fetchHookConfigs` /
  `createHookConfig` / `updateHookConfig` / `deleteHookConfig` / `toggleHooks`；
  `views/app/system/hook/index.vue` 增加「钩子配置」卡片（vxe-grid + 行内编辑/删除 +
  新增按钮 + 全局开关 `Switch`），新增 `hook-config-drawer.vue` 表单抽屉（动作名/事件类型
  下拉/回调地址/签名密钥/超时）；`page.json`（zh-CN/en-US）补 12 个文案键
- **测试**：`pkg/hook/config_store_test.go`（`TestConfigStore_LoadAndSave` /
  `TestConfigStore_MissingFile` / `TestConfigManager_CRUD` / `TestConfigManager_NilStore`）、
  `pkg/hook/hook_test.go` 增 `TestRegistry_ActionEnabled` / `TestRegistry_RegisterForRecordsEvents` /
  `TestHandler_ReplaceConfigs` / `TestHandler_UnregisterConfig`、
  `hook_http_test.go` 增 `TestHookConfigs_CRUD` / `TestHookToggle` /
  `TestHookConfigs_ReadOnly` / `TestHookConfigs_BadBody`
- **未做（留待后续）**：历史记录持久化（仍为进程内环形缓冲）、按事件类型过滤与分页、
  core 与 admin 两进程配置热同步（当前各自启动时读同一份 yaml）

#### 风控策略配置管理面（补强）— ✅ 已完成

**目标**：自适应风控策略原本只能写在 `configs/authenticator.yaml` 的 `risk` 段，
改一次要重启；补上管理台可读可改 + 保存后立即热更新，并补齐风控事件审计与
`RISK_ALERT` 通知派发。

- **`pkg/risk/scoring.go`**：`ScoringEvaluator.Policy` 改为原子指针 + `CurrentPolicy()` /
  `SetPolicy()`（运行期热替换，不撕裂正在进行的判定）
- **`pkg/risk/risk.go`**：新增 `ReloadScoringPolicy(p)` —— 当前判定器是 `*ScoringEvaluator`
  时热替换策略并返回 true，否则返回 false（企业版自定义评估器不被覆盖）
- **`pkg/risk/config_store.go`**（新文件）：`ConfigStore{path}`（`Load` / `Save`，
  只动 yaml 的 `authenticator.risk` 段，原子写：临时文件 + rename）；
  `ConfigManager{policy, store, onApply}`（`Get` / `Update`：校验 → 落盘 → 热更新）；
  `ValidatePolicy`（阈值/权重非负、`threshold_mfa <= threshold_deny`）
- **admin BFF 端点**（`app/admin/service/internal/server/risk_http.go` 手写路由）：
  `GET /admin/v1/risk/policy`（当前策略 + `editable`）、
  `PUT /admin/v1/risk/policy`（更新，非法取值 400 `RISK_POLICY_ERROR`，
  未注入 `Update` 返回 400 `RISK_READONLY`）；`RiskPolicySource{Get, Update, Editable}`
  接缝由 wiring 注入；`rest_server.go` 新增 `riskPolicySource` 形参并挂 `RegisterRiskRoutes`
- **装配**：`app/admin/service/app/wiring.go` 用 `risk.NewConfigStore(authenticatorConfigPath(ctx))`
  + `risk.NewConfigManager`（`onApply` 调 `risk.ReloadScoringPolicy`）接进 `RiskPolicySource`
- **风控事件审计 + 告警**：`AuthenticationService` 新增 `notifier Notifier` 字段与
  `SetNotifier`（wiring 注入 `notificationService`），新增 `emitRiskAlert`：
  任何非 `LevelNone` 判定都记 `Warnf` 审计日志，并经通知规则路由派发
  `EventType_RISK_ALERT`（`sys_notification_rules` 默认路由到 WEBHOOK）；fail-open，
  通知失败只记日志，不影响登录主流程。`Login` 在 `Deny` 与 `LevelLow/Medium` 分支调用
- **前端**：`api/composables/risk.ts`（`RiskPolicy` / `fetchRiskPolicy` /
  `updateRiskPolicy` / `useRiskPolicy`，经 `api/composables/index.ts` 导出）；
  `views/app/system/risk/index.vue`（启用开关 + 阈值/权重 8 个 `InputNumber` + 保存/刷新）；
  路由 `RiskPolicyManagement`（`permission` 分组 order 8）；`menu.json` 新增
  `permission.riskPolicy`，`page.json` 新增 `risk` 块（zh-CN/en-US）
- **测试**：`pkg/risk/config_store_test.go`（`TestConfigStore_LoadAndSave` /
  `TestConfigStore_MissingFile` / `TestConfigManager_UpdateApplies` / `TestValidatePolicy` /
  `TestReloadScoringPolicy`）、`app/admin/service/internal/server/risk_http_test.go`
  （`TestRiskPolicy_Get` / `_Update` / `_ReadOnly` / `_BadBody` / `_NilSource`）、
  `app/core/service/internal/service/login_risk_test.go` 增 `TestEmitRiskAlert`
- **未做（留待后续）**：按租户开关（当前全局一份策略）、「仅记录不拦截」观察模式、
  设备指纹绑定信号、风控事件落独立审计表

### P19 — 运维收尾：信任设备管理面 + 周期任务可配置化 + JIT 到期提醒 — ✅ 已完成

归并 P18 各项「未做（留待后续）」里三条能独立闭环的运维缺口：

#### P19-1 信任设备管理面 — ✅ 已完成

P18-11 建成「记住本设备免 MFA」后设备令牌只能等 30 天自然过期，本轮补上可见与可撤：

- **缓存升级** `data.TrustedDeviceCache`：除令牌主键（`mfa:trusted:{token}`）外，
  新增 meta 哈希（`mfa:trusted:meta:{token}`：device_id / ip / issued_at / last_used_at，
  `Match` 命中时刷新 last_used）与用户索引集合（`mfa:trusted:user:{tenant}:{user}`）；
  新增 `ListByUser`（带元数据、签发时间倒序、惰性清理已过期成员）、
  `RevokeAllForUser`；`Issue` 增补 device_id / clientIP 参数（登录链路透传）。
- **契约**：`authentication.proto` 新增 `ListTrustedDevices` / `RevokeTrustedDevice` /
  `RevokeAllTrustedDevices` RPC 与 `TrustedDeviceItem` 等消息；
  `i_session.proto`（BFF）新增自助三条（GET `/admin/v1/trusted-devices`、
  DELETE `/{token}`、POST `/revoke-all`）与管理员代管两条
  （GET `/admin/v1/users/{id}/trusted-devices`、POST `.../revoke`）。
- **core / admin**：core `AuthenticationService` 实现三个 RPC（`tenantOfUser` 定租户）；
  admin `SessionService` 代理并整形（与 Session/Consent 同构，admin 不直连 Redis）。
- **前端**：profile 安全设置页（session-page.vue）新增「我的信任设备」卡片：
  设备标识 / 令牌前缀打码 / IP / 信任于 / 最近使用 / 到期 + 单台「取消信任」与
  「全部取消信任」（Popconfirm 二次确认）；composable `session.ts` 补 5 个 API。
- **测试**：`trusted_device_cache_test.go` 增 ListByUser（元数据 / 隔离 / 惰性清理）、
  RevokeAllForUser（数量 / 隔离）与 Revoke 联动索引断言。

#### P19-2 周期任务可配置化与可观测 — ✅ 已完成

三个 asynq 周期任务（动态组重算 / JIT 到期回收 / 目录同步）此前 cron 写死、
管理页不可见不可停：

- **配置落盘** `pkg/task/config_store.go`（新）：`PeriodicConfig`（三任务 × cron/开关）+
  `PeriodicConfigStore`（读写 authenticator.yaml 的 `authenticator.periodic` 段，
  与 hook/risk 同构：原子写、只动自己的段）+ `ValidatePeriodicConfig`（5 段式 cron）
  + `PeriodicTaskDefs` 静态任务定义；文件缺失回退内置默认（全启用）。
- **core 消费**：`asynq_server.go` 注册期从 store 读 cron，关闭的任务不注册周期表；
  三个 handler（`AsyncReconcileAll` / `AsyncExpire` / `AsyncSyncAll`）执行前现读现判
  `periodicTaskEnabled`（periodic_gate.go）——管理台停用后下一个 tick 起自动空转，
  **无需重启**；store 未装配（单测）视为启用。
- **admin 端点**（`periodic_task_http.go` 手写路由，接缝 `PeriodicTaskSource` 同 risk）：
  GET `/admin/v1/periodic-tasks`（清单：name/type/cron/enabled/description，
  `cron_editable` 恒 false——asynq 周期表注册后不可变，改 cron 需编辑 yaml 后重启）、
  PUT `/admin/v1/periodic-tasks/{name}/enabled`（校验 + 落盘，即时生效）。
- **前端**：系统设置分组新页 `/system/periodic-tasks`（`views/app/system/periodic-task/`，
  order 6）：任务表 + Switch 停/起（Popconfirm）+ 提示条说明 cron 只读；
  composable `periodic-task.ts`；`menu.system.periodicTask` 与 `page.periodicTask.*`
  文案（zh-CN/en-US）。
- **测试**：`pkg/task/config_store_test.go`（缺文件回默认 / 空路径内存态 /
  读写回环保留其它段 / 部分段回退 / cron 校验）、
  `periodic_task_http_test.go`（清单 / 停起只动目标任务 / 只读 400 / 坏体 400 / nil 接缝）、
  `privilege_elevation_reminder_test.go` 增停用空转用例。

#### P19-3 JIT 到期提醒通知 — ✅ 已完成

JIT 特权激活此前到期即被回收，本人无感知；本轮在到期前 15 分钟邮件提醒：

- **ent**：`sys_privilege_elevations` 新增 `notified_at`（提醒只发一次的把关字段）；
  repo 新增 `ListExpiringSoon`（APPROVED + expires_at ∈ (now, now+15min] + notified_at 空）
  与 `MarkNotified`。
- **通知**：`notification.proto` 新增 `EventType_PRIVILEGE_EXPIRING = 10`；
  `PrivilegeElevationService` 增 `SetUserRepo` / `SetNotifier`（wiring 注入），
  `AsyncExpire` 回收前先跑 `remindExpiring`：显式 `Channel_EMAIL` + 用户邮箱直投
  （不经路由表，同 PHONE_BIND_CODE 语义），发送成功才落 `notified_at`，
  失败下个周期重试（到期后自然不再命中）；无邮箱的行不反复刷日志。
  fail-open：提醒链路任何失败不影响回收主流程。
- **测试**：`privilege_elevation_reminder_test.go`（只提醒该提醒的、字段正确、
  notified_at 落库后不重复 / 发送失败不落 notified_at / 复用既有 stub）。

**P19 全部完成**：信任设备管理面、周期任务 cron/开关可配置化与管理面、JIT 到期提醒。

### P20 — 代码侧收尾：各阶段「未做」清单全量清偿 — ✅ 已完成

把 P18/P19 各阶段「未做（留待后续）」里**代码侧可落地**的项全部做完（9 批，逐批验证提交）：

#### P20-1 风控增强 — ✅ a1652ae
- 仅观察模式（`observe_only`：判定命中也放行,仅打标记供审计）与按租户例外
  （`tenant_overrides`:单独开关/观察模式,`EffectiveFor` 合成）
- 设备指纹信号：登录透传 device_id,陌生设备判定优先比指纹（稳定）,缺失回退 UA；
  画像四段编解码兼容旧三段
- 风控事件落独立审计表 `sys_risk_events` + `ListRiskEvents` RPC + 管理页事件表
#### P20-2 钩子派发历史持久化 — ✅ 54bdeb1
- `sys_hook_deliveries` 新表（每动作一行）+ `DeliverySink` 接缝（fail-open）
- `GET /admin/v1/hooks/deliveries` 按事件类型过滤分页;前端「派发记录」卡片
#### P20-3 ReBAC 批量导入/导出/反向查询 — ✅ c38b3fd
- `BulkWrite`（幂等去重,单批 ≤1000）/`Export`/`ListUsersForObject`
  （直接主体 + userset 组展开 + parent 继承,深度 8 防环）
- 前端「批量导入」（object#relation@user 多行粘贴）与「按对象查主体」弹窗
#### P20-4 ABAC 收尾 — ✅ dc1bdc6
- 修复 `Engine()` 包装时机缺口：包装层恒生效 + 条件索引 `condsFn` 动态获取
  （此前装配期捕获的包装层不随 ResetPolicies 更新,且条件为空时整层被绕过）
- `cache_ttl` 结果缓存全链路：RoleApiEndpoint.cache_ttl → ConditionEntry.TTL →
  按「主体+资源+动作+上下文指纹（含分钟截断时间窗）」TTL 缓存收窄结果
- OPA 策略数据携带 condition 字段（内省用;条件 DSL 统一由 Go 包装层求值,
  对 OPA/Casbin 语义一致,rego 不重复实现）
#### P20-5 协议三项 — ✅ 485663a
- DPoP-Nonce 挑战（RFC 9449 §5）：nonce 声明解析 + 进程内一次性 nonce 存储 +
  中间件强制模式（缺失/重放 → `USE_DPOP_NONCE`;多副本可换 Redis 实现）
- mTLS TLS 直连兜底（RFC 8705）：转发头优先,`r.TLS.PeerCertificates` 兜底
- Token Exchange 支持 `refresh_token` 类型 subject_token（按刷新登记反查,
  不消费不旋转,client 绑定校验）
#### P20-6 目录同步收尾 — ✅ 56b6322
- 增量水位：Redis `directory:watermark:<id>`,成功推高、Pull 传入 since
  （连接器可忽略回退全量）;响应新增 since/fullSync
- 结果落操作审计（resource_type=directory_sync,after_data 记增量摘要,
  周期任务与手动路径统一可见）
#### P20-7 动态组嵌套 — ✅ 045c516
- 规则 DSL 新字段 `in_group`：用户是否为某动态组成员（已物化 DYNAMIC 绑定反查,
  不递归展开,循环引用经周期重算收敛）;`GroupMembershipResolver` 接缝注入
#### P20-8 管理面前端补齐 — ✅ 3c5cad5
- 角色树管理页 `/permission/role-tree`（层级可视化 + 孤儿标记 + 挂靠调整,
  后端防环/权限集校验兜底）
- 用户列表「信任设备」管理员代管抽屉（单台/全部撤销,泄露止血）
#### P20-9 登录流程状态机对象化 — ✅ ba93160
- `loginFlow` 状态机（CredentialVerified → RiskEvaluated → Completed）收拢
  密码/SSO 两份手写收尾副本;非法状态转移报错;统一 SSO 此前遗漏的低风险告警;
  锁定计数重置时机保持原语义;新登录入口直接复用

**明确不做（需部署/安全决策,非代码侧）**：白标主题资源上传（需对象存储选型）、
独立登录域名路由（需 DNS/网关配置约定）、Token Exchange 跨租户 actor_token 委托
（租户边界安全决策,默认禁止）、钩子 core/admin 双进程配置热同步（当前写同一份
yaml,重启各自生效;跨进程通知机制属架构决策）。

**P20 全部完成**：代码侧待办清零;能力矩阵与运维清单均无遗留。


---

## 4. 与旧路线图的关系

`project_structure.md` §8 的 P0–P5 是**建设期**划分（骨架→领域→协议→控制台→SDK→企业层），已基本交付。
本文件接管**对标期**排期，P11 起接续现有编号；旧表保留作历史，不再追加。

原「企业版专属」的 SAML / LDAP / WebAuthn / 白标，在纯开源定位下全部转入 A/B 级正面清单。
