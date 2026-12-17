# 主流 IAM 产品设计分析

> 调研日期：2026-12-17
> 目的：为 go-wind-iam（GoWind 生态开源统一认证中心）的领域模型、授权语义与协议选型提供设计输入。
> 范围：公有云 IAM、企业 IdP / CIAM、开源 IdP、授权模型、协议标准。
> 本文只提炼"设计决策"，不做过操作教程。相关结论如何落地到代码结构，见 [project_structure.md](./project_structure.md)。

---

## 1. 产品全景与谱系

| 类别 | 代表产品 | 核心定位 |
|---|---|---|
| 公有云 IAM | AWS IAM / GCP IAM / Entra ID(Azure RBAC) | 面向云资源的授权控制面（控制"谁能操作哪些资源"） |
| Workforce IdP | Okta / Entra ID / OneLogin | 企业员工身份：目录、生命周期、内部 SSO |
| CIAM（客户身份） | Auth0 / Clerk / Logto | 面向终端客户：注册转化、社交登录、B2B 组织 |
| 开源 IdP | Keycloak / ZITADEL / Casdoor / Authentik | 自托管统一认证中心，go-wind-iam 的直接赛道 |
| 组件化认证 | Ory(Kratos/Keto/Hydra) / SuperTokens | headless 组件，嵌接入应用 |
| 细粒度授权引擎 | Zanzibar 系(OpenFGA/SpiceDB) / Cedar / OPA | 对象级授权判定（ReBAC/策略引擎），与 IdP 互补 |

**Go 生态格局**：ZITADEL（Go+PG）、Casdoor（Go+Beego）、Ory（Go 微服务套件）是 go-wind-iam 最直接的对标；Keycloak（Java）作为功能基线。Go 生态缺少"协议标准化 + 开箱即用控制台 + 多租户"三合一的现代 IAM，是 go-wind-iam 的机会窗口。

---

## 2. 公有云 IAM 设计

### 2.1 AWS IAM

- **四类实体**：User（长期凭证）/ Group（容器，不可嵌套）/ Role（无长期凭证、可被 assume 的身份）/ Policy（托管或内联，可附于实体与资源）。
- **Policy Document**：`Effect(Allow|Deny) + Action + Resource + Condition`（条件操作符 + 条件键）；资源用 ARN 统一标识（`arn:partition:service:region:account-id:resource`）。
- **评估逻辑**：默认隐式拒绝；**显式 Deny 最终生效**；各策略类型逐层取交集（组织 SCP ∩ identity policy ∩ permission boundary ∩ session policy），同账户内 identity 与 resource-based policy 取并集。Boundary 只能收缩、不能授权。
- **STS AssumeRole**：trust policy（谁能扮演）与 permissions policy（能做什么）**显式分离**；返回 15 分钟～12 小时临时凭证；支持 session tags 驱动 ABAC、MFA 条件键、ExternalId 防混淆代理。

**借鉴**：① trust / permissions 两类策略分离（"谁允许你来"与"你来能干什么"分开建模）；② Role 为中心、临时凭证优先；③ boundary/SCP 形成三层上限纵深防御；④ 显式拒绝优先的确定性语义。

来源：[策略评估逻辑](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html)、[AssumeRole](https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRole.html)、[ARN 规范](https://docs.aws.amazon.com/general/latest/gr/aws-arns-and-namespaces.html)

### 2.2 Google Cloud IAM

- **Policy = bindings[] + etag**；binding = `role + members + condition`。member 前缀化（`user:/group:/serviceAccount:/deleted:`），删除主体不继承旧绑定。
- **层级继承**：Policy 附着于资源并沿层级（组织→文件夹→项目→资源）继承，有效权限为各层**并集**累积，任一绑定放行即可。
- **角色三级**：basic（Owner/Editor/Viewer，生产慎用）/ predefined / custom。
- **IAM Conditions** 用 CEL 表达式按资源标签、时间、资源名收窄；依赖 policy version 3，低版本会**静默丢弃条件**。
- **Workload Identity Federation**：RFC 8693 token exchange，外部 OIDC/SAML 凭证经 attribute mapping 换取联邦令牌，主体 URI 化（subject/group/attribute 三种粒度）。

**借鉴**：① `etag` 乐观并发控制防策略互覆盖；② policy `version` 字段支撑 schema 演进；③ deny policy 独立对象、优先于 allow；④ 联邦主体 URI 化。

来源：[IAM Policies](https://cloud.google.com/iam/docs/policies)、[Workload Identity Federation](https://cloud.google.com/iam/docs/workload-identity-federation)

### 2.3 Microsoft Entra ID (Azure AD)

- **App Registration（application object）与 Enterprise Application（service principal）一对多**：全局模板与租户内实例分离，consent 时在使用租户创建 SP——多租户 SaaS 的原生建模。
- **Azure RBAC**：assignment 三元组 `(principal, role definition, scope)`，scope 四级（管理组→订阅→资源组→资源）；纯叠加模型，评估先查 deny assignment，再算 `Actions - NotActions`。
- **目录角色与资源角色两套体系**（管理 Entra 对象 vs 管理 ARM 资源），默认不互通。
- **PIM**：角色分配分 **eligible（需激活）与 active** 两态；激活可要求 MFA、审批、理由且限时；配 access review。
- **动态组**：`membershipRule` 按用户/设备属性自动增删成员。

**借鉴**：① 应用对象与租户实例分离；② assignment 三元组 + scope 层级是最简洁的 RBAC 表达；③ eligible/active 两态 + 激活工作流是特权管理（JIT）成熟范式；④ 动态组声明式成员管理。

来源：[App 与 Service Principal](https://learn.microsoft.com/en-us/entra/identity-platform/app-objects-and-service-principals)、[Azure RBAC](https://learn.microsoft.com/en-us/azure/role-based-access-control/overview)、[PIM](https://learn.microsoft.com/en-us/entra/id-governance/privileged-identity-management/pim-configure)、[动态组](https://learn.microsoft.com/en-us/entra/identity/users/groups-create-rule)

### 2.4 三家共性工程决策（可直接采纳）

1. **显式拒绝优先**：deny 语义独立于 allow（独立对象或独立求值顺序），不混在同一集合；
2. **乐观锁 + 版本化**：`etag` 防并发互覆盖，policy `version` 支撑演进；
3. **临时凭证 > 长期密钥**；
4. **ABAC 条件内嵌于策略**（CEL / 条件键 / assignment condition），不引独立引擎；
5. **scope 层级继承**，有效权限 = 沿层级叠加（并集）。

---

## 3. 企业 IdP / CIAM 设计

### 3.1 Keycloak（功能基线）

- **Realm** 是隔离边界（users/clients/roles/groups/IdP/策略全在 realm 内），跨 realm 无"组织"概念，B2B 常见"每客户一 realm"，运维重。
- **Client**（应用或服务）可自带 client role；角色分 realm role / client role 两级，支持**复合角色**（composite：角色聚合其他角色）。
- **Group** 层级分组，可挂角色映射与属性，与角色解耦。
- **User Federation**：经 User Storage SPI 对接 LDAP/AD，**按需惰性导入**用户。
- **Identity Brokering**：外部 SAML/OIDC IdP 配置为身份代理，账号链接。
- 完整 Admin REST API；扩展靠 Java SPI（authenticator / protocol mapper / event listener / user storage / theme）。

**借鉴**：两级角色 + composite；user storage 按需导入；Admin API 与控制台同源。

来源：[Server Admin Guide](https://www.keycloak.org/docs/latest/server_admin/index.html)、[Roles and Groups](https://docs.redhat.com/en/documentation/red_hat_build_of_keycloak/22.0/html/server_administration_guide/assigning_permissions_using_roles_and_groups)

### 3.2 Auth0（B2B CIAM 标杆）

- **Tenant**（环境）→ **Application**（OAuth client）+ **Connection**（身份源：数据库/社交/企业 SAML-AD-LDAP）**分离且可复用**。
- **Organization** 是 B2B 一等实体：per-org connection、per-org role、独立品牌登录页——"多租户客户"建模为实体而非环境。
- **RBAC**：role 内含 permission（API scope 形式），**签发进 token 的 `permission` claim**，资源端无需回查。
- **Action**：JS/TS 挂触发点（pre/post login、credentials exchange）做扩展。

**借鉴**：Connection 与 Application 分离；Organization 一等实体；permission 直接进 claim。

来源：[Tenants](https://auth0.com/docs/get-started/tenant)、[Organizations](https://auth0.com/docs/manage-users/organizations)、[RBAC](https://auth0.com/docs/manage-users/access-control/rbac)、[Actions](https://auth0.com/docs/customize/actions)

### 3.3 Okta（目录集成最深）

- **Profile master / sourcing**：用户属性可指定权威源（AD、HR 系统），甚至**属性级 sourcing**——用户记录在 IAM，字段由外部系统主控。
- **显式生命周期状态机**：staged→active→suspended→deprovisioned，配合自动化进出职。
- **Group Rules**：声明式规则驱动组成员。
- User profile = base schema + 自定义 schema（JSON Schema）。

**借鉴**：属性级 profile sourcing 是混合目录场景（LDAP/钉钉/飞书同步）的正解；显式生命周期状态机。

来源：[Profile sourcing](https://help.okta.com/en-us/content/topics/users-groups-profiles/usgp-about-profile-sourcing.htm)、[Lifecycle](https://developer.okta.com/docs/guides/oin-lifecycle-mgmt-overview)

---

## 4. 开源 IdP（重点对标）

### 4.1 ZITADEL（与 go-wind-iam 最相似：Go + PostgreSQL）

- **层级**：Instance（虚拟租户：独立域名与 issuer、数据完全隔离）→ Organization（users + 域名 + branding + 策略）→ Project（聚合 applications、roles、authorizations）→ Application（OIDC/SAML client）。
- **Project Grant**：把 project "授予"其他 organization，被授权组织给自己用户分配该项目角色——B2B 共享 SaaS 应用的原生解法。
- **API-first**：proto 是唯一事实源，同源生成 gRPC/REST(OpenAPI)；组织上下文经 header 切换；按调用者权限自动裁剪结果。
- **human 与 machine user 统一建模**；策略可逐层覆盖（instance→org→project）；Actions（JS/TS）在 flow 触发点扩展；事件溯源（CQRS）架构。

**借鉴**：① instance/org/project grant 三层多租户（优于"每租户一 realm"）；② human/machine user 统一；③ proto 单源生成双协议；④ 策略逐层覆盖。

来源：[Structure](https://zitadel.com/docs/concepts/structure)、[Instance](https://zitadel.com/docs/concepts/structure/instance)、[Projects](https://zitadel.com/docs/guides/manage/console/projects-overview)、[APIs](https://zitadel.com/docs/apis/introduction)

### 4.2 Casdoor（Go 实现，表模型可直接参考）

- 四核心对象：**organization / user / application / provider**；用户属于且仅属于一个 org，org 包含 users 与 applications。
- **`owner/name` 复合主键**是多租户数据模型最简实现（user 的 owner=org 名，org 的 owner 恒为 `admin`），另有 UUID 作稳定 id。
- **Provider**（OAuth/SAML/Email/SMS/Storage/Captcha）全局创建、挂载到应用复用。
- Role/Permission 委托 **Casbin** 策略引擎；group 支持层级；宽表 + JSON 字段（properties map）务实建表。
- 内置 `built-in` org 与控制台应用（不可删改）。

**借鉴**：owner/name 复合键；provider 全局共享 + 应用挂载；权限委托策略引擎；宽表+JSON 务实风格。

来源：[Core concepts](https://casdoor.ai/docs/basic/core-concepts)、[Permission 配置](https://casdoor.ai/docs/permission/permission-configuration)

### 4.3 Ory 全家桶（headless 组件化）

- **Kratos**：身份管理。Identity 由 JSON Schema 定义（traits 可定制）；**self-service flow 是一等实体**（login/registration/recovery/settings/verification 各为带状态的 flow 对象，含 UI nodes），前端可自绘、状态可审计。
- **Keto**：Zanzibar 风格授权。数据=关系元组 `namespace:object#relation@subject`；namespace 定义在 Ory Permission Language；check 对元组图遍历/重写，天然支持 RBAC+ReBAC。
- **Hydra**：纯 OAuth2/OIDC 协议引擎（OpenID Certified），登录/同意 UI 外置，经 Admin API challenge 交互。
- 哲学：**身份管理、协议签发、授权三者解耦**成独立服务。

**借鉴**：① 三域解耦的服务边界；② flow 对象化（go-wind-iam 社区版可做单体内简化版）；③ 关系元组 + 权限语言。

来源：[Kratos](https://github.com/ory/kratos)、[Hydra](https://www.ory.com/docs/hydra)、[Keto relation tuples](https://www.ory.com/docs/keto/concepts/relation-tuples)

### 4.4 其他开源/商业产品速览

| 产品 | 技术栈 | 核心模型 | 亮点 |
|---|---|---|---|
| Logto | TypeScript | Tenant / Organization（org 级 RBAC）/ Connector | 体验 API + 可定制登录 UI；组织一等实体 |
| Authentik | Python/Django | Application + 可复用 Provider、Source、Blueprints | **Flows/Stages 认证流程编排**；YAML IaC |
| SuperTokens | core + 多端 SDK | recipe 组装（emailpassword/thirdparty/session） | **session 管理**：refresh token 旋转、防重放 |
| Clerk | 商业 SaaS | instance / organization / user / session | 组件优先 DX；B2B 嵌套组织与邀请流 |

来源：[Logto](https://docs.logto.io)、[Authentik](https://docs.goauthentik.io)、[SuperTokens](https://supertokens.com/docs)、[Clerk](https://clerk.com/docs)

---

## 5. 授权模型对比

### 5.1 四种模型

| 模型 | 数据结构 | 适合场景 | 云端实现 |
|---|---|---|---|
| **RBAC**（NIST 359） | User↔Role↔Permission (operation+object) | 组织职能清晰、需审计合规的内控，粗粒度易管理 | 三家云的基础 |
| **ABAC** | 主体/对象/操作/环境属性 + 谓词 | 海量同质资源 + 动态环境（标签/时间/区域） | AWS tag 条件、GCP CEL、Azure assignment condition |
| **ReBAC**（Zanzibar） | 关系元组 `namespace:object#relation@subject`，user 端可嵌 userset | 用户自建关系（共享/协作/层级嵌套），对象级细粒度 | OpenFGA / SpiceDB |
| **策略语言** | permit/forbid 语句或通用规则 | 策略即代码、非确定判定 | Cedar / OPA(Rego) |

### 5.2 关键设计细节

- **NIST RBAC 三层递进**：Core（UA/PA/Session，**session 激活角色子集**——"被授权"与"使用中"解耦）→ Hierarchical（角色继承）→ Constrained（SSD/DSD 职责分离互斥约束）。互斥约束应建为独立约束层。
- **Zanzibar**：relation 三种解析——direct（直存元组）/ computed_userset（同对象推导，writer→viewer）/ tuple_to_userset（跨对象行走，parent→viewer）；**Check**（递归展开+交并）与 **Expand**（展开授权树）两个核心 API；**Zookie** 快照令牌解决"new enemy problem"（撤销未传播时旧快照误放行）。
- **OpenFGA/SpiceDB**：relation 存数据、permission 做策略计算，二者分离使权限逻辑可改而不动数据；`Check` 之外 **ListObjects/LookupResources 反向查询**（"我能访问什么"）是一等 API；条件元组用 CEL/caveat。
- **Cedar**：`permit|forbid + (principal, action, resource) 作用域 + when/unless 条件`；默认拒绝、forbid 优先；**作用域先行使策略可高效索引**（优于纯表达式匹配）；经形式化验证。
- **OPA/Rego**：域无关通用策略引擎（任意 JSON 输入→任意输出），PDP/PEP 分离；适合准入控制、数据过滤，但不管理授权数据。

### 5.3 组合范式（各家云实践一致）

> **RBAC 做骨架（角色/分配/范围）+ ABAC 条件收窄 + ReBAC 处理对象级细粒度**；拒绝语义统一显式优先；临时凭证替代长期密钥；配置用乐观锁 + 版本化。

go-wind-iam 社区版只需 RBAC（+条件收窄预留），ReBAC/策略引擎是企业版或集成场景（对接 OpenFGA）的事，但 Check/ListObjects 的接口形态值得预留。

---

## 6. 协议与标准要点

| 协议 | 定位 | go-wind-iam 归属 |
|---|---|---|
| **OAuth 2.0**（RFC 6749）+ PKCE（RFC 7636） | 授权框架；授权码 + PKCE 为首选流程 | 社区版必做 |
| **OIDC** | OAuth2 + `id_token`(JWT)；scope=openid/profile/email；UserInfo；Discovery `/.well-known/openid-configuration`；access_token 建议 JWT 化便于资源端自验 | 社区版必做（战略第一优先级） |
| **SAML 2.0** | XML 断言企业 SSO（POST/Redirect binding），对接传统政企 | 企业版 |
| **LDAP** | 目录协议，作用户源而非浏览器 SSO | 企业版（User Federation） |
| **SCIM 2.0**（RFC 7643/7644） | `/Users` `/Groups` REST 资源，企业侧自动开通/停用账号 | 企业版（同步）；资源模型社区版预留 |
| **WebAuthn/FIDO2** | passkey 公钥凭据（platform/roaming authenticator + attestation） | 企业版 |
| **TOTP**（RFC 6238）/ SMS/Email | 次级 MFA | TOTP 社区版 |
| **会话管理** | 全局 session cookie + OIDC front/back-channel logout（back-channel 更可靠） | 社区版基础 |

---

## 7. 横向对比总表

| 维度 | Keycloak | Auth0 | Okta | ZITADEL | Casdoor | Ory |
|---|---|---|---|---|---|---|
| 技术栈 | Java/Quarkus | SaaS | SaaS | **Go+PG** | **Go+Beego** | Go 微服务 |
| 部署 | 自托管 | SaaS | SaaS | 自托管/云 | 自托管 | 自托管 |
| 多租户 | Realm（重隔离） | Tenant+Organization | Org | **Instance/Org/Project Grant** | Organization（owner/name） | 多实例部署 |
| 身份源复用 | Federation/Brokering | Connection | Profile sourcing | IdP Provider | Provider | Kratos flows |
| 协议 | OIDC/SAML | OIDC/SAML | OIDC/SAML/LDAP | OIDC/SAML | OIDC/SAML/CAS | OIDC |
| 细粒度授权 | Realm/Client RBAC | permission claim | RBAC+ABAC | RBAC+作者izations | Casbin | Keto(ReBAC) |
| 扩展机制 | Java SPI | Action(JS/TS) | hooks | Actions(JS/TS) | 内置 | headless API |
| API 风格 | Admin REST | Management REST v2 | REST | proto 单源 gRPC/REST | REST | REST |
| 开源协议 | Apache 2.0 | 商业 | 商业 | Apache 2.0 | Apache 2.0 | Apache 2.0 |

---

## 8. 对 go-wind-iam 的设计启示（十条）

1. **多租户**：instance/org 两级 + Project-Grant 式共享（ZITADEL）；数据键用 Casdoor 式 `owner/name` 复合键或全表 `tenant_id`；
2. **认证流程 flow 对象化**（Kratos）：登录/注册/找回/验证为带状态 flow 实体，协议与用户管理解耦，前端可自绘；
3. **角色**：org/项目两级角色 + 复合角色（Keycloak）；**permission 直接进 token claim**（Auth0）；
4. **授权语义**：显式拒绝优先 + 策略 etag 乐观锁 + version 字段（三家云共识）；
5. **身份源**：Connection/Provider 与 Application 分离可复用（Auth0/Casdoor）；属性级 profile sourcing + 显式生命周期状态机（Okta）支撑企业版同步；
6. **协议**：严格按 OIDC 规范实现授权码 + PKCE（含 Discovery/UserInfo/JWKS），第三方系统（Grafana/GitLab/Jenkins）零适配接入；
7. **API**：proto/OpenAPI 单源生成（ZITADEL），契约同时喂控制台与各语言 SDK；
8. **扩展点**：hook/Action 机制（轻量 SPI），而非编译期插件；
9. **临时凭证**：access_token 短时 + refresh 旋转（SuperTokens），trust 与 permissions 分离建模（AWS）；
10. **Open-Core**：企业版能力（SAML/LDAP 同步/风控/白标）走接缝接口 + 默认 Noop 实现，社区编译产物不含企业代码（工程落地见 [project_structure.md](./project_structure.md)）。

---

## 附：主要参考来源

- AWS：[策略评估逻辑](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html) / [STS AssumeRole](https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRole.html) / [ABAC](https://docs.aws.amazon.com/IAM/latest/UserGuide/tutorial_attribute-based-access-control.html)
- GCP：[IAM Policies](https://cloud.google.com/iam/docs/policies) / [Conditions](https://cloud.google.com/iam/docs/conditions-overview) / [Workload Identity Federation](https://cloud.google.com/iam/docs/workload-identity-federation)
- Microsoft：[App 对象与 Service Principal](https://learn.microsoft.com/en-us/entra/identity-platform/app-objects-and-service-principals) / [Azure RBAC](https://learn.microsoft.com/en-us/azure/role-based-access-control/overview) / [PIM](https://learn.microsoft.com/en-us/entra/id-governance/privileged-identity-management/pim-configure)
- 模型：[NIST RBAC](https://csrc.nist.gov/projects/role-based-access-control) / [Zanzibar 论文](https://research.google/pubs/zanzibar-googles-consistent-global-authorization-system/) / [OpenFGA](https://openfga.dev/docs/concepts) / [SpiceDB Schema](https://authzed.com/docs/spicedb/concepts/schema) / [Cedar](https://docs.cedarpolicy.com/policies/syntax-policy.html) / [OPA](https://www.openpolicyagent.org/docs/latest/)
- 产品：[Keycloak](https://www.keycloak.org/docs/latest/server_admin/index.html) / [Auth0](https://auth0.com/docs) / [Okta](https://help.okta.com) / [ZITADEL](https://zitadel.com/docs) / [Casdoor](https://casdoor.ai/docs) / [Ory](https://www.ory.com/docs) / [Logto](https://docs.logto.io) / [Authentik](https://docs.goauthentik.io) / [SuperTokens](https://supertokens.com/docs) / [Clerk](https://clerk.com/docs)
