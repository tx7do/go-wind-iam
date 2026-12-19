# go-wind-iam 文档索引

## 设计与调研

| 文档 | 什么时候读 |
|---|---|
| [iam_products_analysis.md](./iam_products_analysis.md) | 设计任何身份/授权功能前——主流 IAM 产品的领域模型、授权语义与协议要点，及十条设计启示 |
| [project_structure.md](./project_structure.md) | 动手写代码前——产品定位、Open-Core 边界、仓库结构、接缝设计与实施路线图 |
| [gap_analysis.md](./gap_analysis.md) | 排任何迭代前——能力矩阵对标与 P11 起路线图（含每阶段实现要点与遗留清单） |

## 实施进展（P0–P18 已交付，详见 backend/AGENTS.md 与 gap_analysis.md）

| 阶段 | 内容 |
|---|---|
| P0 | 双服务骨架 + buf/ent 管线（`api/{protos,gen}` → Go/OpenAPI/TS，30 表自动迁移） |
| P1 | RBAC：OPA 引擎 + (path,method) 策略快照 + 角色变更热更新 + API 同步收敛 |
| P2 | OIDC Provider：授权码+PKCE / Discovery / JWKS / UserInfo / 内置登录页 / open-redirect 防线 |
| P2.5 | 接入应用管理面（client secret 一次性下发） |
| P3 | refresh 旋转（Redis 登记）+ TOTP 二段式登录 |
| P4 | `sdk/go/iam`（OIDC 客户端 + Kratos 中间件，六步 E2E 全通） |
| P5 | Back-Channel Logout |
| P6 | `sdk/web/iam`（TS SDK，PKCE SPA 接入） |
| P7 | 控制台前端 vue-vben 落地（typecheck 全绿：IAM 四域+通知+审计） |
| P8 | 通知/站内信域全量恢复（E2E 全通） |
| P9 | MFA 管理面 + 二段式登录页（enroll/解绑/挑战兑换，浏览器 E2E 全通） |
| P10 | OIDC 内置登录页接入 MFA 因子表（修复协议链路绕过 TOTP，E2E 全通） |
| P11 | 会话与设备可见性（设备列表/吊销会话） |
| P12 | 自助注册与找回密码闭环（注册页/找回页/验证码缓存） |
| P13 | 备份码 + WebAuthn/Passkey（MFA 完备性） |
| P14 | 身份联邦：社交登录 + SAML 2.0 SP + 成员邀请 |
| P15 | 同意管理 + 失败锁定（合规与抗爆破） |
| P16 | SCIM 2.0 出入向 + 企业目录同步（LDAP/AD 连接器） |
| P17 | 生命周期与治理（品牌白标、批量导入、账号注销、健康/就绪/指标端点） |
| P18 | 差异化：ABAC 条件、ReBAC（Zanzibar 子集）、Token Exchange、DPoP、mTLS、动态组、JIT 特权激活、Hook 扩展点、角色继承、自适应风控、信任设备、asynq 周期任务与对应管理前端页 |
| P19 | 运维收尾：信任设备管理面（列表/撤销）、周期任务 cron/开关可配置化与管理页、JIT 到期邮件提醒 |
| — | **2026-12-17 起纯开源定位**：原 Open-Core 企业功能全部并入本仓，接缝转为模块化扩展点 |

## 待办（下一批：各阶段「未做（留待后续）」运维类增强）

见 [gap_analysis.md](./gap_analysis.md) 各阶段末尾的「未做」清单，归并后的重点：

- 钩子派发历史持久化 + 按事件类型过滤与分页；core/admin 两进程配置热同步
- 风控按租户开关、「仅记录不拦截」观察模式、设备指纹绑定信号、独立审计表
- 目录同步结果落审计与增量水位（`since`）
- 角色树管理页；用户自助「信任设备」之外的信任设备管理员代管页
- ReBAC 元组批量导入导出与反向查询；ABAC 条件可视化编辑器
- DPoP-Nonce 挑战；mTLS TLS 直连兜底

## 规划中的文档（随实施补充）

- `architecture.md` —— 运行时架构与服务间数据流
- `development_guide.md` —— 开发环境与契约优先管线实操
- `tutorial/` —— 编号章节教程
- `sdk_integration.md` —— 各端 SDK 接入指南
- `protocol_oidc.md` —— OIDC/OAuth2 端点与接入配置参考
