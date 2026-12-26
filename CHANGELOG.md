# 更新日志

本项目遵循 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/) 规范，
版本号遵循 [语义化版本](https://semver.org/lang/zh-CN/)。

> 本文件自 2026-12-26 起开始记录，只记录对使用者有影响的功能性变更；
> 已发布版本的内容取自各版本的发布说明；更早的未发版提交不逐条回溯。

## [Unreleased]

（暂无）

## [0.1.0] - 2026-12-25

> 发布说明原文：[GitHub Release v0.1.0](https://github.com/tx7do/go-wind-iam/releases/tag/v0.1.0)

首次正式版本发布，包含全项目系统性审计修复与单测覆盖率提升（共 14 个提交）。

### 主要修复

#### 协议 / 装配闭环
- **RADIUS / LDAP 服务端**：修复 `wiring.go` 误传 `NeedDecrypt: true`（明文口令被误走 AES 解密）及漏包 `SystemViewerContext` 导致认证全部失败的问题。
- **租户认证流编排 (`auth_flow_json`)**：修复 `login_flow.go` 在 `applyRiskMode` 前落盘 `f.decision` 导致 `risk=off/observe` 无法抑制 `RequireMFA`、`risk=off` 仍评估风险、`finalize()` 漏回退 `f.authFlow` 导致 `mfa=enforce` 失效，以及 `otp_login_service.go` 漏设 `flow.method = "otp"`。
- **LDAP 服务端**：补齐 `Bind()` 登录指标埋点，修复复合过滤中 `(objectClass=*)` 通配失效与 `Search()` `baseDN` 逗号边界校验。
- **CAS 3.0**：修复 `protocol_server.go` 中 `cas/login` 拼接 `?ticket=` 未考虑已有查询参数的问题。

#### 跨租户隔离与安全加固
- **UserIdentityRepo**：修复 `Link()` 硬编码 `SetTenantID(0)` 导致非 0 租户目录同步与联邦登录链接无法查回/幂等失效的重大 Bug。
- **DirectorySync**：`SyncDirectory()` 补齐 `provider.TenantID == tenantID` 归属校验。
- **ApiToken**：`Create()` / `List()` 强制租户隔离；`ValidateApiToken()` 异步刷新 `last_used_at` 补包系统 viewer。
- **ImpersonateUser**：补齐非平台操作者跨租户模拟用户拦截。
- **SCIM**：`GetScimGroup` / `UpdateScimGroup` / `DeleteScimGroup` 与出向推送 `PushUserToTargets` / `PushGroupToTargets` 补齐租户归属校验。
- **TenantConfig**：导入应用时拦截跨租户 `client_id` 冲突覆写。
- **Authorizer**：修复多个租户拥有相同 `role_code` 时策略被后者覆盖的问题（改为 `append` 合并）。
- **常量时间比对**：DCR 注册令牌、PAR 客户端密钥、DCR 初始访问令牌均改用 `subtle.ConstantTimeCompare`。

#### 策略 / 边界 / 健壮性
- **PasswordPolicy**：修复 `Save()` 漏存 `check_leaked`，以及 `hibpCheckLeaked()` 未校验 HTTP 200 和计数 `> 0`。
- **IdentityProviderRepo**：修复 `Update()` 漏更 `email_domains`。
- **Device Flow / CIBA**：统一修复 Redis `ttl <= 0` 边界写入永久键风险、状态覆写漏洞（限制仅 `pending` 可处理），以及 `denied`/未知状态未清理与 fail-closed。
- **其他**：`BrandingService.ResolveFor` 消除重复查库；`SessionService.currentSessionID` 补 nil header 防护；`terraform-provider-gowind` `apiclient.login()` 去除 Endpoint 末尾斜杠。

### 单测覆盖率提升

| 包 | 初始基线 | v0.1.0 | 变化 |
|---|---:|---:|---:|
| `pkg/networkpolicy` | 0.0% | **94.8%** | +94.8% |
| `pkg/entgo/interceptor` | 0.0% | **88.2%** | +88.2% |
| `pkg/passwordpolicy` | 36.9% | **84.3%** | +47.4% |
| `sdk/go/iam` | 8.5% | **81.5%** | +73.0% |
| `terraform-provider-gowind/internal/apiclient` | 0.0% | **77.1%** | +77.1% |
| `app/admin/service/internal/server` | 19.1% | **38.8%** | +19.7% |
| `app/admin/service/internal/data` | 14.6% | **25.5%** | +10.9% |
| `app/core/service/internal/server` | 17.9% | **21.1%** | +3.2% |
| `app/core/service/internal/service` | 11.9% | **17.6%** | +5.7% |
| `app/core/service/internal/data` | 11.9% | **16.0%** | +4.1% |
| `app/admin/service/internal/service` | 10.4% | **14.4%** | +4.0% |

### 提交记录

`3651d0a` · `d91f13e` · `4f57d90` · `5256c40` · `92c9ff3` · `b7f4c67` · `a6cb395` · `1e37e68` · `2057f63` · `282c1f9` · `13cb3b4` · `09a331d` · `508bd54` · `4025b9f`
