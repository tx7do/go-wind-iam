# CLAUDE.md — go-wind-iam backend

本文件供 Claude / Claude Code 在 `backend/` 目录工作时使用。
权威与完整指南见同目录 `AGENTS.md`;两者保持同步,内容等价。
下面是 Claude 最该先记住的要点,详细约定请读 `AGENTS.md`。

## 你在哪里

`go-wind-iam` 的后端:Go 1.26 + Kratos v2 + Ent 的双服务仓库(GoWind 家族)。
两个服务:`app/admin`(管理控制台 BFF,REST :5600 + SSE :5601,不直连库)、
`app/core`(领域核心,gRPC + ent 持久化,OIDC 端点后续加在此)。
业务数据进 PostgreSQL,队列走 Asynq(Redis)。工作流铁律:**拷贝 → 阉割 → 修改 → 添加;不自创结构。**

## 三条铁律

1. **生成物不可手改。** 这些全是产物,改源头再重新生成:
   - `api/gen/`(来自 `api/protos/`,用 `make api`)
   - Ent 生成代码(来自 schema,用 `make ent`)

2. **改任何契约先想"重新生成链"。** 改 proto → `make api`;改 ent schema → `make ent`;
   新模块装配 → `app/<svc>/service/app/wiring.go` 对应分层小节(`make register` 辅助)。
   漏一步就会让编译/前端断链。

3. **企业能力走接缝,不在业务代码里特判。** `pkg/{license,sso,protocol,directory,risk,branding}`
   六件套是社区/企业版边界:社区侧只定义接口 + 默认实现(Noop/空注册表),
   能力字符串常量只在企业侧定义;业务代码用 `license.Enabled/Require` 判能力,
   前端经 `/admin/v1/capabilities` 感知。企业仓库 = 本仓库整体拷贝二开。

## 目录速记

```
api/protos/   契约真相源(源领域层无 HTTP 注解;BFF 在 admin/service/v1/i_*.proto)
api/gen/      生成物(禁改)
app/<svc>/service/{app/{app.go,wiring.go},cmd/server,internal/{data,service,server}}
              ★ app/ 是可导入装配包(RunApp + 手写 DI),企业版入口复用同一份装配
pkg/          跨服务基础库 + Open-Core 接缝六件套
sql/postgresql/  种子/示例数据(DDL 走 ent 自动迁移 migrate: true)
Makefile      api/openapi/ent/register/build/lint/test
```

## 登录与鉴权(冒烟常踩)

- 登录密码是 AES-128-CBC 信封(key `f51d66a73d8a0927`,前端加密,`NeedDecrypt=true`)。
- RBAC:OPA 引擎在 admin BFF(`authz.type`),策略=角色→端点快照,启动装载+角色变更热更新;
  造测试用户必须挂 `sys:access_backend` 权限否则登录 403(详见 AGENTS.md 第 8 节)。
- 空库种子:默认管理员 `admin`,密码见 `pkg/constants/default_data.go`,各服务懒创建种子数据。
- admin→core 经 etcd 服务发现(`configs/registry.yaml`,注册名 `gowind-iam/core-service`)。

## 动手前默认动作

- 涉及 API:先看 `api/protos/<domain>/`,改完 `make api`。
- 涉及模型:先看 `app/core/service/internal/data/ent/schema/`,改完 `make ent`(启动期自动迁移)。
- 涉及依赖:wiring.go 对应分层小节追加构造行(`make register` 辅助)。
- 提交前:`go build ./...` + `go vet ./...` + `go test ./...`;生成物随源头一起提交。

## 错误处理约定

用 Kratos errors(由 `protoc-gen-go-errors` 从 proto 生成错误码)。新增错误码在 proto 里定义,
前端依赖这些码做 i18n,不要在代码里返回裸字符串错误给前端。

详见 `AGENTS.md`。
- OIDC:core 的 REST :7790 承载协议端点(手写 protocol_server.go),流程在 oidc_service.go,
  签名在 pkg/oidc;配置走 OIDC_ISSUER / OIDC_SIGNING_KEY_FILE 环境变量(详见 AGENTS.md 第 9 节)。
