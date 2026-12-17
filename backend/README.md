# GoWind 统一认证中心（IAM）- 后端

## 项目简介

go-wind-iam 是 GoWind 产品矩阵的统一认证中心（SSO），面向多租户、可扩展，按 OIDC/OAuth2
标准协议实现授权码模式，让矩阵内系统与客户的 Grafana/GitLab/Jenkins 等零适配接入。
后端采用 Go 语言开发，Kratos v2 + Ent 的双服务仓库。

## 后端组成

1. **Core Service**：领域核心，认证协议端点（OIDC/OAuth2）、登录/会话/流状态机、
   领域服务 gRPC 与 ent 持久化。
2. **Admin Service**：管理控制台的 BFF，提供用户/组织/角色/应用/审计等管理 API，
   经 gRPC 转发 core，不直连数据库。

## 主要功能

- 统一认证：账号密码、手机/邮箱验证码、TOTP MFA
- 标准协议：OAuth 2.0 / OIDC（授权码 + PKCE、Discovery/JWKS/UserInfo）
- 身份管理：用户、组织部门、角色权限、多租户隔离
- 接入应用：OIDC client 注册与管理
- 审计：登录日志、操作日志
- 通知：验证码渠道、消息模板与投递
- 支持 Redis（缓存/Asynq 队列）、MinIO（S3 兼容对象存储）等组件集成

## 目录结构

```
backend/
  app/           # 各服务代码（core/admin）
  api/           # proto、接口定义、代码生成
  pkg/           # 公共库、工具包
  sql/           # 种子/演示数据（DDL 走 ent 自动迁移）
  docs/          # 文档、部署说明
```

## 环境要求

- Go 1.26+（`go.mod` 要求 1.26.4；低版本工具链下 `GOTOOLCHAIN=auto` 会自动拉取）
- PostgreSQL 12+
- Redis 7+
- MinIO（S3 兼容对象存储）
- Consul/Etcd/Jaeger（可选）

## 部署流程

1. 安装依赖组件（数据库、缓存、对象存储等）；数据库建表由 ent 自动迁移完成
   （`data.yaml` `migrate: true`），系统默认数据由 Go 侧播种
2. 配置环境变量和配置文件（参考 `app/core/service/configs/` 与 `app/admin/service/configs/`）；
   生产环境 JWT 签名密钥通过环境变量 `IAM_AUTH_JWT_ADMIN_KEY` /
   `IAM_AUTH_JWT_COLLECTOR_KEY` 注入，勿随配置文件进仓库/镜像
3. 编译并启动各服务（可用 Makefile 或脚本自动化）
4. 通过 Admin Service 管理租户、用户、角色、接入应用等

## 服务端口（默认配置）

| 服务 | 端口 |
|---|---|
| admin REST | :5600 |
| admin SSE | :5601 |
| core REST | :7790 |
| core gRPC | 动态分配（内网） |

## 后端依赖的第三方组件

- [PostgreSQL](https://www.postgresql.org/)
- [Redis](https://redis.io/)
- [MinIO](https://min.io/)
- [Consul](https://www.consul.io/) / [Etcd](https://etcd.io/)
- [Jaeger](https://www.jaegertracing.io/)

## 常见问题

- 数据库 schema 由 ent 管理并与 entity/schema 保持一致
- DTO/entity 字段类型需严格匹配，建议用 copier/mapper 自动转换
- 多租户环境下需配置租户隔离参数
- Redis 等组件需提前初始化并配置权限
