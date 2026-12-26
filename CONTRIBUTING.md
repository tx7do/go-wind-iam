# 贡献指南

感谢关注 GoWind IAM！提交 PR 前请花两分钟读完本页。

## 行为准则

参与本项目即代表你同意遵守[行为准则](./.github/CODE_OF_CONDUCT.md)。请在讨论、Issue 与 PR 中保持友善与专业。

## 开发环境

环境要求见 [README「快速开始」](./README.md#快速开始)（Go 版本以 `backend/go.mod` 为准）。日常开发最常用的命令：

```bash
cd backend && make build                                   # buf 生成 + 编译
docker compose -f docker-compose.libs.yaml up -d           # 起 PostgreSQL / Redis 等依赖
cd app/core/service  && go run ./cmd/server -c ./configs   # 协议端点 :7790
cd app/admin/service && go run ./cmd/server -c ./configs   # 控制台 API :5600
cd frontend/admin && pnpm install && pnpm dev:antd         # 控制台 :5888（单仓多包，只能用 pnpm）
curl http://localhost:7790/.well-known/openid-configuration   # 验证协议端点已就绪
```

## 提交前自检

1. **先读仓内的开发指南**，它们是评审依据：后端见 [backend/AGENTS.md](./backend/AGENTS.md)（「核心工作流」「必须遵守的约定」「常用命令速查」「OIDC Provider」），控制台见 [frontend/admin/AGENTS.md](./frontend/admin/AGENTS.md)（必须遵守的约定、前后端协作），SDK 见 [sdk/go/iam/AGENTS.md](./sdk/go/iam/AGENTS.md) 与 [sdk/web/iam/AGENTS.md](./sdk/web/iam/AGENTS.md)（各含「铁律」与「验证」）。
2. **不要手改生成产物**。改了 `.proto` 或 ent schema 后重新生成，并连同产物一并提交：

   ```bash
   cd backend
   make api        # proto → Go
   make openapi    # OpenAPI 文档
   make ts         # OpenAPI → 前端 TypeScript 客户端
   make ent        # ent schema → ORM
   ```

3. **本地验证**。本仓目前没有 CI，合并前以你的本地结果为准：

   ```bash
   cd backend && go vet ./... && make test && make lint              # 后端（lint 需已安装 golangci-lint）
   cd frontend/admin && pnpm check:type && pnpm lint                 # 控制台
   ```

   改到 SDK 时按各自 AGENTS.md 的「验证」小节跑一遍。
4. **协议即契约**：改 OIDC / OAuth 2.0 的字段、端点或错误码时，同步 Go SDK、Web SDK 与 `terraform-provider-gowind`，并更新 SDK 的契约金样测试——字段漂移应当直接让测试失败。
5. **认证中心的安全语义不可放宽**：所有不确定态一律 fail-closed；接入应用的 `redirect_uri` 精确登记；令牌与口令的比对使用常量时间比较；业务数据的读写必须带租户过滤。
6. **保持纯开源**：不做闭源版或授权门控的功能（见 README「纯开源定位」），`pkg/` 下原 Open-Core 接缝只作为模块化扩展点保留。
7. **文档**：README 是三语（`README.md` / `README.en-US.md` / `README.ja-JP.md`），改了功能、协议行为或命令请三份同步；对使用者可见的变更在 [CHANGELOG.md](./CHANGELOG.md) 的 Unreleased 下加一条。

## 提交规范

采用 [Conventional Commits](https://www.conventionalcommits.org/zh-hans/)：`<type>(<scope>): <subject>`，常用 type 有 `feat` / `fix` / `docs` / `refactor` / `perf` / `test` / `build` / `ci` / `chore`；`scope` 可选，对应受影响的服务或 SDK（如 `fix(core): ...`）。标题中英文均可，结尾不加句号。

## 提交 Pull Request

1. 基于最新的 `main` 创建特性分支（如 `feat/your-feature`），不要直接在 `main` 上开发
2. 标题遵循提交规范；描述里写清动机、改动内容与自测方式
3. 涉及数据库迁移、配置项或协议契约变更的，在描述里单独列出
4. 一个 PR 只解决一个问题，便于评审与回退

## 报告问题

提 Issue 请附：版本（tag 或 commit hash）、环境（操作系统、Go / Node / pnpm 版本）、最小复现步骤、期望与实际行为。**安全漏洞请按 [SECURITY.md](./SECURITY.md) 私下上报，勿开公开 Issue。**
