# Agent Guide — frontend/admin

本文件是 AI 编码助手(以及新人)在 `frontend/admin/`(管理后台)下工作时的权威指南。
根指南见 [AGENTS.md](../../AGENTS.md);接入 SDK 在仓库根 [sdk/](../../sdk/README.md)(Go 端先行,已迁出)。

## 1. 技术栈与布局

Vue 3 + TypeScript + Vite + Ant Design Vue,基于 [vue-vben-admin v5](https://github.com/vben/vue-vben-admin) monorepo。
**pnpm 锁死**(有 `preinstall: only-allow pnpm`,禁止 npm/yarn)。

- 包名前缀:`@vben/*`(内部包)、`@vben-core/*`(核心无样式原语)。
- 应用入口:`apps/admin`(`@vben/web-antd`)。
- 共享包:`packages/{@core,constants,effects,icons,locales,preferences,stores,styles,types,utils}`。
- 内部工具:`internal/{lint-configs,node-utils,tailwind-config,tsconfig,vite-config}`。
- 依赖版本统一用 `catalog:`(见根 `pnpm-workspace.yaml` catalog);跨包引用用 `workspace:*`。

### 关键脚本(在本目录下执行)

```bash
pnpm install            # 安装(catalog 解析依赖 workspace)
pnpm dev                # 选 app 跑(turbo-run dev)
pnpm dev:antd           # 直接跑 @vben/web-antd
pnpm build              # NODE_OPTIONS=--max-old-space-size=8192 turbo build
pnpm check              # 循环依赖 + 依赖 + 类型 + 拼写 全套检查
pnpm check:type         # turbo run typecheck (vue-tsc)
pnpm lint               # vsh lint
pnpm format             # vsh lint --format
pnpm test:unit          # vitest run --dom
```
> 内存上限:build 显式给到 8GB,本机调试慢时注意。

### 应用内目录(`apps/admin/src/`)

```
adapter/        组件适配层
api/            业务 API 封装(Composable)
generated/      后端 proto 自动生成的调用代码 —— 禁止手改
  └── api/      由 backend make api 生成
transport/
  ├─ rest/      REST 请求客户端(request-client / 拦截器 / 分页)
  └─ sse/       Server-Sent Events 客户端(实时消息流)
layouts/  router/  stores/  plugins/  locales/  constants/  utils/
views/
  ├─ app/       业务主区
  │   ├─ internal_message/   站内消息(消息/分类)
  │   ├─ log/                五类审计(登录/API/操作/数据访问/权限)
  │   ├─ opm/                组织人员(org_unit/position/user)
  │   ├─ permission/         权限(permission/role)
  │   ├─ system/             系统设置(api/dict/language/login_policy/menu/task)
  │   ├─ tenant/             租户
  │   └─ user-profile/       个人资料与两步验证(MFA)
  ├─ dashboard/ 工作台
  ├─ _core/     认证/异常/about 等框架页
  └─ message/  profile/
```

## 2. 必须遵守的约定

1. **包管理器锁死 pnpm。** admin 设了 `only-allow pnpm`,别引入 npm/yarn 锁文件。
2. **生成代码不可手改。** `apps/admin/src/generated/api/` 来自后端 proto(`make api`)。改 API 先改后端 proto 再重新生成。
3. **跨包引用用 workspace 协议。** `workspace:*`,版本走 `catalog:`。新增第三方依赖前先看 catalog 是否已收录。
4. **类型优先。** 全 TS,`pnpm check:type` 必过;API 返回类型以 `generated/api` 为准,不要手抄。
5. **i18n 必须维护。** `locales/langs/{zh-CN,en-US}` 双语,新文案两份都要加。后端错误码到文案的映射在常量层统一处理。
6. **实时消息走 SSE。** 实时通知场景用 `transport/sse/`,不要用轮询。
7. **提交前自查:**
   - `pnpm check:type` 通过
   - `pnpm lint` 无新增报错
   - 新增依赖已在 catalog/workspace 内正确声明
   - 文案已补全双语

## 3. 前后端协作

- 后端 proto 改动 → `make api`(在 backend)会同时生成前端的 TypeScript HTTP 调用代码到 `apps/admin/src/generated/api/`。
- 因此**改契约是后端发起、前端被动接收**,前端不要手动编辑 `generated/`。
- 若生成结构与预期不符,去后端 `api/protos/` 或生成插件配置里排查,而不是改前端生成物。

## 4. 调试提示

- `pnpm dev` 启不来 → 先 `pnpm install`,确认 workspace 与 catalog 解析正常;再确认 `internal/*` 的 stub(`postinstall: pnpm -r run stub`)跑过。
- 类型报错引用不到包 → 多半是 workspace 没正确 link,或新包没加到 `pnpm-workspace.yaml`。
- 构建慢/OOM → 已给 8GB 上限,仍不够说明有大对象/循环,跑 `pnpm check:circular`。
- 实时页无数据 → 查 `transport/sse/` 连接与后端 admin/core SSE 端点。
