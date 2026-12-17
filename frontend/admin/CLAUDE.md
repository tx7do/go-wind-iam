# CLAUDE.md — frontend/admin 速记

权威与完整指南见同目录 `AGENTS.md`;两者保持同步,内容等价。

## 你在哪里

GoWind IAM 管理后台:Vue 3 + TS + Vite + Ant Design Vue,vue-vben-admin v5 的
pnpm monorepo(应用 `@vben/web-antd`,入口 `apps/admin`)。
接入 SDK 在仓库根 [sdk/](../../sdk/README.md)(Go 端先行,已迁出 frontend)。

## 三条铁律

1. **只能用 pnpm。** admin 有 `only-allow pnpm` 锁;workspace 内部包用 `workspace:*`,版本用 `catalog:`。

2. **生成代码不可手改。** `apps/admin/src/generated/api/` 来自后端 proto(`backend: make api`)。改 API 先改后端 proto 再重新生成,前端被动接收。

3. **类型 + i18n 必须维护。**
   - `pnpm check:type`(`vue-tsc`)必过,API 类型以 `generated/api` 为准。
   - 新增文案 `locales/langs/{zh-CN,en-US}` 两份都要补。

## 目录速记

```
apps/admin/src/
  generated/api/  后端生成(禁改)
  transport/{rest,sse}/  请求客户端;实时消息走 SSE
  views/app/  业务区: internal_message/ log/(五类审计) opm/(组织/岗位/用户)
              permission/(权限/角色) system/(api/dict/language/login_policy/
              menu/task) tenant/ user-profile/(个人资料与 MFA)
  views/dashboard/  工作台;  views/_core/ 认证框架页
packages/  @vben/* 共享包
internal/  lint/tsconfig/vite/tailwind 配置
```

## 动手前默认动作

- 改业务页:先看 `views/app/` 下同域页面与共享 `components/`,沿用现有页面结构。
- 调后端接口:用 `generated/api` 里已生成的类型化方法,不要手写 URL/类型。
- 实时消息:走 `transport/sse/`,不轮询。
- 加依赖:先查 catalog,内部包用 `workspace:*`。
- 提交前:`pnpm check:type` + `pnpm lint` 通过。

## 前后端契约

后端 proto 是唯一真相源;后端 `make api` 会把 TypeScript 调用代码生成进
`apps/admin/src/generated/api/`。前端断链时,去后端 proto 或生成插件排查,而非改生成物。
