# AGENTS.md — sdk/web/iam

Web SDK(独立 npm 包 `@go-wind-iam/iam-sdk`),TypeScript strict,零运行时依赖
(devDep 仅 typescript + vitest,均为构建/测试期)。布局:
`src/{client.ts,types.ts,index.ts,contract.test.ts}`。

## 铁律

1. **claims 契约对齐**:`types.ts` 字段必须与 `backend/pkg/oidc/token.go`(签发端)、
   `sdk/go/iam/types.go`(Go SDK)三者一致;改任一侧同步其余两侧。
   由 `src/contract.test.ts` 契约金样兜底(`pnpm test`,19 例:discovery/令牌/
   id_token/userinfo/错误面/端点参数逐字段对齐签发端)。
2. **PKCE/state 全走 WebCrypto + sessionStorage**;不得引入明文存储 refresh token
   的示例代码。
3. **端点不硬编码**:Discovery 驱动;登出走 issuer + 规范路径(与 pkg/oidc 一致)。
4. 错误统一 `IamError`(oauthCode/status)。
5. **线格式显式映射**:签发端 JSON 为 snake_case,令牌响应须经 `client.ts toTokens`
   映射进 camelCase `Tokens`,禁止裸 `as Tokens`(裸转换曾产生全 undefined 字段,
   此回归已由契约金样测试固化拦截)。

## 验证

```bash
pnpm i && pnpm typecheck && pnpm test && pnpm build
# node_modules 未装时由上层 CI 统一执行
```

联调金样:对跑真实 IAM(sdk/go/iam 的 E2E 同款流程)——signIn → handleCallback →
userinfo → refresh 六步(人工或上层集成测试执行;fixture 金样不覆盖真实网络面)。
