# AGENTS.md — sdk/web/iam

Web SDK(独立 npm 包 `@go-wind-iam/iam-sdk`),TypeScript strict,零运行时依赖
(仅 devDep typescript)。布局:`src/{client.ts,types.ts,index.ts}`。

## 铁律

1. **claims 契约对齐**:`types.ts` 字段必须与 `backend/pkg/oidc/token.go`(签发端)、
   `sdk/go/iam/types.go`(Go SDK)三者一致;改任一侧同步其余两侧。
2. **PKCE/state 全走 WebCrypto + sessionStorage**;不得引入明文存储 refresh token
   的示例代码。
3. **端点不硬编码**:Discovery 驱动;登出走 issuer + 规范路径(与 pkg/oidc 一致)。
4. 错误统一 `IamError`(oauthCode/status)。

## 验证

```bash
pnpm i && pnpm typecheck   # node_modules 未装时由上层 CI 统一执行
```

联调金样:对跑真实 IAM(sdk/go/iam 的 E2E 同款流程)——signIn → handleCallback →
userinfo → refresh 六步;字段漂移即失败(人工或上层集成测试执行)。
