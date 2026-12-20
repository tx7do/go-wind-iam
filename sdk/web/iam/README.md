# @go-wind-iam/iam-sdk

GoWind IAM Web SDK:SPA/前端应用接入统一认证中心
（OIDC 授权码 + PKCE S256，WebCrypto 实现；零运行时依赖）。

## 安装

```bash
pnpm add @go-wind-iam/iam-sdk
```

## 快速开始（路由回调模式）

```ts
import { IamClient } from '@go-wind-iam/iam-sdk';

const iam = new IamClient({
  issuer: 'https://auth.example.com',
  clientId: 'my-spa',
  redirectUri: 'https://my-app.example.com/callback',
  scopes: ['openid', 'profile', 'email'],
});

// 发起登录（生成 PKCE 对落 sessionStorage，跳转授权页）
await iam.signIn(location.pathname);

// 回调路由（/callback）：校验 state、兑换令牌、跳回原页
if (iam.isCallback()) {
  const tokens = await iam.handleCallback();
  // tokens.idToken → 后端校验（或本地 decode 仅做展示）
  // tokens.refreshToken → 建议存 sessionStorage（旋转语义：旧的即刻失效）
}

// userinfo / 刷新 / 登出
const info = await iam.userinfo(tokens.accessToken);
const fresh = await iam.refresh(tokens.refreshToken!);
await iam.signOut(); // 跳 IAM 登出端点，back-channel 通知由服务端触发
```

## 设计约定

- **PKCE 强制**（S256/WebCrypto），state 防 CSRF：pending 会话落 sessionStorage；
- **不代管令牌**：Tokens 由调用方持有，refresh token 不建议落 localStorage；
- **Discovery 驱动**：只依赖 issuer；
- **claims 契约**与签发端 `backend/pkg/oidc/token.go` 对齐（types.ts），
  `decodeIDToken` 未验签仅展示用——鉴权判定请以服务端验签为准。

## 提交前自查

1. `pnpm i && pnpm typecheck && pnpm test`（strict 零错误；契约金样 19 例全绿）；
2. 改 types.ts → 同步 `backend/pkg/oidc/token.go` 与 `sdk/go/iam/types.go`，
   并更新 `src/contract.test.ts` 金样；
3. README 与 AGENTS.md 同步更新。
