/**
 * GoWind IAM Web SDK 类型定义。
 *
 * claims 契约与签发端 backend/pkg/oidc/token.go 一一对应;
 * 改任一侧必须同步另一侧(金样测试兜底,见 AGENTS.md 铁律)。
 */

/** SDK 配置(issuer 必填;其余在回调/兑换时使用)。 */
export interface IamConfig {
  /** IAM 签发方地址(如 https://auth.example.com),Discovery 基址。 */
  issuer: string;
  /** OIDC client_id(管理台"接入应用"签发)。 */
  clientId: string;
  /** 授权回调地址(须已在 client 白名单精确登记)。 */
  redirectUri: string;
  /** 申请的 scope(自动补 openid)。 */
  scopes?: string[];
}

/**
 * 令牌集(RFC 6749 §5.1 + OIDC id_token)。
 * 线格式为 snake_case(access_token/...),由 client.ts 的 toTokens 映射进本接口;
 * 映射由契约金样测试(src/contract.test.ts)兜底。
 */
export interface Tokens {
  accessToken: string;
  tokenType: string;
  expiresIn: number;
  refreshToken?: string;
  idToken?: string;
  scope: string;
}

/** id_token 载荷(本地验签后解析)。 */
export interface IDTokenClaims {
  iss: string;
  sub: string;
  aud: string | string[];
  exp: number;
  iat: number;
  auth_time?: number;
  nonce?: string;
  preferred_username?: string;
  name?: string;
  nickname?: string;
  email?: string;
  email_verified?: boolean;
  tenant_id?: number;
  roles?: string[];
}

/** /userinfo 响应(按 scope 裁剪)。 */
export interface UserInfo {
  sub: string;
  preferred_username?: string;
  name?: string;
  nickname?: string;
  email?: string;
  email_verified?: boolean;
}

/** Discovery 文档(SDK 消费的最小集)。 */
export interface DiscoveryDocument {
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
  userinfo_endpoint: string;
  jwks_uri: string;
}

/** SDK 统一错误(OAuth2 语义)。 */
export class IamError extends Error {
  /** OAuth2 error 码(invalid_grant/...);非协议错误为 "sdk"。 */
  readonly oauthCode: string;
  /** HTTP 状态(非 HTTP 交互为 0)。 */
  readonly status: number;

  constructor(oauthCode: string, message: string, status = 0) {
    super(`iam: ${oauthCode}: ${message} (${status})`);
    this.name = 'IamError';
    this.oauthCode = oauthCode;
    this.status = status;
  }
}
