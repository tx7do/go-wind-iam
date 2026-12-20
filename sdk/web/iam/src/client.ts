/**
 * GoWind IAM Web SDK 客户端。
 *
 * SPA/前端应用接入统一认证中心:授权码 + PKCE(S256, WebCrypto)、
 * 令牌兑换/刷新、userinfo、登出跳转。不代管令牌——调用方决定存储
 * (memory/sessionStorage;refresh token 建议不落 localStorage)。
 */
import {
  DiscoveryDocument,
  IamConfig,
  IamError,
  Tokens,
  UserInfo,
} from './types';

const DISCOVERY_PATH = '/.well-known/openid-configuration';
const LOGOUT_PATH = '/oauth2/v2/logout';
/** PKCE state/verifier 的 sessionStorage 键前缀。 */
const STORAGE_PREFIX = 'go-wind-iam:';

/** 授权会话(兑换时回读后清除)。 */
export interface PendingAuth {
  state: string;
  verifier: string;
  /** 发起时的页面地址(登录成功后跳回;可自行忽略)。 */
  returnTo?: string;
}

export class IamClient {
  private readonly cfg: Required<Pick<IamConfig, 'issuer' | 'clientId' | 'redirectUri'>> &
    IamConfig;
  private disc?: DiscoveryDocument;

  constructor(config: IamConfig) {
    if (!config.issuer) throw new IamError('sdk', 'issuer is required');
    this.cfg = {
      ...config,
      issuer: config.issuer.replace(/\/+$/, ''),
      scopes: config.scopes?.length ? config.scopes : ['openid'],
    };
    if (!this.cfg.scopes!.includes('openid')) {
      this.cfg.scopes!.unshift('openid');
    }
  }

  /** Discovery(首次调用后缓存)。 */
  async discovery(): Promise<DiscoveryDocument> {
    if (this.disc) return this.disc;
    const resp = await fetch(this.cfg.issuer + DISCOVERY_PATH);
    if (!resp.ok) {
      throw new IamError('sdk', `discovery failed: ${resp.status}`, resp.status);
    }
    const doc = (await resp.json()) as DiscoveryDocument;
    if (doc.issuer !== this.cfg.issuer) {
      throw new IamError('sdk', `issuer mismatch: ${doc.issuer}`);
    }
    this.disc = doc;
    return doc;
  }

  /**
   * 发起登录:生成 PKCE 对并落 sessionStorage,跳转授权端点。
   * returnTo 为登录成功后的跳回地址(可选)。
   */
  async signIn(returnTo?: string): Promise<void> {
    const disc = await this.discovery();
    const state = randomB64Url(32);
    const verifier = randomB64Url(32);
    const challenge = await pkceS256(verifier);

    const pending: PendingAuth = { state, verifier, returnTo };
    sessionStorage.setItem(STORAGE_PREFIX + 'pending', JSON.stringify(pending));

    const q = new URLSearchParams({
      client_id: this.cfg.clientId,
      redirect_uri: this.cfg.redirectUri,
      response_type: 'code',
      scope: this.cfg.scopes!.join(' '),
      state,
      nonce: randomB64Url(16),
      code_challenge: challenge,
      code_challenge_method: 'S256',
    });
    window.location.assign(`${disc.authorization_endpoint}?${q.toString()}`);
  }

  /** 是否处于回调中(URL 带 code + state)。 */
  isCallback(): boolean {
    const q = new URLSearchParams(window.location.search);
    return q.has('code') && q.has('state');
  }

  /**
   * 处理回调:校验 state、以 code + PKCE verifier 兑换令牌。
   * 成功后清除 pending 并跳回 returnTo(如未提供则留在当前页,查询参数已清)。
   */
  async handleCallback(): Promise<Tokens> {
    const q = new URLSearchParams(window.location.search);
    const code = q.get('code');
    const state = q.get('state');
    if (!code || !state) {
      throw new IamError('invalid_request', 'missing code/state in callback URL');
    }

    const raw = sessionStorage.getItem(STORAGE_PREFIX + 'pending');
    if (!raw) throw new IamError('invalid_request', 'no pending auth session');
    const pending = JSON.parse(raw) as PendingAuth;
    if (pending.state !== state) {
      throw new IamError('invalid_grant', 'state mismatch (possible CSRF)');
    }
    sessionStorage.removeItem(STORAGE_PREFIX + 'pending');

    const disc = await this.discovery();
    const body = new URLSearchParams({
      grant_type: 'authorization_code',
      code,
      redirect_uri: this.cfg.redirectUri,
      client_id: this.cfg.clientId,
      code_verifier: pending.verifier,
    });
    const tokens = await this.tokenRequest(disc.token_endpoint, body);

    if (pending.returnTo) {
      window.location.assign(pending.returnTo);
    } else {
      history.replaceState(null, '', window.location.pathname);
    }
    return tokens;
  }

  /** 刷新令牌(旋转:旧 refresh 即刻失效,持久化返回的新值)。 */
  async refresh(refreshToken: string): Promise<Tokens> {
    const disc = await this.discovery();
    const body = new URLSearchParams({
      grant_type: 'refresh_token',
      refresh_token: refreshToken,
      client_id: this.cfg.clientId,
    });
    return this.tokenRequest(disc.token_endpoint, body);
  }

  /** userinfo(Bearer access_token)。 */
  async userinfo(accessToken: string): Promise<UserInfo> {
    const disc = await this.discovery();
    const resp = await fetch(disc.userinfo_endpoint, {
      headers: { Authorization: `Bearer ${accessToken}` },
    });
    if (!resp.ok) {
      throw new IamError('invalid_access_token', `userinfo failed: ${resp.status}`, resp.status);
    }
    return (await resp.json()) as UserInfo;
  }

  /** 登出:清 pending 后跳 IAM 登出端点(back-channel 通知由服务端触发)。 */
  async signOut(): Promise<void> {
    sessionStorage.removeItem(STORAGE_PREFIX + 'pending');
    const disc = await this.discovery();
    window.location.assign(disc.issuer + LOGOUT_PATH);
  }

  /** 本地解析 id_token 载荷(未验签;展示用。验签由后端/SDK-Go 完成)。 */
  static decodeIDToken(idToken: string): Record<string, unknown> {
    const part = idToken.split('.')[1];
    return JSON.parse(new TextDecoder().decode(base64UrlDecode(part)));
  }

  private async tokenRequest(ep: string, body: URLSearchParams): Promise<Tokens> {
    const resp = await fetch(ep, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: body.toString(),
    });
    if (!resp.ok) {
      let code = 'http';
      let desc = `token endpoint ${resp.status}`;
      try {
        const err = (await resp.json()) as { error?: string; error_description?: string };
        if (err.error) {
          code = err.error;
          desc = err.error_description ?? desc;
        }
      } catch {
        /* 保留默认 */
      }
      throw new IamError(code, desc, resp.status);
    }
    // 线格式为 snake_case(RFC 6749 §5.1),显式映射进 camelCase Tokens——
    // 直接 `as Tokens` 会让调用方拿到全 undefined 字段(契约金样测试兜底)。
    return toTokens((await resp.json()) as Record<string, unknown>);
  }
}

/** 可选字符串字段:缺省/空不造值。 */
function optionalStr(v: unknown): string | undefined {
  return v == null ? undefined : String(v);
}

/** 签发端 TokenResponse JSON(snake_case)→ Tokens(camelCase)。 */
function toTokens(raw: Record<string, unknown>): Tokens {
  return {
    accessToken: String(raw['access_token'] ?? ''),
    tokenType: String(raw['token_type'] ?? ''),
    expiresIn: Number(raw['expires_in'] ?? 0),
    refreshToken: optionalStr(raw['refresh_token']),
    idToken: optionalStr(raw['id_token']),
    scope: String(raw['scope'] ?? ''),
  };
}

/** 生成 n 字节加密随机的 base64url 串(PKCE verifier/state/nonce 共用语法)。 */
function randomB64Url(nBytes: number): string {
  const b = new Uint8Array(nBytes);
  crypto.getRandomValues(b);
  return base64UrlEncode(b);
}

/** PKCE S256:BASE64URL(SHA256(verifier))(RFC 7636 §4.2)。 */
async function pkceS256(verifier: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier));
  return base64UrlEncode(new Uint8Array(digest));
}

function base64UrlEncode(b: Uint8Array): string {
  let s = '';
  for (const byte of b) s += String.fromCharCode(byte);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function base64UrlDecode(s: string): Uint8Array {
  const bin = atob(s.replace(/-/g, '+').replace(/_/g, '/'));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
