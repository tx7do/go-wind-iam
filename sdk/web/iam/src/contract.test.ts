/**
 * 契约金样测试(vitest)。
 *
 * fixtures 逐字段对齐签发端,字段漂移即失败(改任一侧必须同步另一侧):
 *   - Discovery   → backend/pkg/oidc/discovery.go  NewDiscoveryDocument
 *   - 令牌响应     → backend/pkg/oidc/token.go      TokenResponse(RFC 6749 §5.1)
 *   - id_token    → backend/pkg/oidc/token.go      signIDToken
 *   - userinfo    → oidc_service.go                GetUserinfoByAccessToken(scope 裁剪)
 *   - 端点参数     → protocol_server.go             authorize 查询串 / token 表单字段名
 *
 * fetch 与 DOM 交互(sessionStorage/window/history)用进程内替身;
 * 对跑真实 backend 的六步联调(sdk/README.md)由上层集成测试或人工执行。
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { IamClient, IamError, type IDTokenClaims, type Tokens, type UserInfo } from './index';

const ISSUER = 'https://auth.example.com';
const CLIENT_ID = 'my-spa';
const REDIRECT_URI = 'https://my-app.example.com/callback';

/** Discovery 金样:签发端 NewDiscoveryDocument 的完整字段面(SDK 只消费最小集,多余字段须容忍)。 */
const DISCOVERY_FIXTURE = {
  issuer: ISSUER,
  authorization_endpoint: `${ISSUER}/oauth2/v2/authorize`,
  token_endpoint: `${ISSUER}/oauth2/v2/token`,
  userinfo_endpoint: `${ISSUER}/userinfo`,
  jwks_uri: `${ISSUER}/jwks.json`,
  response_types_supported: ['code'],
  grant_types_supported: [
    'authorization_code',
    'refresh_token',
    'urn:ietf:params:oauth:grant-type:token-exchange',
  ],
  subject_types_supported: ['public'],
  id_token_signing_alg_values_supported: ['RS256'],
  scopes_supported: ['openid', 'profile', 'email', 'offline_access'],
  code_challenge_methods_supported: ['S256'],
  token_endpoint_auth_methods_supported: ['client_secret_post', 'client_secret_basic'],
  token_exchange_supported: true,
  token_types_supported: ['urn:ietf:params:oauth:token-type:access_token'],
  claims_supported: [
    'iss', 'sub', 'aud', 'exp', 'iat', 'auth_time', 'nonce',
    'preferred_username', 'name', 'nickname', 'email', 'email_verified',
    'phone_number', 'tenant_id',
  ],
};

/** 令牌响应金样:签发端 TokenResponse 的 JSON 线格式(snake_case)。 */
const TOKEN_FIXTURE = {
  access_token: 'eyJhbGciOiJSUzI1NiIsImtpZCI6ImlhbS1zaWduaW5nLWtleS0xIn0.sig',
  token_type: 'Bearer',
  expires_in: 3600, // AccessTokenTTL
  refresh_token: 'rt-opaque-256bit',
  id_token: '',
  scope: 'openid profile email',
};

/** id_token 载荷金样:signIDToken 在 profile+email scope、nonce 齐备时的完整字段面。 */
const CLAIMS_FIXTURE = {
  iss: ISSUER,
  sub: '1024',
  aud: [CLIENT_ID],
  exp: 1766000000,
  iat: 1765998200,
  auth_time: 1765998200,
  preferred_username: 'alice',
  tenant_id: 1,
  roles: ['iam-admin'],
  nonce: 'n-abc123',
  nickname: '小爱',
  name: 'Alice Chen',
  email: 'alice@example.com',
  email_verified: true,
};

/** userinfo 金样:profile+email scope 齐备(GetUserinfoByAccessToken 全字段)。 */
const USERINFO_FULL_FIXTURE = {
  sub: '1024',
  preferred_username: 'alice',
  nickname: '小爱',
  name: 'Alice Chen',
  email: 'alice@example.com',
  email_verified: true,
};

/** userinfo 金样:仅 openid scope(按 scope 裁剪到最小面)。 */
const USERINFO_MINIMAL_FIXTURE = {
  sub: '1024',
  preferred_username: 'alice',
};

/** base64url(JSON)(与 client.ts 的 base64UrlEncode 同法,不引 Node 专属 API)。 */
function b64urlJson(obj: unknown): string {
  const bytes = new TextEncoder().encode(JSON.stringify(obj));
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/** 构造金样 id_token(格式对齐签发端 RS256 三段式;kid 同 DefaultKeyID;SDK 不验签)。 */
function makeIDToken(payload: Record<string, unknown>): string {
  const header = { alg: 'RS256', kid: 'iam-signing-key-1', typ: 'JWT' };
  return `${b64urlJson(header)}.${b64urlJson(payload)}.sig-not-verified-in-sdk`;
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

/** 进程内 sessionStorage 替身(签名与浏览器一致)。 */
function fakeSessionStorage(): Storage {
  const m = new Map<string, string>();
  return {
    get length() {
      return m.size;
    },
    clear: () => m.clear(),
    getItem: (k: string) => (m.has(k) ? (m.get(k) as string) : null),
    key: (i: number) => [...m.keys()][i] ?? null,
    removeItem: (k: string) => void m.delete(k),
    setItem: (k: string, v: string) => void m.set(k, v),
  };
}

/** 捕获请求的 fetch 替身:按 URL 路由回放响应(discovery/token/userinfo 各打各的端点)。 */
function stubFetch(respond: (url: string) => Response): { calls: Array<{ url: string; init?: RequestInit }> } {
  const calls: Array<{ url: string; init?: RequestInit }> = [];
  vi.stubGlobal(
    'fetch',
    vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      calls.push({ url: String(input), init });
      return respond(String(input));
    }),
  );
  return { calls };
}

/** URL 片段 → 响应 的路由表;未命中的请求直接报错(防止金样静默错配)。 */
function routeBy(routes: Record<string, () => Response>): (url: string) => Response {
  return (url: string) => {
    for (const [pattern, make] of Object.entries(routes)) {
      if (url.includes(pattern)) return make();
    }
    throw new Error(`contract test: unexpected fetch ${url}`);
  };
}

function stubWindow(search = ''): { assign: ReturnType<typeof vi.fn> } {
  const assign = vi.fn();
  vi.stubGlobal('window', {
    location: { search, pathname: '/callback', assign },
  });
  vi.stubGlobal('history', { replaceState: vi.fn() });
  return { assign };
}

function newClient(): IamClient {
  return new IamClient({
    issuer: ISSUER,
    clientId: CLIENT_ID,
    redirectUri: REDIRECT_URI,
    scopes: ['openid', 'profile', 'email'],
  });
}

const PENDING_KEY = `go-wind-iam:pending`;

beforeEach(() => {
  vi.stubGlobal('sessionStorage', fakeSessionStorage());
});

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('Discovery 契约', () => {
  it('解析签发端文档:最小集字段逐一对齐,扩展字段容忍', async () => {
    const { calls } = stubFetch(() => jsonResponse(DISCOVERY_FIXTURE));
    const client = newClient();
    const doc = await client.discovery();

    expect(doc.issuer).toBe(ISSUER);
    expect(doc.authorization_endpoint).toBe(`${ISSUER}/oauth2/v2/authorize`);
    expect(doc.token_endpoint).toBe(`${ISSUER}/oauth2/v2/token`);
    expect(doc.userinfo_endpoint).toBe(`${ISSUER}/userinfo`);
    expect(doc.jwks_uri).toBe(`${ISSUER}/jwks.json`);
    // 请求打在规范路径 /.well-known/openid-configuration 上
    expect(calls[0]?.url).toBe(`${ISSUER}/.well-known/openid-configuration`);
    // 结果缓存:二次调用不再发请求
    await client.discovery();
    expect(calls).toHaveLength(1);
  });

  it('issuer 不一致即拒绝(混入伪造发现文档)', async () => {
    stubFetch(() => jsonResponse({ ...DISCOVERY_FIXTURE, issuer: 'https://evil.example.com' }));
    const client = newClient();
    await expect(client.discovery()).rejects.toMatchObject({
      name: 'IamError',
      oauthCode: 'sdk',
    });
  });

  it('discovery 端点不可达 → IamError 带 HTTP 状态', async () => {
    stubFetch(() => new Response('unavailable', { status: 503 }));
    await expect(newClient().discovery()).rejects.toMatchObject({
      oauthCode: 'sdk',
      status: 503,
    });
  });
});

describe('signIn → authorize 查询串契约(protocol_server.go AuthorizeRequest 字段名)', () => {
  it('发起登录:PKCE S256 + state/nonce 齐备,pending 落 sessionStorage', async () => {
    stubFetch(() => jsonResponse(DISCOVERY_FIXTURE));
    const { assign } = stubWindow();
    const client = newClient();

    await client.signIn('/dashboard');

    expect(assign).toHaveBeenCalledTimes(1);
    const url = new URL(assign.mock.calls[0]?.[0] as string);
    expect(url.origin + url.pathname).toBe(`${ISSUER}/oauth2/v2/authorize`);

    const q = url.searchParams;
    expect(q.get('response_type')).toBe('code');
    expect(q.get('client_id')).toBe(CLIENT_ID);
    expect(q.get('redirect_uri')).toBe(REDIRECT_URI);
    expect(q.get('scope')).toBe('openid profile email');
    expect(q.get('code_challenge_method')).toBe('S256');
    expect(q.get('code_challenge')).toBeTruthy();
    expect(q.get('state')).toBeTruthy();
    expect(q.get('nonce')).toBeTruthy();

    // pending 会话:state/verifier 成对落库,verifier 满足 PKCE 语法(43 字符,无保留字符)
    const raw = sessionStorage.getItem(PENDING_KEY);
    expect(raw).toBeTruthy();
    const pending = JSON.parse(raw as string) as { state: string; verifier: string; returnTo?: string };
    expect(pending.state).toBe(q.get('state'));
    expect(pending.verifier).toMatch(/^[A-Za-z0-9\-._~]{43}$/);
    expect(pending.returnTo).toBe('/dashboard');
  });

  it('scopes 缺省自动补 openid', async () => {
    stubFetch(() => jsonResponse(DISCOVERY_FIXTURE));
    stubWindow();
    const client = new IamClient({
      issuer: ISSUER,
      clientId: CLIENT_ID,
      redirectUri: REDIRECT_URI,
    });
    await client.signIn();
    const url = new URL((window.location.assign as ReturnType<typeof vi.fn>).mock.calls[0]?.[0] as string);
    expect(url.searchParams.get('scope')).toBe('openid');
  });
});

describe('handleCallback → token 表单契约(protocol_server.go TokenRequest 字段名)', () => {
  function seedPending(state: string, verifier: string, returnTo = '/app'): void {
    sessionStorage.setItem(PENDING_KEY, JSON.stringify({ state, verifier, returnTo }));
  }

  it('回调兑换:grant_type/code/redirect_uri/client_id/code_verifier 逐字段对齐', async () => {
    TOKEN_FIXTURE.id_token = makeIDToken(CLAIMS_FIXTURE);
    const { calls } = stubFetch(routeBy({
      'openid-configuration': () => jsonResponse(DISCOVERY_FIXTURE),
      '/oauth2/v2/token': () => jsonResponse(TOKEN_FIXTURE),
    }));
    stubWindow('?code=c1&state=s1');
    seedPending('s1', 'v1');
    const client = newClient();

    const tokens: Tokens = await client.handleCallback();

    // 请求面:先 discovery 后兑换;打在 token_endpoint,表单字段与签发端解析一一对应
    expect(calls).toHaveLength(2);
    const tokenCall = calls[1];
    expect(tokenCall?.url).toBe(`${ISSUER}/oauth2/v2/token`);
    expect(tokenCall?.init?.method).toBe('POST');
    const form = new URLSearchParams(tokenCall?.init?.body as string);
    expect(form.get('grant_type')).toBe('authorization_code');
    expect(form.get('code')).toBe('c1');
    expect(form.get('redirect_uri')).toBe(REDIRECT_URI);
    expect(form.get('client_id')).toBe(CLIENT_ID);
    expect(form.get('code_verifier')).toBe('v1');

    // 响应面:TokenResponse 线格式 → Tokens 映射
    expect(tokens.accessToken).toBe(TOKEN_FIXTURE.access_token);
    expect(tokens.tokenType).toBe('Bearer');
    expect(tokens.expiresIn).toBe(3600);
    expect(tokens.refreshToken).toBe('rt-opaque-256bit');
    expect(tokens.idToken).toBe(TOKEN_FIXTURE.id_token);
    expect(tokens.scope).toBe('openid profile email');

    // 收尾:pending 清除,跳回 returnTo
    expect(sessionStorage.getItem(PENDING_KEY)).toBeNull();
    expect(window.location.assign).toHaveBeenCalledWith('/app');
  });

  it('state 不匹配 → invalid_grant(CSRF 防线)', async () => {
    stubFetch(routeBy({
      'openid-configuration': () => jsonResponse(DISCOVERY_FIXTURE),
      '/oauth2/v2/token': () => jsonResponse(TOKEN_FIXTURE),
    }));
    stubWindow('?code=c1&state=evil');
    seedPending('s1', 'v1');

    await expect(newClient().handleCallback()).rejects.toSatisfy(
      (e: unknown) => e instanceof IamError && e.oauthCode === 'invalid_grant',
    );
    // 兑换不得发生
    expect(sessionStorage.getItem(PENDING_KEY)).not.toBeNull();
  });

  it('无 pending 会话 / 缺 code+state → invalid_request', async () => {
    stubFetch(routeBy({
      'openid-configuration': () => jsonResponse(DISCOVERY_FIXTURE),
      '/oauth2/v2/token': () => jsonResponse(TOKEN_FIXTURE),
    }));
    stubWindow('?code=c1&state=s1');
    await expect(newClient().handleCallback()).rejects.toSatisfy(
      (e: unknown) => e instanceof IamError && e.oauthCode === 'invalid_request',
    );

    stubWindow('?other=1');
    seedPending('s1', 'v1');
    await expect(newClient().handleCallback()).rejects.toSatisfy(
      (e: unknown) => e instanceof IamError && e.oauthCode === 'invalid_request',
    );
  });

  it('isCallback:URL 带 code+state 才认定回调', () => {
    stubWindow('?code=c1&state=s1');
    expect(newClient().isCallback()).toBe(true);
    stubWindow('?error=access_denied');
    expect(newClient().isCallback()).toBe(false);
  });
});

describe('refresh → token 表单契约', () => {
  it('grant_type=refresh_token + client_id,旋转语义返回新令牌集', async () => {
    TOKEN_FIXTURE.id_token = makeIDToken(CLAIMS_FIXTURE);
    const { calls } = stubFetch(routeBy({
      'openid-configuration': () => jsonResponse(DISCOVERY_FIXTURE),
      '/oauth2/v2/token': () => jsonResponse(TOKEN_FIXTURE),
    }));
    const client = newClient();

    const tokens: Tokens = await client.refresh('old-rt');

    const tokenCall = calls[calls.length - 1];
    expect(tokenCall?.url).toBe(`${ISSUER}/oauth2/v2/token`);
    const form = new URLSearchParams(tokenCall?.init?.body as string);
    expect(form.get('grant_type')).toBe('refresh_token');
    expect(form.get('refresh_token')).toBe('old-rt');
    expect(form.get('client_id')).toBe(CLIENT_ID);
    expect(tokens.refreshToken).toBe('rt-opaque-256bit');
  });
});

describe('令牌响应错误面(OAuth2 error JSON)', () => {
  it('协议错误:error/error_description 映射进 IamError', async () => {
    stubFetch(routeBy({
      'openid-configuration': () => jsonResponse(DISCOVERY_FIXTURE),
      '/oauth2/v2/token': () =>
        jsonResponse({ error: 'invalid_grant', error_description: 'refresh token revoked' }, 400),
    }));
    const err = await newClient().refresh('broken').catch((e: unknown) => e);
    expect(err).toBeInstanceOf(IamError);
    expect((err as IamError).oauthCode).toBe('invalid_grant');
    expect((err as IamError).status).toBe(400);
    expect((err as IamError).message).toContain('refresh token revoked');
  });

  it('非 JSON 错误体 → 兜底 oauthCode=http', async () => {
    stubFetch(routeBy({
      'openid-configuration': () => jsonResponse(DISCOVERY_FIXTURE),
      '/oauth2/v2/token': () => new Response('bad gateway', { status: 502 }),
    }));
    const err = await newClient().refresh('rt').catch((e: unknown) => e);
    expect((err as IamError).oauthCode).toBe('http');
    expect((err as IamError).status).toBe(502);
  });
});

describe('id_token claims 契约(signIDToken ↔ IDTokenClaims)', () => {
  it('完整字段面:值与类型逐一对齐(tenant_id 数值 / roles 数组 / aud 数组)', () => {
    const idToken = makeIDToken(CLAIMS_FIXTURE);
    const claims = IamClient.decodeIDToken(idToken) as unknown as IDTokenClaims;

    expect(claims.iss).toBe(ISSUER);
    expect(claims.sub).toBe('1024');
    expect(claims.aud).toEqual([CLIENT_ID]);
    expect(claims.exp).toBe(1766000000);
    expect(claims.iat).toBe(1765998200);
    expect(claims.auth_time).toBe(1765998200);
    expect(claims.nonce).toBe('n-abc123');
    expect(claims.preferred_username).toBe('alice');
    expect(claims.name).toBe('Alice Chen');
    expect(claims.nickname).toBe('小爱');
    expect(claims.email).toBe('alice@example.com');
    expect(claims.email_verified).toBe(true);
    expect(claims.tenant_id).toBe(1);
    expect(claims.roles).toEqual(['iam-admin']);
  });

  it('最小字段面:nonce/profile/email 缺省时不误造字段', () => {
    const minimal = {
      iss: ISSUER,
      sub: '7',
      aud: [CLIENT_ID],
      exp: 1766000000,
      iat: 1765998200,
      auth_time: 1765998200,
      preferred_username: 'bob',
      tenant_id: 2,
      roles: [] as string[],
    };
    const claims = IamClient.decodeIDToken(makeIDToken(minimal)) as unknown as IDTokenClaims;
    expect(claims.nonce).toBeUndefined();
    expect(claims.name).toBeUndefined();
    expect(claims.nickname).toBeUndefined();
    expect(claims.email).toBeUndefined();
    expect(claims.email_verified).toBeUndefined();
    expect(claims.tenant_id).toBe(2);
    expect(claims.roles).toEqual([]);
  });
});

describe('userinfo 契约(GetUserinfoByAccessToken scope 裁剪)', () => {
  it('Bearer 头携带 access_token,响应逐字段映射', async () => {
    const { calls } = stubFetch(routeBy({
      'openid-configuration': () => jsonResponse(DISCOVERY_FIXTURE),
      '/userinfo': () => jsonResponse(USERINFO_FULL_FIXTURE),
    }));
    const client = newClient();

    const info: UserInfo = await client.userinfo('at-1');

    const userinfoCall = calls[calls.length - 1];
    expect(userinfoCall?.url).toBe(`${ISSUER}/userinfo`);
    expect((userinfoCall?.init?.headers as Record<string, string>).Authorization).toBe('Bearer at-1');
    expect(info.sub).toBe('1024');
    expect(info.preferred_username).toBe('alice');
    expect(info.name).toBe('Alice Chen');
    expect(info.nickname).toBe('小爱');
    expect(info.email).toBe('alice@example.com');
    expect(info.email_verified).toBe(true);
  });

  it('仅 openid scope:裁剪到 sub + preferred_username', async () => {
    stubFetch(routeBy({
      'openid-configuration': () => jsonResponse(DISCOVERY_FIXTURE),
      '/userinfo': () => jsonResponse(USERINFO_MINIMAL_FIXTURE),
    }));
    const info: UserInfo = await newClient().userinfo('at-2');
    expect(info.sub).toBe('1024');
    expect(info.preferred_username).toBe('alice');
    expect(info.email).toBeUndefined();
  });

  it('令牌失效(401) → invalid_access_token', async () => {
    stubFetch(routeBy({
      'openid-configuration': () => jsonResponse(DISCOVERY_FIXTURE),
      '/userinfo': () => new Response('unauthorized', { status: 401 }),
    }));
    const err = await newClient().userinfo('expired').catch((e: unknown) => e);
    expect((err as IamError).oauthCode).toBe('invalid_access_token');
    expect((err as IamError).status).toBe(401);
  });
});

describe('signOut 契约', () => {
  it('清 pending 后跳规范登出端点(/oauth2/v2/logout)', async () => {
    stubFetch(() => jsonResponse(DISCOVERY_FIXTURE));
    const { assign } = stubWindow();
    sessionStorage.setItem(PENDING_KEY, '{"state":"s1","verifier":"v1"}');

    await newClient().signOut();

    expect(sessionStorage.getItem(PENDING_KEY)).toBeNull();
    expect(assign).toHaveBeenCalledWith(`${ISSUER}/oauth2/v2/logout`);
  });
});

describe('构造校验', () => {
  it('缺 issuer 直接抛 IamError', () => {
    expect(() => new IamClient({ issuer: '', clientId: CLIENT_ID, redirectUri: REDIRECT_URI })).toThrow(
      IamError,
    );
  });
});
