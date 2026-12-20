import type { WebAuthnAssertion } from '#/api/composables/mfa';

/**
 * WebAuthn 浏览器侧工具。
 *
 * 协议里所有二进制字段都是 base64url 无填充，而 navigator.credentials 只认
 * ArrayBuffer，因此进出都要转换。放在一处集中处理，避免各调用点重复写错。
 */

/** base64url 无填充编码 */
function toB64u(buf: ArrayBuffer | Uint8Array): string {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  let s = '';
  for (const b of bytes) {
    s += String.fromCodePoint(b);
  }
  return btoa(s).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
}

/** base64url 无填充解码 */
function fromB64u(s: string): Uint8Array {
  const b64 = s.replaceAll('-', '+').replaceAll('_', '/');
  const padded = b64 + '='.repeat((4 - (b64.length % 4)) % 4);
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.codePointAt(i) ?? 0;
  }
  return out;
}

/** 当前环境是否支持 Passkey */
export function isWebAuthnSupported(): boolean {
  return typeof window !== 'undefined' && !!window.PublicKeyCredential;
}

/**
 * 跑一次注册 ceremony，返回可直接提交给后端的断言。
 * optionsJson 是后端下发的 PublicKeyCredentialCreationOptions 原文。
 */
export async function createCredential(
  optionsJson: string,
): Promise<WebAuthnAssertion> {
  const options = JSON.parse(optionsJson);
  const pk: PublicKeyCredentialCreationOptions = options.publicKey;

  pk.challenge = fromB64u(pk.challenge as unknown as string) as BufferSource;
  pk.user.id = fromB64u(pk.user.id as unknown as string) as BufferSource;
  for (const c of pk.excludeCredentials ?? []) {
    c.id = fromB64u(c.id as unknown as string) as BufferSource;
  }

  const cred = (await navigator.credentials.create({
    publicKey: pk,
  })) as null | PublicKeyCredential;
  if (!cred) {
    throw new Error('Passkey 注册被取消');
  }

  const res = cred.response as AuthenticatorAttestationResponse;
  return {
    // 注册响应的 attestationObject 借 authenticatorData 字段承载（见后端注释）
    authenticatorData: toB64u(res.attestationObject),
    clientDataJson: toB64u(res.clientDataJSON),
    id: toB64u(cred.rawId),
    signature: '',
  };
}

/** 跑一次 discoverable 断言 ceremony（Passkey 优先登录用）：
 * 返回浏览器完整 PublicKeyCredential 序列化 JSON（含 rawId/type/response.userHandle），
 * 服务端 protocol.ParseCredentialRequestResponseBody 直接解析。 */
export async function getDiscoverableAssertionRaw(
  optionsJson: string,
): Promise<string> {
  const options = JSON.parse(optionsJson);
  const pk: PublicKeyCredentialRequestOptions = options.publicKey;

  pk.challenge = fromB64u(pk.challenge as unknown as string) as BufferSource;
  // allowCredentials 为空 = discoverable（authenticator 弹选择器）
  pk.userVerification = 'preferred';

  const cred = (await navigator.credentials.get({
    publicKey: pk,
    mediation: 'optional',
  })) as null | PublicKeyCredential;
  if (!cred) {
    throw new Error('Passkey 验证被取消');
  }

  // PublicKeyCredential.toJSON 在 TS DOM lib 与浏览器均可用（Chrome 86+），
  // 类型声明缺失故走 as any。
  return JSON.stringify((cred as any).toJSON ? (cred as any).toJSON() : cred);
}

/** 跑一次断言 ceremony（登录用）。 */
export async function getAssertion(
  optionsJson: string,
): Promise<WebAuthnAssertion> {
  const options = JSON.parse(optionsJson);
  const pk: PublicKeyCredentialRequestOptions = options.publicKey;

  pk.challenge = fromB64u(pk.challenge as unknown as string) as BufferSource;
  for (const c of pk.allowCredentials ?? []) {
    c.id = fromB64u(c.id as unknown as string) as BufferSource;
  }

  const cred = (await navigator.credentials.get({
    publicKey: pk,
  })) as null | PublicKeyCredential;
  if (!cred) {
    throw new Error('Passkey 验证被取消');
  }

  const res = cred.response as AuthenticatorAssertionResponse;
  const assertion: WebAuthnAssertion = {
    authenticatorData: toB64u(res.authenticatorData),
    clientDataJson: toB64u(res.clientDataJSON),
    id: toB64u(cred.rawId),
    signature: toB64u(res.signature),
  };
  return assertion;
}
