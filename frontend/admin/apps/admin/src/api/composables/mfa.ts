import { apiClient } from '#/api/client';

/**
 * MFA 两步验证 API（管理侧 + 挑战侧共用 BFF /admin/v1/mfa）。
 * 契约对应 backend/api/protos/admin/service/v1/i_mfa.proto；
 * 类型来自生成的 admin/service/v1（int64 均为 string）。
 */

export type MfaMethod = 'EMAIL' | 'SMS' | 'TOTP' | 'WEBAUTHN';

/** WebAuthn 凭据响应（注册时 signature 为空，attestationObject 借 authenticatorData 承载） */
export interface WebAuthnAssertion {
  authenticatorData: string;
  clientDataJson: string;
  id: string;
  signature: string;
}

export interface MfaStartEnrollResult {
  operationId: string;
  totp: {
    otpAuthUrl: string;
    qrCodeDataUri: string;
    secret: string;
  };
  expiresAt?: string;
}

export function getMfaStatus() {
  return apiClient.mfaService.GetMFAStatus({});
}

export function listMfaMethods() {
  return apiClient.mfaService.ListEnrolledMethods({});
}

export function startMfaEnroll(
  method: MfaMethod = 'TOTP',
  phone?: string,
  display?: string,
) {
  return apiClient.mfaService.StartEnrollMethod({
    display,
    method,
    phone,
  }) as Promise<{
    expiresAt?: string;
    operationId: string;
    sms?: { maskedPhone?: string; smsSent?: boolean; verificationId?: string };
    totp: { otpAuthUrl: string; qrCodeDataUri: string; secret: string };
  }>;
}

export function confirmMfaEnroll(
  operationId: string,
  method: MfaMethod,
  totpCode: string,
  sms?: { code: string; verificationId: string },
) {
  return apiClient.mfaService.ConfirmEnrollMethod({
    method,
    operationId,
    sms: sms
      ? { code: sms.code, verificationId: sms.verificationId }
      : undefined,
    totpCode,
  }) as Promise<{ credentialId: string; success: boolean }>;
}

export function disableMfa(params: {
  credentialId?: string;
  method?: MfaMethod;
  password?: string;
  totpCode?: string;
}) {
  return apiClient.mfaService.DisableMFA(params);
}

export function revokeMfaDevice(params: {
  credentialId: string;
  totpCode?: string;
}) {
  // 契约里路径参数叫 id，对外仍用语义更明确的 credentialId
  return apiClient.mfaService.RevokeMFADevice({
    id: params.credentialId,
  });
}

// ── Passkey / WebAuthn ──

/** 发起登录阶段挑战:Passkey 断言(默认)或 SMS 短信验证码发码 */
export function startMfaChallenge(
  operationId: string,
  method: MfaMethod = 'WEBAUTHN',
) {
  return apiClient.mfaService.StartMFAChallenge({
    method,
    operationId,
  }) as Promise<{
    loginOperationId?: string;
    operationId: string;
    sms?: { maskedPhone?: string; smsSent?: boolean; verificationId?: string };
    webauthn?: { optionsJson: string };
  }>;
}

/** 用断言响应完成登录校验 */
export function verifyMfaWebauthn(params: {
  assertion: WebAuthnAssertion;
  /** 登录挑战 operation_id（密码阶段） */
  operationId: string;
  /** 断言 ceremony operation_id（StartMFAChallenge 返回） */
  webauthnOperationId: string;
}) {
  return apiClient.mfaService.VerifyMFAChallenge({
    operationId: params.operationId,
    webauthn: params.assertion,
    webauthnOperationId: params.webauthnOperationId,
  }) as Promise<{
    sessionId?: string;
    sessionToken?: string;
    success: boolean;
  }>;
}

/** 发起 Passkey 注册 */
export function startEnrollWebauthn(display?: string) {
  return apiClient.mfaService.StartEnrollMethod({
    display,
    method: 'WEBAUTHN',
  }) as Promise<{ operationId: string; webauthn?: { optionsJson: string } }>;
}

/** 提交注册断言 */
export function confirmEnrollWebauthn(params: {
  assertion: WebAuthnAssertion;
  display?: string;
  operationId: string;
}) {
  return apiClient.mfaService.ConfirmEnrollMethod({
    display: params.display,
    method: 'WEBAUTHN',
    operationId: params.operationId,
    webauthn: params.assertion,
  });
}

// ── 备份码（TOTP 丢失时的兜底登录方式）──

/** 生成一批备份码；明文只在本次响应里，前端必须提示用户立即保存 */
export function generateBackupCodes(count?: number) {
  return apiClient.mfaService.GenerateBackupCodes({ count });
}

/** 查询剩余可用备份码数量 */
export function listBackupCodes() {
  return apiClient.mfaService.ListBackupCodes({}) as Promise<{
    generatedAt?: string;
    remaining: number;
  }>;
}

// ── 登录挑战侧（VerifyMFAChallenge 免鉴权白名单端点）──

export function verifyMfaChallenge(params: {
  operationId: string;
  sms?: { code: string; verificationId: string };
  totpCode?: string;
}) {
  return apiClient.mfaService.VerifyMFAChallenge(params) as Promise<{
    // 本次登录的设备会话标识（设备列表标记当前设备用）
    sessionId?: string;
    sessionToken?: string;
    success: boolean;
  }>;
}
