import { apiClient } from '#/api/client';

/**
 * MFA 两步验证 API（管理侧 + 挑战侧共用 BFF /admin/v1/mfa）。
 * 契约对应 backend/api/protos/admin/service/v1/i_mfa.proto；
 * 类型来自生成的 admin/service/v1（int64 均为 string）。
 */

export type MfaMethod = 'EMAIL' | 'SMS' | 'TOTP' | 'WEBAUTHN';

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

export function startMfaEnroll(method: MfaMethod = 'TOTP') {
  return apiClient.mfaService.StartEnrollMethod({ method }) as Promise<{
    expiresAt?: string;
    operationId: string;
    totp: { otpAuthUrl: string; qrCodeDataUri: string; secret: string };
  }>;
}

export function confirmMfaEnroll(
  operationId: string,
  method: MfaMethod,
  totpCode: string,
) {
  return apiClient.mfaService.ConfirmEnrollMethod({
    operationId,
    method,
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
  return apiClient.mfaService.RevokeMFADevice(params);
}

// ── 登录挑战侧（VerifyMFAChallenge 免鉴权白名单端点）──

export function verifyMfaChallenge(params: {
  operationId: string;
  totpCode: string;
}) {
  return apiClient.mfaService.VerifyMFAChallenge(params) as Promise<{
    // 本次登录的设备会话标识（设备列表标记当前设备用）
    sessionId?: string;
    sessionToken?: string;
    success: boolean;
  }>;
}
