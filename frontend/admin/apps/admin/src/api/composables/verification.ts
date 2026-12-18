/**
 * 自助注册与找回闭环（P12）API 封装
 *
 * - 注册：sendRegisterCode → registerByCode
 * - 找回密码：sendPasswordResetCode → resetPasswordByCode
 * - 邮箱换绑：sendEmailBindCode → confirmEmailBind（需登录）
 */
import { apiClient } from '#/api/client';

/** 发送注册验证码 */
export async function sendRegisterCode(email: string, tenantCode?: string) {
  return apiClient.authenticationService.SendRegisterCode({
    email,
    tenantCode: tenantCode ?? '',
  });
}

/** 凭验证码自助注册 */
export async function registerByCode(params: {
  code: string;
  email: string;
  password: string;
  tenantCode?: string;
  username?: string;
}) {
  return apiClient.authenticationService.RegisterByCode({
    code: params.code,
    email: params.email,
    password: params.password,
    tenantCode: params.tenantCode ?? '',
    username: params.username ?? '',
  });
}

/** 发送找回密码验证码 */
export async function sendPasswordResetCode(email: string) {
  return apiClient.authenticationService.SendPasswordResetCode({ email });
}

/** 凭验证码重置密码 */
export async function resetPasswordByCode(params: {
  code: string;
  email: string;
  newPassword: string;
}) {
  return apiClient.authenticationService.ResetPasswordByCode({
    code: params.code,
    email: params.email,
    newPassword: params.newPassword,
  });
}

/** 发送邮箱换绑验证码（需登录） */
export async function sendEmailBindCode(email: string) {
  return apiClient.authenticationService.SendEmailBindCode({ email });
}

/** 确认邮箱换绑（需登录） */
export async function confirmEmailBind(email: string, code: string) {
  return apiClient.authenticationService.ConfirmEmailBind({ code, email });
}
