import type {
  GetPasswordPolicyResponse,
  PasswordPolicy,
  UpdatePasswordPolicyRequest,
} from '#/generated/api/admin/service/v1';

import { apiClient } from '#/api/client';

// ==============================
// 密码策略（authenticator.yaml 的 password_policy 段；保存后立即生效）
// ==============================

export async function fetchPasswordPolicy(): Promise<{
  editable: boolean;
  policy: PasswordPolicy;
}> {
  const resp: GetPasswordPolicyResponse =
    await apiClient.passwordPolicyService.Get({});
  return {
    editable: resp.editable !== false,
    policy: (resp.policy ?? {}) as PasswordPolicy,
  };
}

export async function updatePasswordPolicy(policy: PasswordPolicy): Promise<{
  editable: boolean;
  policy: PasswordPolicy;
}> {
  const req: UpdatePasswordPolicyRequest = { policy };
  const resp = await apiClient.passwordPolicyService.Update(req);
  return {
    editable: resp.editable !== false,
    policy: (resp.policy ?? {}) as PasswordPolicy,
  };
}
