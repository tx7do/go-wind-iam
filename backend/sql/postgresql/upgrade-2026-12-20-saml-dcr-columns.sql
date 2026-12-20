-- 对外 SAML IdP + 动态客户端注册（RFC 7591）配套迁移：iam_applications 加两列。
-- 适用：已存在的旧库（全新库由 ent 自动迁移按 schema 生成，无需本脚本）。
-- 幂等：ADD COLUMN IF NOT EXISTS。
-- 2026-12-20（对外 SAML IdP 36ddc15 / DCR b7aa96c 批次）。

-- SAML SP 配置（JSON object 文本；spEntityId/acsUrl/nameIdFormat；
-- 本系统作为 SAML IdP 对该 SP 签发断言）
ALTER TABLE iam_applications
    ADD COLUMN IF NOT EXISTS saml_config_json text NULL;

-- Front-Channel Logout 地址（OIDC Front-Channel Logout 1.0；79abb4f 之后的 front-channel 批次）
ALTER TABLE iam_applications
    ADD COLUMN IF NOT EXISTS frontchannel_logout_uri text NULL;

-- 动态客户端注册的 registration_access_token sha256 hash；
-- 空 = 非动态注册（手工建应用不被 /oauth2/v2/register/{client_id} 管理端点操作）
ALTER TABLE iam_applications
    ADD COLUMN IF NOT EXISTS registration_token_hash text NULL;
