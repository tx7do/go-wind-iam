-- Scoped 管理 API 令牌表（at_ 前缀 Bearer；scope→权限码映射）
CREATE TABLE IF NOT EXISTS "sys_api_tokens" (
  "id"              BIGSERIAL PRIMARY KEY,
  "created_at"      TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updated_at"      TIMESTAMPTZ,
  "deleted_at"      TIMESTAMPTZ,
  "remark"          TEXT,
  "tenant_id"       BIGINT NOT NULL DEFAULT 0,
  "name"            VARCHAR(128) NOT NULL,
  "token_hash"      VARCHAR(128) NOT NULL,
  "token_prefix"    VARCHAR(16)  NOT NULL,
  "scopes"          JSONB        NOT NULL DEFAULT '[]',
  "status"          VARCHAR(16)  NOT NULL DEFAULT 'ENABLED',
  "expires_at"      TIMESTAMPTZ,
  "last_used_at"    TIMESTAMPTZ
);
CREATE UNIQUE INDEX IF NOT EXISTS "idx_sys_api_token_hash" ON "sys_api_tokens" ("token_hash");
CREATE INDEX IF NOT EXISTS "idx_sys_api_token_tenant_name" ON "sys_api_tokens" ("tenant_id", "name");
