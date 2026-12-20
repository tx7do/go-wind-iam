-- 回收站（软删除）配套迁移：核心四表的业务唯一索引改为部分唯一索引，
-- 软删行（deleted_at IS NOT NULL）不再占用唯一值，同名/同码可重建。
-- 适用：已存在的旧库（全新库由 ent 自动迁移按 schema 生成，无需本脚本）。
-- 幂等：DROP IF EXISTS + CREATE。
-- 2026-12-20 软删除回收站（恢复入口见 系统管理 → 回收站）。

-- 用户：租户内 username 唯一（仅存活行）
DROP INDEX IF EXISTS idx_sys_user_tenant_username;
CREATE UNIQUE INDEX idx_sys_user_tenant_username
    ON sys_users (tenant_id, username)
    WHERE deleted_at IS NULL;

-- 用户：租户内 email 唯一（仅存活行；email 可空）
DROP INDEX IF EXISTS idx_sys_user_tenant_email;
CREATE UNIQUE INDEX idx_sys_user_tenant_email
    ON sys_users (tenant_id, email)
    WHERE deleted_at IS NULL;

-- 角色：租户内 code 唯一（仅存活行）
DROP INDEX IF EXISTS uix_sys_roles_tenant_code;
CREATE UNIQUE INDEX uix_sys_roles_tenant_code
    ON sys_roles (tenant_id, code)
    WHERE deleted_at IS NULL;

-- 租户：name 唯一（仅存活行）
DROP INDEX IF EXISTS idx_sys_tenant_name;
CREATE UNIQUE INDEX idx_sys_tenant_name
    ON sys_tenants (name)
    WHERE deleted_at IS NULL;

-- 租户：code 唯一（仅存活行）
DROP INDEX IF EXISTS idx_sys_tenant_code;
CREATE UNIQUE INDEX idx_sys_tenant_code
    ON sys_tenants (code)
    WHERE deleted_at IS NULL;
