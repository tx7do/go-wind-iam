-- 首登强制改密:sys_users 加 must_change_password 标志列
ALTER TABLE "sys_users" ADD COLUMN IF NOT EXISTS "must_change_password" BOOLEAN NOT NULL DEFAULT false;
