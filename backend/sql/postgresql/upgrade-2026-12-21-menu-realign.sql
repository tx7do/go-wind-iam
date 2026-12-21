-- 菜单种子对齐（sys_menus 与前端路由 modules 对齐）
--
-- 背景：DefaultMenus 种子落后于前端路由树（缺 应用管理/通知管理/开发者/个人中心 四域，
-- System 域残留已迁走的 API/字典/文件/任务/语言，日志域 authority 缺租户管理员等）。
-- 种子行在本文件删除后，由 core 启动时的 syncDefaultMenus 按新种子补种：
--   - 同 ID 重建（6/11/50-55/66/68）：仅修正 component/path/icon/authority/order；
--   - 新 ID 插入（7,8,33-37,43,72-80,85-89,90,91,95-99）；
--   - 权限绑定由启动时的 syncSystemPermissionBindings 自动收敛，孤儿关联一并清理。
--
-- 执行顺序：先跑本脚本，再重启 core（先重启不跑脚本也能跑，只是旧行残留；
--   只跑脚本不重启则被删行缺失，需重启补种）。

-- 1) 收件箱组件路径已迁移（message/index.vue → app/internal_message/inbox/index.vue）
DELETE FROM "sys_menus" WHERE "id" = 6;

-- 2) 租户列表路由对齐前端（members → tenants，图标 users → list）
DELETE FROM "sys_menus" WHERE "id" = 11;

-- 3) 日志域 authority 对齐前端（补租户管理员可见）
DELETE FROM "sys_menus" WHERE "id" IN (50, 51, 52, 53, 54, 55);

-- 4) System 域：API/字典/文件/任务/语言 已迁出（迁至开发者域，文件无前端视图），
--    登录策略排序 6→2，SCIM 目录排序 8→4
DELETE FROM "sys_menus" WHERE "id" IN (62, 63, 64, 65, 66, 67, 68);

-- 5) 清理指向已消失菜单（62-65、67，不会被补种）的权限关联
DELETE FROM "sys_permission_menus" WHERE "menu_id" IN (62, 63, 64, 65, 67);
