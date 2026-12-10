-- 增量迁移：为 device_daily_activity 增加网页端 / 桌面客户端 / CLI 三端独立守护分钟数
-- 执行方式（在 diag-worker 目录下）：
--   npx wrangler d1 execute fd_diag_db --remote --file=./migrations/001_add_surface_minutes.sql
ALTER TABLE device_daily_activity ADD COLUMN web_minutes INTEGER NOT NULL DEFAULT 0;
ALTER TABLE device_daily_activity ADD COLUMN desktop_minutes INTEGER NOT NULL DEFAULT 0;
ALTER TABLE device_daily_activity ADD COLUMN cli_minutes INTEGER NOT NULL DEFAULT 0;
