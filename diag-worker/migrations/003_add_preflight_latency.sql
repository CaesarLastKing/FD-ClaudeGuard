-- 增量迁移：为 device_daily_activity 增加当日 preflight 耗时 p50 / p95（毫秒）观测列
-- 执行方式（在 diag-worker 目录下）：
--   npx wrangler d1 execute fd_diag_db --remote --file=./migrations/003_add_preflight_latency.sql
ALTER TABLE device_daily_activity ADD COLUMN preflight_p50_ms INTEGER NOT NULL DEFAULT 0;
ALTER TABLE device_daily_activity ADD COLUMN preflight_p95_ms INTEGER NOT NULL DEFAULT 0;
