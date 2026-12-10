-- 增量迁移：为 telemetry_events 引入 (install_id_hash, client_event_id) 唯一约束与重试计数
-- 背景：原逻辑采用先 SELECT 再 INSERT，非原子且无唯一索引，存在并发竞态，且丢弃“用户重试次数”信号。
--
-- 执行前请先只读评估生产库现有重复行（在 diag-worker 目录下）：
--   npx wrangler d1 execute fd_diag_db --remote --command "SELECT install_id_hash, client_event_id, COUNT(*) AS cnt, MIN(created_at_unix) AS first_ts, MAX(created_at_unix) AS last_ts FROM telemetry_events GROUP BY install_id_hash, client_event_id HAVING COUNT(*) > 1;"
--
-- 执行方式（在 diag-worker 目录下，请先完成生产库备份或确认上述只读评估结果后再执行）：
--   npx wrangler d1 execute fd_diag_db --remote --file=./migrations/002_telemetry_dedup_unique.sql

-- 1. 新增重试次数与最后一次观测时间戳列
ALTER TABLE telemetry_events ADD COLUMN repeat_count INTEGER NOT NULL DEFAULT 1;
ALTER TABLE telemetry_events ADD COLUMN last_seen_at INTEGER NOT NULL DEFAULT 0;

-- 2. 兜底空 client_event_id（避免历史遗留空值阻塞唯一索引建立）
UPDATE telemetry_events
SET client_event_id = 'legacy:' || id
WHERE client_event_id = '';

-- 3. 回填基础 last_seen_at（默认等于首次写入时间 created_at_unix）
UPDATE telemetry_events
SET last_seen_at = created_at_unix
WHERE last_seen_at = 0;

-- 4. 无损折叠历史重复行：将每组 (install_id_hash, client_event_id) 的总次数与最新时间戳回写到最早保留行 MIN(id)
UPDATE telemetry_events
SET
  repeat_count = (
    SELECT COUNT(*)
    FROM telemetry_events AS t2
    WHERE t2.install_id_hash = telemetry_events.install_id_hash
      AND t2.client_event_id = telemetry_events.client_event_id
  ),
  last_seen_at = (
    SELECT MAX(t2.created_at_unix)
    FROM telemetry_events AS t2
    WHERE t2.install_id_hash = telemetry_events.install_id_hash
      AND t2.client_event_id = telemetry_events.client_event_id
  )
WHERE id IN (
  SELECT MIN(id)
  FROM telemetry_events
  GROUP BY install_id_hash, client_event_id
  HAVING COUNT(*) > 1
);

-- 5. 删除已折叠的冗余重复行（每组仅保留 MIN(id)）
DELETE FROM telemetry_events
WHERE id NOT IN (
  SELECT MIN(id)
  FROM telemetry_events
  GROUP BY install_id_hash, client_event_id
);

-- 6. 用唯一索引替换原普通复合索引，支撑 INSERT ... ON CONFLICT DO UPDATE 原子去重
DROP INDEX IF EXISTS idx_tel_device_cid;
CREATE UNIQUE INDEX IF NOT EXISTS idx_tel_device_cid_uniq
  ON telemetry_events(install_id_hash, client_event_id);
