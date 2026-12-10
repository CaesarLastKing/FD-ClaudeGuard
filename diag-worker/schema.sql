-- FD Claude Guard 脱敏诊断日志与排障单号 D1 表结构
-- 隐私红线：仅接收客户端二次强脱敏后的结构体，服务端额外限制单条体积；全部业务表长期留存（定时任务仅清理过期限流桶）

CREATE TABLE IF NOT EXISTS feedback_reports (
  ticket_id TEXT PRIMARY KEY,
  install_id_hash TEXT NOT NULL,
  app_version TEXT NOT NULL,
  payload_json TEXT NOT NULL,
  bytes_size INTEGER NOT NULL,
  client_country TEXT,
  created_at_unix INTEGER NOT NULL,
  created_at_iso TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_feedback_created ON feedback_reports(created_at_unix DESC);

CREATE TABLE IF NOT EXISTS telemetry_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  client_event_id TEXT NOT NULL,
  install_id_hash TEXT NOT NULL,
  app_version TEXT NOT NULL,
  category TEXT NOT NULL,
  event_type TEXT NOT NULL,
  level TEXT NOT NULL,
  tag TEXT,
  signature TEXT,
  event_json TEXT NOT NULL,
  created_at_unix INTEGER NOT NULL,
  repeat_count INTEGER NOT NULL DEFAULT 1,
  last_seen_at INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_tel_created ON telemetry_events(created_at_unix DESC);
CREATE INDEX IF NOT EXISTS idx_tel_type ON telemetry_events(event_type, created_at_unix DESC);
CREATE UNIQUE INDEX IF NOT EXISTS idx_tel_device_cid_uniq ON telemetry_events(install_id_hash, client_event_id);

-- 单 IP 简易滑动窗口限流表（防恶意刷库）
CREATE TABLE IF NOT EXISTS rate_limits (
  bucket_key TEXT PRIMARY KEY,
  hits INTEGER NOT NULL,
  expires_at_unix INTEGER NOT NULL
);

-- AI 工具箱「功能祈愿池」需求统计表（长期留存，记录设备标识、来源 IP 与提交内容）
CREATE TABLE IF NOT EXISTS wishlist_submissions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  install_id_hash TEXT NOT NULL,
  device_info TEXT,
  client_ip TEXT NOT NULL,
  client_country TEXT,
  app_version TEXT NOT NULL,
  selected_items_json TEXT NOT NULL,
  custom_wishes_json TEXT NOT NULL,
  created_at_unix INTEGER NOT NULL,
  created_at_iso TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_wishlist_created ON wishlist_submissions(created_at_unix DESC);
CREATE INDEX IF NOT EXISTS idx_wishlist_device ON wishlist_submissions(install_id_hash);

-- 匿名设备总装机档案（永久留存，不落盘明文 IP，仅保留脱敏网段与国家码）
CREATE TABLE IF NOT EXISTS device_installs (
  install_id_hash TEXT PRIMARY KEY,
  first_seen_unix INTEGER NOT NULL,
  first_seen_iso TEXT NOT NULL,
  last_seen_unix INTEGER NOT NULL,
  last_seen_iso TEXT NOT NULL,
  first_version TEXT NOT NULL,
  last_version TEXT NOT NULL,
  os_arch TEXT NOT NULL,
  ip_masked TEXT,
  client_country TEXT,
  last_event TEXT NOT NULL,
  total_heartbeats INTEGER NOT NULL DEFAULT 1
);

CREATE INDEX IF NOT EXISTS idx_installs_last_seen ON device_installs(last_seen_unix DESC);
CREATE INDEX IF NOT EXISTS idx_installs_version ON device_installs(last_version);

-- 匿名设备日活与双维度活跃时长（长期留存，按设备+UTC日期单行 UPSERT，极省写入）
CREATE TABLE IF NOT EXISTS device_daily_activity (
  install_id_hash TEXT NOT NULL,
  day_utc TEXT NOT NULL,
  app_version TEXT NOT NULL,
  os_arch TEXT NOT NULL,
  ip_masked TEXT,
  client_country TEXT,
  guard_minutes INTEGER NOT NULL DEFAULT 0,
  claude_minutes INTEGER NOT NULL DEFAULT 0,
  web_minutes INTEGER NOT NULL DEFAULT 0,
  desktop_minutes INTEGER NOT NULL DEFAULT 0,
  cli_minutes INTEGER NOT NULL DEFAULT 0,
  preflight_p50_ms INTEGER NOT NULL DEFAULT 0,
  preflight_p95_ms INTEGER NOT NULL DEFAULT 0,
  heartbeat_count INTEGER NOT NULL DEFAULT 1,
  first_seen_unix INTEGER NOT NULL,
  last_seen_unix INTEGER NOT NULL,
  last_event TEXT NOT NULL,
  PRIMARY KEY (install_id_hash, day_utc)
);

CREATE INDEX IF NOT EXISTS idx_daily_day ON device_daily_activity(day_utc DESC);
CREATE INDEX IF NOT EXISTS idx_daily_last_seen ON device_daily_activity(last_seen_unix DESC);
