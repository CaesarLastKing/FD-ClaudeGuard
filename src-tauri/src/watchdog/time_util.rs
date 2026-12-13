//! 日志时间戳与字节数格式化的纯函数（自 mod.rs 迁出以降低其体积基线，行为不变）。

pub(super) fn format_bytes_short(bytes: u64) -> String {
    if bytes >= 1024 * 1024 {
        format!("{:.2} MB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

pub(super) fn parse_naive_secs(ts: &str) -> Option<i64> {
    chrono::NaiveDateTime::parse_from_str(ts, "%Y-%m-%d %H:%M:%S")
        .ok()
        .map(|dt| dt.and_utc().timestamp())
}

/// 将统一本地格式 `"%Y-%m-%d %H:%M:%S"`（或 RFC3339）解析为真实 UTC epoch 毫秒，与 `Utc::now()` 同坐标系零时区漂移
pub(super) fn parse_log_ts_epoch_ms(ts: &str) -> Option<i64> {
    if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(ts.trim()) {
        return Some(dt.timestamp_millis());
    }
    let naive = chrono::NaiveDateTime::parse_from_str(ts.trim(), "%Y-%m-%d %H:%M:%S").ok()?; // 时间戳格式不匹配即无法比较，调用方按「未知」处理
    use chrono::TimeZone;
    chrono::Local
        .from_local_datetime(&naive)
        .earliest()
        .or_else(|| chrono::Local.from_local_datetime(&naive).latest())
        .map(|dt| dt.timestamp_millis())
}

