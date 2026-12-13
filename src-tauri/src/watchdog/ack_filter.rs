//! M-02：日志异常未读高危判定与自动已读过滤唯一真源（与 `watchdog` 的 `critical_count` / `warning_count` 100% 同源）。

use super::LogEvent;

/// 判定单条日志事件是否属于未读高危异常（`level == "fail"`）
pub fn is_critical_unread_log_event(ev: &LogEvent) -> bool {
    ev.anomaly && !ev.acked && ev.level == "fail"
}

/// 判定单条日志事件是否属于未读普通风险提醒（`level == "warn"`）
pub fn is_warning_unread_log_event(ev: &LogEvent) -> bool {
    ev.anomaly && !ev.acked && ev.level == "warn"
}

/// M-02：收集待标为已读的日志事件 ID 及折叠子 ID；当 `exclude_critical == true` 时严格跳过未读高危异常
pub fn collect_ack_target_log_ids(events: &[LogEvent], exclude_critical: bool) -> Vec<String> {
    let mut all_ids = Vec::new();
    for ev in events {
        if ev.anomaly && !ev.acked && (!exclude_critical || !is_critical_unread_log_event(ev)) {
            all_ids.push(ev.id.clone());
            for cid in &ev.collapsed_ids {
                if !cid.is_empty() {
                    all_ids.push(cid.clone());
                }
            }
        }
    }
    all_ids
}

#[cfg(test)]
#[path = "ack_filter_tests.rs"]
mod ack_filter_tests;
