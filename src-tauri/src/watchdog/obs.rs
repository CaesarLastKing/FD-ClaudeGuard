//! 看门狗（Claude 日志巡检）的失败可观测性小工具（AGENTS.md 第 5 节）。
//!
//! 约束：
//! - 高频周期性 tick 无事件时不写日志，只在「状态变化」（正常→异常、异常→恢复）时记录；
//! - 同一「事件+原因」60 秒内只记一条（节流）；
//! - 只记文件名/计数等非敏感标识，不记日志正文、路径中的用户名、Token、邮箱。

use serde_json::json;
use std::collections::HashMap;
use std::fmt::Display;
use std::path::Path;
use std::sync::{Mutex, OnceLock};

const MODULE: &str = "watchdog";
/// 同一事件+原因的节流窗口
pub(super) const THROTTLE_WINDOW_MS: i64 = 60_000;

/// 状态变化判定结果
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Transition {
    /// 状态未变（含首次观测即正常），不记录
    Unchanged,
    /// 正常→异常（含首次观测即异常）
    Degraded,
    /// 异常→恢复
    Recovered,
}

/// 纯函数：节流判定。`last_ms` 为同 key 上次记录时间；时钟回拨视为允许。
pub(super) fn throttle_allows(last_ms: Option<i64>, now_ms: i64, window_ms: i64) -> bool {
    match last_ms {
        None => true,
        Some(last) => now_ms < last || now_ms - last >= window_ms,
    }
}

/// 纯函数：由上一次状态（`None` 表示首次观测）与当前健康度得出状态变化
pub(super) fn transition(prev_healthy: Option<bool>, healthy: bool) -> Transition {
    match (prev_healthy, healthy) {
        (None, false) | (Some(true), false) => Transition::Degraded,
        (Some(false), true) => Transition::Recovered,
        _ => Transition::Unchanged,
    }
}

/// 纯函数：由日志分析统计得出（是否健康, 原因码），用于判定「触发/未触发」
pub(super) fn classify_analysis(
    critical: usize,
    warning: usize,
    watching_files: usize,
) -> (bool, &'static str) {
    if watching_files == 0 {
        (false, "no_log_files")
    } else if critical > 0 {
        (false, "critical_anomalies")
    } else if warning > 0 {
        (false, "warning_anomalies")
    } else {
        (true, "clean")
    }
}

/// 纯函数：IO 错误类别 → 原因码
pub(super) fn io_reason(kind: std::io::ErrorKind) -> &'static str {
    match kind {
        std::io::ErrorKind::PermissionDenied => "permission",
        std::io::ErrorKind::TimedOut => "timeout",
        _ => "io_error",
    }
}

#[derive(Default)]
struct Registry {
    last_logged: HashMap<String, i64>,
    health: HashMap<String, bool>,
}

impl Registry {
    /// 节流并登记：允许则记录本次时间并返回 true
    fn throttle(&mut self, key: &str, now_ms: i64) -> bool {
        let ok = throttle_allows(self.last_logged.get(key).copied(), now_ms, THROTTLE_WINDOW_MS);
        if ok {
            self.last_logged.insert(key.to_string(), now_ms);
            // 防止 key 无限增长（key 空间本就很小，此处仅作兜底）
            if self.last_logged.len() > 256 {
                self.last_logged.retain(|_, t| now_ms - *t < THROTTLE_WINDOW_MS);
            }
        }
        ok
    }

    /// 更新检查项健康度，返回状态变化（状态始终更新，是否落日志另由节流决定）
    fn update_health(&mut self, check: &str, healthy: bool) -> Transition {
        let prev = self.health.insert(check.to_string(), healthy);
        transition(prev, healthy)
    }
}

fn registry() -> &'static Mutex<Registry> {
    static REG: OnceLock<Mutex<Registry>> = OnceLock::new();
    REG.get_or_init(|| Mutex::new(Registry::default()))
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0) // 系统时钟早于 1970 属极端异常，退化为 0 仅影响节流精度
}

/// 路径末级名（非敏感标识；避免把含用户名的绝对路径写进日志）
pub(super) fn label(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "?".into())
}

/// 带节流的失败日志：同一 `event|reason` 60 秒内只记一条
pub(super) fn warn_throttled(event: &str, reason: &str, message: &str, target: &str) {
    let allowed = registry()
        .lock()
        .map(|mut r| r.throttle(&format!("{event}|{reason}"), now_ms()))
        .unwrap_or(true);
    if allowed {
        crate::logger::log_failure(
            MODULE,
            event,
            reason,
            None,
            message,
            Some(json!({ "target": target })),
        );
    }
}

/// IO 结果透传并留痕：NotFound（日志轮转/目录尚未创建）属常态不记，其他错误节流记录
pub(super) fn note_io<T>(event: &str, path: &Path, r: std::io::Result<T>) -> std::io::Result<T> {
    if let Err(e) = &r {
        if e.kind() != std::io::ErrorKind::NotFound {
            warn_throttled(event, io_reason(e.kind()), &e.to_string(), &label(path));
        }
    }
    r
}

/// 非 IO 错误（如重解析点拒绝）透传并留痕，`reason` 由调用方给出稳定原因码
pub(super) fn note_err<T, E: Display>(
    event: &str,
    reason: &str,
    path: &Path,
    r: Result<T, E>,
) -> Result<T, E> {
    if let Err(e) = &r {
        warn_throttled(event, reason, &e.to_string(), &label(path));
    }
    r
}

/// 状态变化日志：仅在 正常→异常 / 异常→恢复 时写入（并对同一原因 60 秒节流）
pub(super) fn report_state(check: &str, healthy: bool, reason: &str, message: &str, meta: serde_json::Value) {
    let (tr, allowed) = match registry().lock() {
        Ok(mut r) => {
            let tr = r.update_health(check, healthy);
            let key = format!("{check}|{reason}|{tr:?}");
            let allowed = tr != Transition::Unchanged && r.throttle(&key, now_ms());
            (tr, allowed)
        }
        Err(_) => (Transition::Unchanged, false), // 锁中毒时放弃留痕，不影响巡检主流程
    };
    if !allowed {
        return;
    }
    let (level, event) = match tr {
        Transition::Degraded => ("WARN", format!("{check}_degraded")),
        _ => ("INFO", format!("{check}_recovered")),
    };
    crate::logger::log_event(
        level,
        MODULE,
        &event,
        None,
        message,
        Some(json!({ "reason": reason, "detail": meta })),
    );
}

/// 日志分析结果判定：把统计映射为 健康/异常 状态并仅在变化时记录；原样透传返回值
pub(super) fn observe_analysis(
    all: Vec<super::LogEvent>,
    stats: super::LogStats,
) -> (Vec<super::LogEvent>, super::LogStats) {
    let (healthy, reason) = classify_analysis(
        stats.critical_count,
        stats.warning_count,
        stats.watching_files.len(),
    );
    report_state(
        "log_analysis",
        healthy,
        reason,
        &format!("日志巡检判定 reason={reason}"),
        json!({
            "critical": stats.critical_count,
            "warning": stats.warning_count,
            "files": stats.watching_files.len(),
            "events": all.len(),
        }),
    );
    (all, stats)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn throttle_allows_first_then_blocks_within_window() {
        assert!(throttle_allows(None, 1_000, 60_000));
        assert!(!throttle_allows(Some(1_000), 30_000, 60_000));
        assert!(throttle_allows(Some(1_000), 61_000, 60_000));
        // 时钟回拨视为允许，避免永久静默
        assert!(throttle_allows(Some(100_000), 5_000, 60_000));
    }

    #[test]
    fn transition_only_fires_on_change() {
        assert_eq!(transition(None, true), Transition::Unchanged);
        assert_eq!(transition(None, false), Transition::Degraded);
        assert_eq!(transition(Some(true), false), Transition::Degraded);
        assert_eq!(transition(Some(false), false), Transition::Unchanged);
        assert_eq!(transition(Some(false), true), Transition::Recovered);
        assert_eq!(transition(Some(true), true), Transition::Unchanged);
    }

    #[test]
    fn registry_throttles_per_key_and_tracks_health() {
        let mut r = Registry::default();
        assert!(r.throttle("a|x", 0));
        assert!(!r.throttle("a|x", 59_999));
        assert!(r.throttle("a|y", 1)); // 不同原因互不影响
        assert!(r.throttle("a|x", 60_000));
        assert_eq!(r.update_health("c", true), Transition::Unchanged);
        assert_eq!(r.update_health("c", false), Transition::Degraded);
        assert_eq!(r.update_health("c", false), Transition::Unchanged);
        assert_eq!(r.update_health("c", true), Transition::Recovered);
    }

    #[test]
    fn classify_analysis_priority() {
        assert_eq!(classify_analysis(0, 0, 0), (false, "no_log_files"));
        assert_eq!(classify_analysis(2, 5, 3), (false, "critical_anomalies"));
        assert_eq!(classify_analysis(0, 5, 3), (false, "warning_anomalies"));
        assert_eq!(classify_analysis(0, 0, 3), (true, "clean"));
    }

    #[test]
    fn io_reason_maps_kinds() {
        assert_eq!(io_reason(std::io::ErrorKind::PermissionDenied), "permission");
        assert_eq!(io_reason(std::io::ErrorKind::TimedOut), "timeout");
        assert_eq!(io_reason(std::io::ErrorKind::Other), "io_error");
    }

    #[test]
    fn note_io_passes_through_result_unchanged() {
        let nf: std::io::Result<u8> = Err(std::io::Error::from(std::io::ErrorKind::NotFound));
        assert!(note_io("t", Path::new("a/b.log"), nf).is_err());
        assert_eq!(note_io("t", Path::new("a/b.log"), Ok(7u8)).unwrap(), 7);
    }
}
