//! 回滚/恢复模块的失败可观测性小工具（AGENTS.md 第 5 节）。
//!
//! 所有函数只做「留痕」，不改变调用方的控制流与返回值语义；
//! 日志经 `logger` 统一脱敏，meta 只带键名/文件名等非敏感标识。

use std::fmt::Display;
use std::time::Instant;

const MODULE: &str = "rollback";

/// 由错误文本推断稳定的原因码（纯函数，便于单测）
pub(super) fn classify_reason(msg: &str) -> &'static str {
    let lower = msg.to_ascii_lowercase();
    if lower.contains("access is denied")
        || lower.contains("permission denied")
        || lower.contains("os error 5)")
        || msg.contains("拒绝访问")
        || msg.contains("管理员")
    {
        "permission"
    } else if lower.contains("timed out") || lower.contains("timeout") || msg.contains("超时") {
        "timeout"
    } else if lower.contains("parse")
        || lower.contains("expected")
        || msg.contains("解析")
        || msg.contains("反序列化")
        || msg.contains("序列化")
    {
        "parse_error"
    } else {
        "io_error"
    }
}

/// 取路径的末级文件名作为非敏感标识（避免把含用户名的绝对路径写入 meta）
pub(super) fn file_label(path: &std::path::Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "?".into())
}

/// `let _ = X;` 的留痕替代：失败时记录 `event` + 原因码 + `target`，成功时无任何副作用
pub(super) fn swallow<T, E: Display>(event: &str, target: &str, r: Result<T, E>) {
    if let Err(e) = r {
        fail(event, target, &e.to_string());
    }
}

/// 失败即记录并原样透传 `Result`（调用方后续的 `.ok()` / `if let Ok` 语义不变）
pub(super) fn tap<T, E: Display>(event: &str, target: &str, r: Result<T, E>) -> Result<T, E> {
    if let Err(e) = &r {
        fail(event, target, &e.to_string());
    }
    r
}

/// 同 `tap`，但 `io::Error` 为 NotFound（文件/注册表键不存在）时视为正常不记录
pub(super) fn tap_io<T>(event: &str, target: &str, r: std::io::Result<T>) -> std::io::Result<T> {
    if let Err(e) = &r {
        if e.kind() != std::io::ErrorKind::NotFound {
            fail(event, target, &e.to_string());
        }
    }
    r
}

/// `fs::read_to_string(..).ok()` 的留痕替代：文件不存在属正常（返回 None 且不记），其他 IO 错误记录后返回 None
pub(super) fn read_opt(
    event: &str,
    target: &str,
    r: std::io::Result<String>,
) -> Option<String> {
    match r {
        Ok(s) => Some(s),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => {
            fail(event, target, &e.to_string());
            None
        }
    }
}

/// 写入一条带原因码的失败日志
pub(super) fn fail(event: &str, target: &str, msg: &str) {
    crate::logger::log_failure(
        MODULE,
        event,
        classify_reason(msg),
        None,
        msg,
        Some(serde_json::json!({ "target": target })),
    );
}

/// 回滚入口开始：记一条 INFO 并返回起始时刻
pub(super) fn begin(op: &str, target: &str) -> Instant {
    crate::logger::log_event(
        "INFO",
        MODULE,
        &format!("{op}_start"),
        None,
        format!("{op} 开始 target={target}"),
        Some(serde_json::json!({ "target": target })),
    );
    Instant::now()
}

/// 回滚入口结束：记录耗时与成功/失败项计数（失败数 > 0 记 WARN）
pub(super) fn end(op: &str, t0: Instant, ok_count: usize, fail_count: usize, target: &str) {
    let ms = t0.elapsed().as_millis() as u64;
    crate::logger::log_event(
        if fail_count > 0 { "WARN" } else { "INFO" },
        MODULE,
        &format!("{op}_end"),
        Some(ms),
        format!("{op} 结束 ok={ok_count} failed={fail_count}"),
        Some(serde_json::json!({
            "target": target, "okCount": ok_count, "failedCount": fail_count
        })),
    );
}

/// 一键网络急救：逐步骤留痕（失败步骤 WARN，成功步骤 INFO）并追加到结果集
pub(super) fn rescue_step(steps: &mut Vec<super::RescueStepResult>, s: super::RescueStepResult) {
    crate::logger::log_event(
        if s.ok { "INFO" } else { "WARN" },
        MODULE,
        if s.ok { "rescue_step_ok" } else { "rescue_step_failed" },
        None,
        format!("急救步骤「{}」ok={} {}", s.step, s.ok, s.detail),
        Some(serde_json::json!({ "step": s.step, "ok": s.ok })),
    );
    steps.push(s);
}

/// 网络急救结束汇总（含耗时、失败步骤计数）
pub(super) fn rescue_end(t0: Instant, steps: &[super::RescueStepResult], direct_ok: bool, elevated: bool) {
    let failed = steps.iter().filter(|s| !s.ok).count();
    let ms = t0.elapsed().as_millis() as u64;
    crate::logger::log_event(
        if failed == 0 { "INFO" } else { "WARN" },
        MODULE,
        "network_rescue",
        Some(ms),
        format!("网络急救 ok={} direct={direct_ok} elevated={elevated}", failed == 0),
        Some(serde_json::json!({
            "ok": failed == 0, "directOk": direct_ok, "isElevated": elevated,
            "okCount": steps.len() - failed, "failedCount": failed
        })),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_reason_maps_common_failures() {
        assert_eq!(classify_reason("Access is denied. (os error 5)"), "permission");
        assert_eq!(classify_reason("拒绝访问"), "permission");
        assert_eq!(classify_reason("operation timed out"), "timeout");
        assert_eq!(classify_reason("expected value at line 1"), "parse_error");
        assert_eq!(classify_reason("disk full"), "io_error");
    }

    #[test]
    fn read_opt_ignores_not_found_and_keeps_ok() {
        let nf = std::io::Error::from(std::io::ErrorKind::NotFound);
        assert_eq!(read_opt("e", "t", Err(nf)), None);
        assert_eq!(read_opt("e", "t", Ok("x".into())), Some("x".into()));
    }

    #[test]
    fn tap_passes_result_through() {
        let r: Result<u8, String> = Err("boom".into());
        assert_eq!(tap("e", "t", r), Err("boom".to_string()));
        let ok: Result<u8, String> = Ok(3);
        assert_eq!(tap("e", "t", ok), Ok(3));
    }

    #[test]
    fn file_label_strips_directories() {
        assert_eq!(file_label(std::path::Path::new("a/b/verge.yaml")), "verge.yaml");
    }
}
