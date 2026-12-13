//! preflight 修复/探测流程的失败可观测性小工具（AGENTS.md 第 5 节）。
//!
//! 约束：只做「留痕」，不改变调用方控制流与返回值语义；同一 `event|reason` 60 秒内至多落盘一条
//! （窗口内被抑制的次数在下一条的 meta.suppressed 带出）。meta 只放非敏感标识（item_id / 步骤名 / 布尔状态 / 耗时），
//! 禁止放 Token、邮箱、订阅 URL、含用户名的绝对路径。

use std::collections::HashMap;
use std::fmt::Display;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

const MODULE: &str = "preflight";
const THROTTLE_WINDOW: Duration = Duration::from_secs(60);
/// 键空间上限（event+reason 组合有限；超限整体清空防无界增长）
const MAX_KEYS: usize = 128;

type ThrottleMap = HashMap<String, (Instant, u32)>;

fn throttle_map() -> &'static Mutex<ThrottleMap> {
    static MAP: OnceLock<Mutex<ThrottleMap>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(HashMap::new()))
}

/// 纯函数核心：`Some(已抑制次数)` 表示本次应落盘；`None` 表示静默并累加抑制计数
pub(super) fn throttle_check(
    map: &mut ThrottleMap,
    key: &str,
    now: Instant,
    window: Duration,
) -> Option<u32> {
    if let Some((last, suppressed)) = map.get_mut(key) {
        if now.saturating_duration_since(*last) < window {
            *suppressed = suppressed.saturating_add(1);
            return None;
        }
        let prev = *suppressed;
        *last = now;
        *suppressed = 0;
        return Some(prev);
    }
    if map.len() >= MAX_KEYS {
        map.clear();
    }
    map.insert(key.to_string(), (now, 0));
    Some(0)
}

fn acquire(key: &str) -> Option<u32> {
    // 锁中毒时放行（宁可多记也不丢失败证据）
    match throttle_map().lock() {
        Ok(mut g) => throttle_check(&mut g, key, Instant::now(), THROTTLE_WINDOW),
        Err(_) => Some(0),
    }
}

/// 由错误文本推断稳定原因码（纯函数）
pub(super) fn classify_reason(msg: &str) -> &'static str {
    let lower = msg.to_ascii_lowercase();
    if lower.contains("access is denied")
        || lower.contains("permission denied")
        || lower.contains("os error 5)")
        || msg.contains("拒绝访问")
        || msg.contains("管理员")
    {
        "permission"
    } else if lower.contains("timed out") || lower.contains("deadline has elapsed") || lower.contains("timeout") || msg.contains("超时") {
        "timeout"
    } else if lower.contains("parse") || lower.contains("expected") || msg.contains("解析") {
        "parse_error"
    } else {
        "io_error"
    }
}

/// 节流版失败日志（带显式 reason / 耗时 / meta）
pub(super) fn fail(event: &str, reason: &str, ms: Option<u64>, msg: impl AsRef<str>, meta: Option<Value>) {
    let Some(suppressed) = acquire(&format!("{event}|{reason}")) else {
        return;
    };
    let meta = match (meta, suppressed) {
        (m, 0) => m,
        (Some(Value::Object(mut o)), n) => {
            o.insert("suppressed".into(), json!(n));
            Some(Value::Object(o))
        }
        (_, n) => Some(json!({ "suppressed": n })),
    };
    crate::logger::log_failure(MODULE, event, reason, ms, msg, meta);
}

/// 节流版吞错日志，原因码由错误文本推断
pub(super) fn swallow_err(event: &str, err: &dyn Display) {
    let msg = err.to_string();
    fail(event, classify_reason(&msg), None, msg, None);
}

/// `let _ = <Result>;` 的留痕替代：失败时记录，成功无副作用
pub(super) fn swallow<T, E: Display>(event: &str, r: Result<T, E>) {
    if let Err(e) = r {
        swallow_err(event, &e);
    }
}

/// `Result` 的 `.ok()` / `.unwrap_or_default()` 留痕版（保持原语义，仅在 Err 时多写一条）
pub(super) trait LogErr<T> {
    fn log_ok(self, event: &str) -> Option<T>;
    fn log_default(self, event: &str) -> T
    where
        T: Default;
}

impl<T, E: Display> LogErr<T> for Result<T, E> {
    fn log_ok(self, event: &str) -> Option<T> {
        match self {
            Ok(v) => Some(v),
            Err(e) => {
                swallow_err(event, &e);
                None
            }
        }
    }
    fn log_default(self, event: &str) -> T
    where
        T: Default,
    {
        self.log_ok(event).unwrap_or_default()
    }
}

/// 非 UTF-8/NotFound 之外的文件读取失败留痕：NotFound 属正常（返回 None 且不记）
pub(super) fn read_opt(event: &str, r: std::io::Result<String>) -> Option<String> {
    match r {
        Ok(s) => Some(s),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => {
            swallow_err(event, &e);
            None
        }
    }
}

/// 修复入口开始：记录 item_id 与修复前快照（Clash 管道是否在线）
pub(super) async fn fix_begin(item_id: &str) {
    let clash_online = crate::mihomo::discover_endpoint().await.is_some();
    crate::logger::log_event(
        "INFO",
        MODULE,
        "fix_item_begin",
        None,
        format!("单项修复开始 item={item_id} clash_online={clash_online}"),
        Some(json!({ "itemId": item_id, "clashOnline": clash_online })),
    );
}

/// 修复入口 `Err` 早退（`?`）留痕：原样透传 `Result`，仅在失败时记录 item_id 与耗时
pub(super) fn fix_end_err<T>(item_id: &str, started: Instant, r: Result<T, String>) -> Result<T, String> {
    if let Err(e) = &r {
        // 用户点击触发、频率天然低，且不同 item 的失败不能互相抑制，故不节流
        crate::logger::log_failure(MODULE, "fix_item_error", classify_reason(e), Some(started.elapsed().as_millis() as u64), format!("单项修复失败 item={item_id}: {e}"), Some(json!({ "itemId": item_id })));
    }
    r
}

/// 修复入口里 `spawn_blocking(..).await.map_err(..)` 的早退留痕：失败即记录后原样透传
pub(super) trait FixErr<T> {
    fn log_fix_err(self, item_id: &str, started: Instant) -> Result<T, String>;
}

impl<T> FixErr<T> for Result<T, String> {
    fn log_fix_err(self, item_id: &str, started: Instant) -> Result<T, String> {
        fix_end_err(item_id, started, self)
    }
}

/// 双层 `Result`（调度异常 + 业务错误）展平并留痕，等价于原来的 `??`
pub(super) trait FlatFixErr<T> {
    fn flat_log(self, item_id: &str, started: Instant) -> Result<T, String>;
}

impl<T> FlatFixErr<T> for Result<Result<T, String>, String> {
    fn flat_log(self, item_id: &str, started: Instant) -> Result<T, String> {
        fix_end_err(item_id, started, self.and_then(|r| r))
    }
}

/// 修复过程中的单步动作结果（不节流：修复由用户点击触发，频率天然低）
pub(super) fn fix_step(item_id: &str, step: &str, ok: bool, ms: Option<u64>, note: &str) {
    crate::logger::log_event(
        if ok { "INFO" } else { "WARN" },
        MODULE,
        "fix_step",
        ms,
        format!("修复步骤 item={item_id} step={step} ok={ok} {note}"),
        Some(json!({ "itemId": item_id, "step": step, "ok": ok })),
    );
}

/// 轮询/等待超时：必须带等待时长与最后一次状态
pub(super) fn wait_timeout(event: &str, waited_ms: u64, last_state: &str) {
    fail(
        event,
        "timeout",
        Some(waited_ms),
        format!("等待超时 waited_ms={waited_ms} last_state={last_state}"),
        Some(json!({ "waitedMs": waited_ms, "lastState": last_state })),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn throttle_allows_first_then_suppresses_then_reports_count() {
        let mut m = ThrottleMap::new();
        let t0 = Instant::now();
        let w = Duration::from_secs(60);
        assert_eq!(throttle_check(&mut m, "k", t0, w), Some(0));
        assert_eq!(throttle_check(&mut m, "k", t0 + Duration::from_secs(1), w), None);
        assert_eq!(throttle_check(&mut m, "k", t0 + Duration::from_secs(2), w), None);
        assert_eq!(throttle_check(&mut m, "k", t0 + Duration::from_secs(61), w), Some(2));
        assert_eq!(throttle_check(&mut m, "other", t0, w), Some(0));
    }

    #[test]
    fn classify_reason_maps_common_errors() {
        assert_eq!(classify_reason("Access is denied. (os error 5)"), "permission");
        assert_eq!(classify_reason("operation timed out"), "timeout");
        assert_eq!(classify_reason("请求超时"), "timeout");
        assert_eq!(classify_reason("expected value at line 1"), "parse_error");
        assert_eq!(classify_reason("disk full"), "io_error");
    }

    #[test]
    fn log_err_preserves_ok_and_default_semantics() {
        let ok: Result<u32, String> = Ok(7);
        assert_eq!(ok.log_ok("t_ok"), Some(7));
        let err: Result<u32, String> = Err("boom".into());
        assert_eq!(err.log_ok("t_err"), None);
        let err2: Result<String, String> = Err("boom".into());
        assert_eq!(err2.log_default("t_err2"), String::new());
    }

    #[test]
    fn read_opt_treats_not_found_as_normal() {
        let nf = Err(std::io::Error::from(std::io::ErrorKind::NotFound));
        assert_eq!(read_opt("t_nf", nf), None);
        assert_eq!(read_opt("t_ok", Ok("x".to_string())), Some("x".to_string()));
    }
}
