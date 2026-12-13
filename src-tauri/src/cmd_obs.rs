//! 命令层与周边模块的失败可观测性封装（AGENTS.md 第 5 节：失败必留证据）。
//!
//! 只做「留痕」，不改变调用方的控制流与返回值；同一 `module|event|what` 在 30 秒窗口内至多落盘一次，
//! 窗口内被抑制的次数在下一次落盘时随 meta 带出，避免 emit / 窗口操作等高频路径刷屏。
//! 调用方只能传入非敏感的静态标签（命令名、动作名），错误文本由 logger 统一脱敏。

use std::collections::HashMap;
use std::fmt::Display;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

const WINDOW: Duration = Duration::from_secs(30);
const MAX_KEYS: usize = 256;

type Map = HashMap<String, (Instant, u32)>;

fn map() -> &'static Mutex<Map> {
    static M: OnceLock<Mutex<Map>> = OnceLock::new();
    M.get_or_init(|| Mutex::new(HashMap::new()))
}

/// 纯函数核心：`Some(已抑制次数)` 表示本次应落盘，`None` 表示静默并累加抑制计数
pub fn throttle_check(m: &mut Map, key: &str, now: Instant, window: Duration) -> Option<u32> {
    if let Some((last, sup)) = m.get_mut(key) {
        if now.saturating_duration_since(*last) < window {
            *sup = sup.saturating_add(1);
            return None;
        }
        let prev = *sup;
        *last = now;
        *sup = 0;
        return Some(prev);
    }
    if m.len() >= MAX_KEYS {
        m.clear();
    }
    m.insert(key.to_string(), (now, 0));
    Some(0)
}

/// 由错误文本推断稳定原因码（纯函数）
pub fn classify(msg: &str) -> &'static str {
    let l = msg.to_ascii_lowercase();
    if msg.contains("安全拦截") || msg.contains("安全门禁") || msg.contains("严禁") || msg.contains("请先") || msg.contains("仅允许") || msg.contains("不支持") {
        "rejected"
    } else if msg.contains("锁失败") {
        "lock_poisoned"
    } else if l.contains("timed out") || l.contains("timeout") || l.contains("deadline has elapsed") || msg.contains("超时") {
        "timeout"
    } else if msg.contains("调度") || msg.contains("线程异常") || msg.contains("任务异常") || msg.contains("任务失败") {
        "task_join_error"
    } else if msg.contains("HTTP ") {
        "http_status"
    } else if msg.contains("连接") {
        "connect_error"
    } else if l.contains("access is denied") || l.contains("permission denied") || msg.contains("拒绝访问") {
        "permission"
    } else if l.contains("parse") || msg.contains("解析") || msg.contains("序列化") {
        "parse_error"
    } else {
        "failed"
    }
}

fn should_log(key: &str) -> Option<u32> {
    let mut g = map().lock().unwrap_or_else(|p| p.into_inner());
    throttle_check(&mut g, key, Instant::now(), WINDOW)
}

/// `let _ = X;` 的留痕替代：失败时（节流后）记 WARN，成功无副作用
pub fn swallow<T, E: Display>(module: &str, event: &str, what: &str, r: Result<T, E>) {
    if let Err(e) = r {
        note(module, event, what, &e.to_string());
    }
}

/// 同 `swallow`，但 `io::Error` 为 NotFound（文件/注册表值本就不存在）时视为正常不记录
pub fn swallow_io<T>(module: &str, event: &str, what: &str, r: std::io::Result<T>) {
    if let Err(e) = r {
        if e.kind() != std::io::ErrorKind::NotFound {
            note(module, event, what, &e.to_string());
        }
    }
}

/// HTTP 状态判定 + 失败留痕：2xx 返回 true；其余记 `HTTP {code}`（不含响应体/payload）并返回 false
pub fn http_ok(module: &str, event: &str, what: &str, status: u16) -> bool {
    let ok = (200..300).contains(&status);
    if !ok {
        note(module, event, what, &format!("HTTP {status}"));
    }
    ok
}

/// 双层 Result（`spawn_blocking(..).await`）：外层 JoinError 与内层业务错误都留痕
pub fn swallow2<T, E1: Display, E2: Display>(
    module: &str,
    event: &str,
    what: &str,
    r: Result<Result<T, E1>, E2>,
) {
    match r {
        Ok(Ok(_)) => {}
        Ok(Err(e)) => note(module, event, what, &e.to_string()),
        Err(e) => {
            let msg = format!("join: {e}");
            note(module, event, what, &msg);
        }
    }
}

/// 失败即留痕并原样透传 `Result`（后续 `.ok()` / `if let Ok` 语义不变）
pub fn tap<T, E: Display>(module: &str, event: &str, what: &str, r: Result<T, E>) -> Result<T, E> {
    if let Err(e) = &r {
        note(module, event, what, &e.to_string());
    }
    r
}

/// 节流后记一条带原因码的 WARN
pub fn note(module: &str, event: &str, what: &str, msg: &str) {
    let key = format!("{module}|{event}|{what}");
    if let Some(suppressed) = should_log(&key) {
        crate::logger::log_failure(
            module,
            event,
            classify(msg),
            None,
            msg,
            Some(serde_json::json!({ "what": what, "suppressed": suppressed })),
        );
    }
}

/// 命令返回 `Err(String)` 前留痕：命令名 + 原因码 + 文本，原样返回 `msg`
pub fn err(cmd: &str, msg: impl Into<String>) -> String {
    let msg: String = msg.into();
    crate::logger::log_failure("cmd", cmd, classify(&msg), None, &msg, None);
    msg
}

/// 指定模块的 `Err(String)` 留痕（非命令层的模块内部错误返回）：原样返回 `msg`
pub fn errm(module: &str, event: &str, msg: impl Into<String>) -> String {
    let msg: String = msg.into();
    crate::logger::log_failure(module, event, classify(&msg), None, &msg, None);
    msg
}

/// 带耗时的命令失败留痕（长耗时命令使用）
pub fn err_timed(cmd: &str, started: Instant, msg: impl Into<String>) -> String {
    let msg: String = msg.into();
    let ms = started.elapsed().as_millis().min(u64::MAX as u128) as u64;
    crate::logger::log_failure("cmd", cmd, classify(&msg), Some(ms), &msg, None);
    msg
}

/// 配置文件解析失败：只记 serde 的行列号，不含配置内容（可能含订阅/凭据字段）
pub fn cfg_parse_failed(e: &serde_json::Error) {
    let msg = format!("解析配置失败（已回退默认值并备份原文件）: line {} column {}", e.line(), e.column());
    crate::logger::log_failure("config", "load_config", "parse_error", None, msg, None);
}

/// 配置文件读取失败：文件不存在属首次启动的正常路径不记，其余（超限/重解析点/非 UTF-8/权限）留痕
pub fn cfg_read_failed(e: &str) {
    if is_not_found_text(e) {
        return;
    }
    crate::logger::log_failure("config", "load_config", classify(e), None, format!("读取配置失败（已回退默认值）: {e}"), None);
}

/// 纯函数：错误文本是否为「文件不存在」（Windows os error 2/3 或英文 NotFound）
pub fn is_not_found_text(e: &str) -> bool {
    e.contains("os error 2)") || e.contains("os error 3)") || e.contains("系统找不到") || e.to_ascii_lowercase().contains("not found")
}

#[cfg(test)]
mod tests {
    #[test]
    fn not_found_text() {
        assert!(super::is_not_found_text("打开文件失败 (a): 系统找不到指定的文件。 (os error 2)"));
        assert!(!super::is_not_found_text("文件体积超过安全上限"));
    }

    use super::*;

    #[test]
    fn throttle_window_and_suppressed_count() {
        let mut m = Map::new();
        let t0 = Instant::now();
        let w = Duration::from_secs(30);
        assert_eq!(throttle_check(&mut m, "a", t0, w), Some(0));
        assert_eq!(throttle_check(&mut m, "a", t0 + Duration::from_secs(1), w), None);
        assert_eq!(throttle_check(&mut m, "a", t0 + Duration::from_secs(2), w), None);
        assert_eq!(throttle_check(&mut m, "a", t0 + Duration::from_secs(31), w), Some(2));
        assert_eq!(throttle_check(&mut m, "b", t0, w), Some(0));
    }

    #[test]
    fn classify_reasons() {
        assert_eq!(classify("安全拦截：仅主控制台窗口允许执行操作"), "rejected");
        assert_eq!(classify("读取配置锁失败"), "lock_poisoned");
        assert_eq!(classify("配置落盘线程异常: x"), "task_join_error");
        assert_eq!(classify("request timed out"), "timeout");
        assert_eq!(classify("Access is denied. (os error 5)"), "permission");
        assert_eq!(classify("expected value, parse"), "parse_error");
        assert_eq!(classify("other"), "failed");
    }

    #[test]
    fn helpers_pass_through() {
        assert_eq!(err("x_cmd", "boom"), "boom");
        let r: Result<u8, String> = Err("e".into());
        assert_eq!(tap("m", "e", "w", r), Err("e".to_string()));
        swallow2::<(), String, String>("m", "e", "w", Ok(Ok(())));
        assert!(http_ok("m", "e", "w", 204));
        assert!(!http_ok("m", "e", "w", 503));
    }
}
