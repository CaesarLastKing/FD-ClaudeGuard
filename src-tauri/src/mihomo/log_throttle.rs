//! Mihomo 通信失败日志节流与统一出口（AGENTS.md 第 5 节：失败必留证据，但高频轮询路径禁止刷屏）。
//!
//! 规则：同一 `event|reason|scope` 在 60 秒窗口内至多落盘一次，窗口内被抑制的次数在下一次落盘时随 meta 带出。
//! 本模块只加日志，不改变任何业务判定；日志文本经 logger 现有脱敏链路，调用方不得拼接 secret / 订阅 URL。

use std::collections::HashMap;
use std::error::Error as StdError;
use std::fmt::Display;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use serde_json::json;

use super::MihomoEndpoint;

const THROTTLE_WINDOW: Duration = Duration::from_secs(60);
/// 键空间上限（scope 含路径首段，正常远小于此值；超限时整体清空防止无界增长）
const MAX_KEYS: usize = 128;

type ThrottleMap = HashMap<String, (Instant, u32)>;

fn throttle_map() -> &'static Mutex<ThrottleMap> {
    static MAP: OnceLock<Mutex<ThrottleMap>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(HashMap::new()))
}

/// 纯函数核心：返回 `Some(已抑制次数)` 表示本次应落盘，`None` 表示应静默（并累加抑制计数）。
pub(super) fn throttle_check(map: &mut ThrottleMap, key: &str, now: Instant, window: Duration) -> Option<u32> {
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
    // 锁中毒时放行（宁可多记一条也不丢失败证据）
    match throttle_map().lock() {
        Ok(mut g) => throttle_check(&mut g, key, Instant::now(), THROTTLE_WINDOW),
        Err(_) => Some(0),
    }
}

/// 节流版失败日志：`scope` 参与节流键（如请求路径首段），为空表示仅按 event+reason。
pub(super) fn failure(event: &str, reason: &str, scope: &str, duration_ms: Option<u64>, message: impl AsRef<str>) {
    if let Some(suppressed) = acquire(&format!("{event}|{reason}|{scope}")) {
        let meta = (suppressed > 0).then(|| json!({ "suppressed": suppressed }));
        crate::logger::log_failure("mihomo", event, reason, duration_ms, message, meta);
    }
}

/// 节流版吞错日志（用于 `.ok()` / `unwrap_or_default()` 前的真实失败）。
pub(super) fn swallow(event: &str, reason: &str, err: &dyn Display) {
    failure(event, reason, "", None, err.to_string());
}

/// 按错误文本自动归类 timeout / io_error 的吞错日志。
pub(super) fn swallow_classified(event: &str, err: &dyn Display) {
    let msg = err.to_string();
    failure(event, error_reason(&msg), "", None, msg);
}

/// 带耗时的节流版吞错日志。
pub(super) fn swallow_timed(event: &str, reason: &str, err: &dyn Display, duration_ms: u64) {
    failure(event, reason, "", Some(duration_ms), err.to_string());
}

/// 纯函数：按 reqwest 结构化标志位与文本回退归类错误原因码。
fn classify_reqwest_flags(
    is_timeout: bool,
    is_decode_or_body: bool,
    is_connect: bool,
    msg: &str,
) -> &'static str {
    if is_timeout {
        "timeout"
    } else if is_decode_or_body {
        "body_error"
    } else if is_connect {
        "connect_error"
    } else {
        error_reason(msg)
    }
}

/// 基于 `reqwest::Error` 结构化状态分类失败原因码。
pub(super) fn classify_reqwest_reason(err: &reqwest::Error) -> &'static str {
    classify_reqwest_flags(
        err.is_timeout(),
        err.is_decode() || err.is_body(),
        err.is_connect(),
        &err.to_string(),
    )
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    let mut iter = s.chars();
    let head: String = iter.by_ref().take(max_chars).collect();
    if iter.next().is_none() {
        head
    } else {
        let kept: String = head.chars().take(max_chars.saturating_sub(1)).collect();
        format!("{kept}…")
    }
}

/// 纯函数：提取错误及最多 `max_depth` 层 `source()` 原因链，去重并限制总字符数。
pub(super) fn format_error_chain(err: &dyn StdError, max_depth: usize, max_chars: usize) -> String {
    let mut parts: Vec<String> = Vec::with_capacity(max_depth + 1);
    let root = err.to_string().trim().to_string();
    if !root.is_empty() {
        parts.push(root);
    }
    let mut cur = err.source();
    let mut depth = 0;
    while let Some(src) = cur {
        if depth >= max_depth {
            break;
        }
        let text = src.to_string().trim().to_string();
        if !text.is_empty() && !parts.iter().any(|p| p == &text || p.contains(&text)) {
            parts.push(text);
        }
        cur = src.source();
        depth += 1;
    }
    truncate_chars(&parts.join(" | cause: "), max_chars)
}

/// 提取 `reqwest::Error` 及最多 2 层底层 `source()` 摘要（≤ 240 字符），避免只剩泛化的 `error sending request`。
pub(super) fn format_reqwest_error_detail(err: &reqwest::Error) -> String {
    format_error_chain(err, 2, 240)
}

/// 基于 `reqwest::Error` 的带耗时、结构化分类与底层原因链节流日志。
pub(super) fn swallow_reqwest(event: &str, err: &reqwest::Error, duration_ms: Option<u64>) {
    failure(
        event,
        classify_reqwest_reason(err),
        "",
        duration_ms,
        format_reqwest_error_detail(err),
    );
}

/// 读响应体失败：记录后返回空串（与原 `unwrap_or_default()` 语义一致）。
pub(super) fn body_read_failed(event: &str, err: &dyn Display) -> String {
    swallow(event, "io_error", err);
    String::new()
}

/// 无 HTTP 成功码时带耗时记录并返回 `None`（供 `Option` 链路的 `return` 使用）。
pub(super) fn status_none_timed<T>(event: &str, status: u16, duration_ms: u64) -> Option<T> {
    failure(event, "http_status", "", Some(duration_ms), format!("HTTP {status}"));
    None
}

/// 解析失败时记录并返回 `None`（供 `.or_else` 使用）。
pub(super) fn parse_none<T>(event: &str) -> Option<T> {
    failure(event, "parse_error", "", None, "响应内容无法解析");
    None
}

/// 解析失败：记录并原样返回带中文前缀的错误串（供 `.map_err` 使用，错误文本保持不变）。
pub(super) fn parse_err(event: &str, what: &str, err: impl Display) -> String {
    let msg = format!("解析 {what} 失败: {err}");
    failure(event, "parse_error", what, None, &msg);
    msg
}

fn path_scope(path: &str) -> &str {
    let base = path.split('?').next().unwrap_or(path);
    base.trim_start_matches('/').split('/').next().unwrap_or("")
}

fn error_reason(err: &str) -> &'static str {
    // reqwest 超时的 Display 含 "timed out"；Mihomo 管道超时为中文「超时」
    if err.contains("超时") || err.contains("timed out") { "timeout" } else { "io_error" }
}

/// `mihomo_request` 的统一观测包装：传输层 `Err` 记 timeout/io_error，HTTP 非 2xx 记 http_status；返回值原样透传。
pub async fn mihomo_request(
    endpoint: &MihomoEndpoint,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> Result<(u16, String), String> {
    let t0 = Instant::now();
    let res = super::mihomo_request_inner(endpoint, method, path, body).await;
    let ms = t0.elapsed().as_millis() as u64;
    let scope = path_scope(path);
    match &res {
        Err(e) => {
            super::endpoint_probe::invalidate_discovered_endpoint_cache();
            failure(
                "request_failed",
                error_reason(e),
                scope,
                Some(ms),
                format!("{method} /{scope} 失败: {e}"),
            );
        }
        Ok((status, _)) if !(200..300).contains(status) => failure(
            "request_failed",
            "http_status",
            scope,
            Some(ms),
            format!("{method} /{scope} 返回 HTTP {status}"),
        ),
        Ok(_) => {}
    }
    res
}

/// `discover_endpoint_detailed` 的统一观测包装：保留明确缺失与未决原因，失败记结构化原因码。
pub async fn discover_endpoint_detailed() -> super::EndpointDiscoveryResult {
    let t0 = Instant::now();
    let res = super::discover_endpoint_detailed_inner().await;
    let ms = t0.elapsed().as_millis() as u64;
    match &res {
        super::EndpointDiscoveryResult::Found(_) => {}
        super::EndpointDiscoveryResult::ConfirmedAbsent => {
            failure(
                "endpoint_discovery_failed",
                "not_ready",
                "",
                Some(ms),
                "未发现可用的 Mihomo 端点（管道与控制端口均明确不可达）",
            );
        }
        super::EndpointDiscoveryResult::Indeterminate(reason) => {
            let code = if reason.contains("timeout") { "timeout" } else { "not_ready" };
            failure(
                "endpoint_discovery_failed",
                code,
                reason,
                Some(ms),
                format!("Mihomo 端点探测未决（原因: {reason}，按 TELEM-01 不判为确认离线）"),
            );
        }
    }
    res
}

/// `discover_endpoint` 兼容包装：返回已发现端点（如需区分明确缺失与未决请调用 `discover_endpoint_detailed`）。
pub async fn discover_endpoint() -> Option<MihomoEndpoint> {
    discover_endpoint_detailed().await.into_option()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_hit_logs_then_suppresses_within_window() {
        let mut m = ThrottleMap::new();
        let t0 = Instant::now();
        let w = Duration::from_secs(60);
        assert_eq!(throttle_check(&mut m, "k", t0, w), Some(0));
        assert_eq!(throttle_check(&mut m, "k", t0 + Duration::from_secs(1), w), None);
        assert_eq!(throttle_check(&mut m, "k", t0 + Duration::from_secs(59), w), None);
    }

    #[test]
    fn logs_again_after_window_with_suppressed_count() {
        let mut m = ThrottleMap::new();
        let t0 = Instant::now();
        let w = Duration::from_secs(60);
        assert_eq!(throttle_check(&mut m, "k", t0, w), Some(0));
        for s in 1..=3 {
            assert_eq!(throttle_check(&mut m, "k", t0 + Duration::from_secs(s), w), None);
        }
        assert_eq!(throttle_check(&mut m, "k", t0 + Duration::from_secs(61), w), Some(3));
        // 窗口从新的落盘时刻重新计时
        assert_eq!(throttle_check(&mut m, "k", t0 + Duration::from_secs(62), w), None);
        assert_eq!(throttle_check(&mut m, "k", t0 + Duration::from_secs(121), w), Some(1));
    }

    #[test]
    fn different_keys_are_independent() {
        let mut m = ThrottleMap::new();
        let t0 = Instant::now();
        let w = Duration::from_secs(60);
        assert_eq!(throttle_check(&mut m, "a|timeout", t0, w), Some(0));
        assert_eq!(throttle_check(&mut m, "a|io_error", t0, w), Some(0));
        assert_eq!(throttle_check(&mut m, "b|timeout", t0, w), Some(0));
        assert_eq!(throttle_check(&mut m, "a|timeout", t0, w), None);
    }

    #[test]
    fn key_space_is_bounded() {
        let mut m = ThrottleMap::new();
        let t0 = Instant::now();
        let w = Duration::from_secs(60);
        for i in 0..(MAX_KEYS * 3) {
            let _ = throttle_check(&mut m, &format!("k{i}"), t0, w);
            assert!(m.len() <= MAX_KEYS);
        }
    }

    #[test]
    fn scope_and_reason_classification() {
        assert_eq!(path_scope("/proxies/Claude-Fixed/delay?url=http%3A%2F%2Fx&timeout=5"), "proxies");
        assert_eq!(path_scope("/configs?force=true"), "configs");
        assert_eq!(path_scope("/"), "");
        assert_eq!(error_reason("Mihomo 命名管道请求超时 (4s)"), "timeout");
        assert_eq!(error_reason("请求 Mihomo HTTP 失败: connection refused"), "io_error");
    }

    #[test]
    fn helpers_preserve_return_semantics() {
        assert_eq!(body_read_failed("t_body", &"boom"), "");
        assert!(status_none_timed::<u8>("t_status", 502, 120).is_none());
        swallow_timed("t_swallow_timed", "io_error", &"boom", 45);
        assert!(parse_none::<u8>("t_parse").is_none());
        assert_eq!(parse_err("t_perr", "/x", "bad"), "解析 /x 失败: bad");
    }

    #[derive(Debug)]
    struct TestChainErr {
        msg: String,
        src: Option<Box<TestChainErr>>,
    }

    impl Display for TestChainErr {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(&self.msg)
        }
    }

    impl StdError for TestChainErr {
        fn source(&self) -> Option<&(dyn StdError + 'static)> {
            self.src.as_deref().map(|e| e as &(dyn StdError + 'static))
        }
    }

    #[test]
    fn classify_reqwest_flags_prioritizes_structured_variants() {
        assert_eq!(classify_reqwest_flags(true, true, true, "other"), "timeout");
        assert_eq!(classify_reqwest_flags(false, true, true, "other"), "body_error");
        assert_eq!(classify_reqwest_flags(false, false, true, "other"), "connect_error");
        assert_eq!(classify_reqwest_flags(false, false, false, "operation timed out"), "timeout");
        assert_eq!(classify_reqwest_flags(false, false, false, "TLS handshake failed"), "io_error");
    }

    #[test]
    fn format_error_chain_joins_up_to_two_sources_and_dedups() {
        let leaf = TestChainErr { msg: "ignored depth 3".into(), src: None };
        let mid2 = TestChainErr { msg: "connection reset by peer".into(), src: Some(Box::new(leaf)) };
        let mid1 = TestChainErr { msg: "client error (Connect)".into(), src: Some(Box::new(mid2)) };
        let root = TestChainErr { msg: "error sending request for url (https://claude.ai/cdn-cgi/trace)".into(), src: Some(Box::new(mid1)) };
        let out = format_error_chain(&root, 2, 240);
        assert_eq!(
            out,
            "error sending request for url (https://claude.ai/cdn-cgi/trace) | cause: client error (Connect) | cause: connection reset by peer"
        );
        assert!(!out.contains("ignored depth 3"));

        // 去重：内层描述已被外层包含时跳过
        let dup_inner = TestChainErr { msg: "timed out".into(), src: None };
        let dup_root = TestChainErr { msg: "request timed out".into(), src: Some(Box::new(dup_inner)) };
        assert_eq!(format_error_chain(&dup_root, 2, 240), "request timed out");
    }

    #[test]
    fn format_error_chain_truncates_utf8_safely_at_240_chars() {
        let long_zh = TestChainErr { msg: "连接失败".repeat(90), src: None };
        let out = format_error_chain(&long_zh, 2, 240);
        assert_eq!(out.chars().count(), 240);
        assert!(out.ends_with('…'));
    }
}
