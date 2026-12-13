//! 账号审计模块的失败可观测性小工具（AGENTS.md 第 5 节）。
//!
//! 约束：
//! - 只做「留痕」，不改变调用方控制流与返回值语义（所有 `tap_*` 原样透传 `Result`）；
//! - 日志 meta 只放文件名 / 字段名 / 计数 / 原因码，**绝不**含邮箱、token、sk、订阅链接、完整路径；
//! - 同 `event + reason` 在 60 秒内最多一条，期间被压制的条数在下一条里以 `suppressed` 字段带出。

use super::disambiguate::{DisambiguatedRisk, DisambiguatedRiskLevel};
use super::cloud_probe::{CloudProbeError, CloudProbeErrorCode, RawHttpResponse};
use serde_json::Value;
use std::collections::HashMap;
use std::fmt::Display;
use std::path::Path;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

const MODULE: &str = "account_audit";
const THROTTLE_WINDOW: Duration = Duration::from_secs(60);
const THROTTLE_MAX_KEYS: usize = 256;

type ThrottleMap = HashMap<String, (Instant, u32)>;

fn throttle_map() -> &'static Mutex<ThrottleMap> {
    static MAP: OnceLock<Mutex<ThrottleMap>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(HashMap::new()))
}

/// 节流判定（纯函数，便于单测）：窗口内返回 `None`（并累计压制数），否则返回 `Some(此前被压制条数)` 并重置窗口
pub(super) fn throttle_decide(map: &mut ThrottleMap, key: &str, now: Instant) -> Option<u32> {
    if let Some((last, suppressed)) = map.get_mut(key) {
        if now.saturating_duration_since(*last) < THROTTLE_WINDOW {
            *suppressed = suppressed.saturating_add(1);
            return None;
        }
        let prev = *suppressed;
        *last = now;
        *suppressed = 0;
        return Some(prev);
    }
    if map.len() >= THROTTLE_MAX_KEYS {
        map.retain(|_, (ts, _)| now.saturating_duration_since(*ts) < THROTTLE_WINDOW);
        if map.len() >= THROTTLE_MAX_KEYS {
            map.clear();
        }
    }
    map.insert(key.to_string(), (now, 0));
    Some(0)
}

fn admit(event: &str, reason: &str) -> Option<u32> {
    let mut g = throttle_map().lock().unwrap_or_else(|e| e.into_inner());
    throttle_decide(&mut g, &format!("{event}|{reason}"), Instant::now())
}

/// 带节流的失败日志；`meta` 须为已脱敏的结构化字段
pub(super) fn fail(event: &str, reason: &str, duration_ms: Option<u64>, msg: &str, meta: Value) {
    let Some(suppressed) = admit(event, reason) else {
        return;
    };
    let mut meta = meta;
    if suppressed > 0 {
        if let Some(o) = meta.as_object_mut() {
            o.insert("suppressed".into(), suppressed.into());
        }
    }
    crate::logger::log_failure(MODULE, event, reason, duration_ms, msg, Some(meta));
}

/// `let _ = X;` 的留痕替代：失败时记 `event`（节流），成功无副作用。错误文本经 `sanitize_err` 去掉路径/凭据形态
pub(super) fn swallow<T, E: Display>(event: &str, r: Result<T, E>) {
    if let Err(e) = r {
        let msg = sanitize_err(&e.to_string());
        fail(event, "swallowed", None, &msg, serde_json::json!({}));
    }
}

/// 失败即记录并原样透传 `Result`
pub(super) fn tap<T, E: Display>(event: &str, reason: &str, r: Result<T, E>) -> Result<T, E> {
    if let Err(e) = &r {
        fail(event, reason, None, &sanitize_err(&e.to_string()), serde_json::json!({}));
    }
    r
}

/// 错误文本脱敏：截断并抹除 Windows 绝对路径与疑似 token 片段（纯函数）
pub(super) fn sanitize_err(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(160));
    for word in raw.split_whitespace() {
        let looks_path = word.contains(":\\") || word.contains(":/") || word.starts_with('\\');
        let looks_secret = word.contains("sk-ant") || word.contains("sessionKey") || word.contains('@');
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(if looks_path || looks_secret { "<redacted>" } else { word });
        if out.chars().count() >= 160 {
            break;
        }
    }
    out.chars().take(160).collect()
}

/// 路径末级文件名（避免把含用户名的绝对路径写入日志）
pub(super) fn file_label(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "?".into())
}

/// IO 错误 → 稳定原因码
pub(super) fn io_reason(e: &std::io::Error) -> &'static str {
    use std::io::ErrorKind::*;
    match e.kind() {
        PermissionDenied => "permission",
        InvalidData => "invalid_data",
        TimedOut => "timeout",
        _ => "io_error",
    }
}

/// serde_json 错误 → 稳定分类（只取 classify 与行列号，不含值内容，避免 token 经 `invalid type` 文案泄露）
pub(super) fn json_reason(e: &serde_json::Error) -> &'static str {
    match e.classify() {
        serde_json::error::Category::Io => "io_error",
        serde_json::error::Category::Syntax => "syntax",
        serde_json::error::Category::Data => "schema_mismatch",
        serde_json::error::Category::Eof => "truncated",
    }
}

/// 读文件：NotFound 属正常（不记），其余失败记 `event` + 原因码 + 文件名后原样透传
pub(super) fn tap_read(event: &str, path: &Path, r: std::io::Result<String>) -> std::io::Result<String> {
    if let Err(e) = &r {
        if e.kind() != std::io::ErrorKind::NotFound {
            fail(
                event,
                io_reason(e),
                None,
                "读取文件失败，该来源按缺失降级",
                serde_json::json!({ "file": file_label(path) }),
            );
        }
    }
    r
}

/// 目录遍历等任意 `io::Result` 的留痕透传：NotFound 视为正常，其余记原因码 + 目录名
pub(super) fn tap_io<T>(event: &str, path: &Path, r: std::io::Result<T>) -> std::io::Result<T> {
    if let Err(e) = &r {
        if e.kind() != std::io::ErrorKind::NotFound {
            let meta = serde_json::json!({ "file": file_label(path) });
            fail(event, io_reason(e), None, "目录/文件访问失败，该来源按缺失降级", meta);
        }
    }
    r
}

/// 缓存文件读取（`fs::read_to_string` 的留痕替代）
pub(super) fn read_cache(path: &Path) -> std::io::Result<String> {
    tap_read("cache_read_failed", path, std::fs::read_to_string(path))
}

/// `local_scan::read_text_shared` 的留痕版（本地扫描所有文本读取的统一出口）
pub(super) fn read_text_shared(path: &Path) -> std::io::Result<String> {
    tap_read("local_read_failed", path, super::local_scan::read_text_shared_raw(path))
}

/// `local_scan::read_tail_shared` 的留痕版
pub(super) fn read_tail(path: &Path, max_bytes: u64) -> std::io::Result<String> {
    tap_read("local_tail_failed", path, super::local_scan::read_tail_shared(path, max_bytes))
}

/// 本地 JSON（`Value`）解析的留痕版；仅记 serde 分类，不记内容
pub(super) fn parse_value(event: &str, raw: &str) -> Result<Value, serde_json::Error> {
    tap_json(event, serde_json::from_str::<Value>(raw))
}

/// 对任意 JSON 解析结果留痕并透传
pub(super) fn tap_json<T>(event: &str, r: Result<T, serde_json::Error>) -> Result<T, serde_json::Error> {
    if let Err(e) = &r {
        fail(
            event,
            json_reason(e),
            None,
            "JSON 解析失败，该来源按缺失降级",
            serde_json::json!({ "line": e.line(), "column": e.column() }),
        );
    }
    r
}

/// 云端端点标签：只保留路径骨架，组织 UUID 与 query 一律抹除（纯函数）
pub(super) fn endpoint_label(url: &str) -> String {
    let path = url.split("://").nth(1).and_then(|r| r.split_once('/')).map(|(_, p)| p).unwrap_or("");
    let path = path.split('?').next().unwrap_or("");
    let segs: Vec<&str> = path
        .split('/')
        .map(|s| if s.len() >= 16 && s.chars().all(|c| c.is_ascii_hexdigit() || c == '-' || c == '%') { "{org}" } else { s })
        .collect();
    format!("/{}", segs.join("/"))
}

/// 云端单次请求 outcome 分类（纯函数）：ok / cf_challenge / auth_expired / redirect / html_not_json /
/// http_status / parse_error / spawn_failed / wait_failed / timeout_or_unreachable
pub(super) fn classify_http(r: &RawHttpResponse) -> &'static str {
    let msg = r.error_message.as_deref().unwrap_or("");
    if r.ok && r.data.is_some() {
        "ok"
    } else if r.ok {
        "parse_error"
    } else if r.cf_blocked {
        "cf_challenge"
    } else if r.network_error {
        if msg.contains("调用系统") {
            "spawn_failed"
        } else if msg.contains("等待系统") {
            "wait_failed"
        } else {
            "timeout_or_unreachable"
        }
    } else if (300..400).contains(&r.status_code) {
        if msg.contains("登录页") { "auth_expired" } else { "redirect" }
    } else if r.status_code == 401 {
        "auth_expired"
    } else if msg.contains("HTML") {
        "html_not_json"
    } else if r.status_code >= 200 && r.status_code < 300 && r.data.is_none() {
        "parse_error"
    } else {
        "http_status"
    }
}

/// 带耗时与 outcome 的云端只读 GET（包装 `curl_readonly_get`；成功路径逐请求记 INFO，失败走节流 WARN）
pub(super) fn get_logged(
    url: &str,
    session_key: &str,
    browser_ctx: &super::cloud_probe::ExtractedCurlBrowserContext,
    proxy_url: Option<&str>,
    timeout_secs: u64,
) -> RawHttpResponse {
    let t0 = Instant::now();
    let resp = super::cloud_probe::curl_readonly_get(url, session_key, browser_ctx, proxy_url, timeout_secs);
    let ms = t0.elapsed().as_millis() as u64;
    let outcome = classify_http(&resp);
    let meta = serde_json::json!({
        "endpoint": endpoint_label(url),
        "outcome": outcome,
        "httpStatus": resp.status_code,
        "viaProxy": proxy_url.is_some(),
        "timeoutSecs": timeout_secs,
    });
    if outcome == "ok" {
        crate::logger::log_event("INFO", MODULE, "cloud_http", Some(ms), "云端只读请求完成", Some(meta));
    } else {
        fail("cloud_http_failed", outcome, Some(ms), "云端只读请求未成功", meta);
    }
    resp
}

/// 云端核验结构化错误留痕并透传错误码（message 可能含组织前缀，故只记 code / http_status）
pub(super) fn note_probe_err(e: &CloudProbeError) -> CloudProbeErrorCode {
    let reason = match e.code {
        CloudProbeErrorCode::InvalidSkOrProxy => "rejected_invalid_input",
        CloudProbeErrorCode::CfChallengeOrAuthExpired => "cf_challenge_or_auth_expired",
        CloudProbeErrorCode::RateLimited => "cooldown_rate_limited",
        CloudProbeErrorCode::ProxyOrUpstreamFailed => "proxy_or_upstream_failed",
        CloudProbeErrorCode::OrgMismatch => "org_mismatch_fail_closed",
    };
    fail(
        "cloud_probe_failed",
        reason,
        None,
        "云端核验未产出快照",
        serde_json::json!({ "httpStatus": e.http_status, "retryAfterSecs": e.retry_after_secs }),
    );
    e.code
}

/// 冷却检查结果留痕并透传（被冷却拒绝即 Fail-Closed 拒绝发请求）
pub(super) fn tap_probe_err<T>(r: Result<T, CloudProbeError>) -> Result<T, CloudProbeError> {
    if let Err(e) = &r {
        note_probe_err(e);
    }
    r
}

/// 403 消歧结果留痕：仅在「保守保留提醒」的降级分支记原因码（命中已知降噪/封号/CF 等明确归类时不记）
pub(super) fn note_403(d: DisambiguatedRisk) -> DisambiguatedRisk {
    use super::disambiguate::Http403Category as C;
    if d.category == C::Other && d.risk_level == DisambiguatedRiskLevel::Warn {
        degrade("disambiguate_403_degraded", "unknown_403_kept_warn", serde_json::json!({}));
    } else if d.category == C::PlanBoundaryOAuth403 && !d.denoised {
        degrade("disambiguate_403_degraded", "oauth_403_plan_unverified_kept", serde_json::json!({}));
    }
    d
}

/// 降级 / Fail-Closed 原因码（评分、判定类用，正常路径不调用）
pub(super) fn degrade(event: &str, reason: &str, meta: Value) {
    fail(event, reason, None, "判定降级或 Fail-Closed 拒绝", meta);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn throttle_allows_first_then_suppresses_within_window() {
        let mut m = ThrottleMap::new();
        let t0 = Instant::now();
        assert_eq!(throttle_decide(&mut m, "a|b", t0), Some(0));
        assert_eq!(throttle_decide(&mut m, "a|b", t0 + Duration::from_secs(10)), None);
        assert_eq!(throttle_decide(&mut m, "a|b", t0 + Duration::from_secs(59)), None);
        assert_eq!(throttle_decide(&mut m, "a|c", t0 + Duration::from_secs(59)), Some(0));
        assert_eq!(throttle_decide(&mut m, "a|b", t0 + Duration::from_secs(61)), Some(2));
        assert_eq!(throttle_decide(&mut m, "a|b", t0 + Duration::from_secs(62)), None);
    }

    #[test]
    fn throttle_map_is_bounded() {
        let mut m = ThrottleMap::new();
        let t0 = Instant::now();
        for i in 0..(THROTTLE_MAX_KEYS * 2) {
            let _ = throttle_decide(&mut m, &format!("k{i}"), t0);
        }
        assert!(m.len() <= THROTTLE_MAX_KEYS);
    }

    #[test]
    fn endpoint_label_strips_org_and_query() {
        let u = "https://claude.ai/api/organizations/0123abcd-4567-89ab-cdef-0123456789ab/chat_conversations?limit=1";
        assert_eq!(endpoint_label(u), "/api/organizations/{org}/chat_conversations");
        assert_eq!(endpoint_label("https://claude.ai/api/account"), "/api/account");
        assert_eq!(endpoint_label("http://127.0.0.1:8080/api/organizations"), "/api/organizations");
    }

    #[test]
    fn classify_http_covers_outcomes() {
        let base = RawHttpResponse::default();
        let ok = RawHttpResponse { ok: true, status_code: 200, data: Some(Value::Null), ..base.clone() };
        assert_eq!(classify_http(&ok), "ok");
        let pe = RawHttpResponse { ok: true, status_code: 200, data: None, ..base.clone() };
        assert_eq!(classify_http(&pe), "parse_error");
        let cf = RawHttpResponse { cf_blocked: true, status_code: 403, ..base.clone() };
        assert_eq!(classify_http(&cf), "cf_challenge");
        let to = RawHttpResponse {
            network_error: true,
            error_message: Some("经代理连接上游超时或网络不可达".into()),
            ..base.clone()
        };
        assert_eq!(classify_http(&to), "timeout_or_unreachable");
        let sp = RawHttpResponse {
            network_error: true,
            error_message: Some("调用系统 curl.exe 失败".into()),
            ..base.clone()
        };
        assert_eq!(classify_http(&sp), "spawn_failed");
        let login = RawHttpResponse {
            status_code: 302,
            error_message: Some("上游返回 3xx 重定向至登录页".into()),
            ..base.clone()
        };
        assert_eq!(classify_http(&login), "auth_expired");
        let r401 = RawHttpResponse { status_code: 401, ..base.clone() };
        assert_eq!(classify_http(&r401), "auth_expired");
        let html = RawHttpResponse {
            status_code: 200,
            error_message: Some("上游返回 HTML 而非 JSON".into()),
            ..base.clone()
        };
        assert_eq!(classify_http(&html), "html_not_json");
        let s500 = RawHttpResponse { status_code: 500, ..base };
        assert_eq!(classify_http(&s500), "http_status");
    }

    #[test]
    fn sanitize_err_redacts_paths_and_secrets() {
        let s = sanitize_err(r"open C:\Users\bob\x.json failed for a@b.com sk-ant-sid01-abc");
        assert!(!s.contains("bob") && !s.contains("a@b.com") && !s.contains("sk-ant"));
        assert!(s.contains("failed"));
        assert!(sanitize_err(&"x ".repeat(500)).chars().count() <= 160);
    }

    #[test]
    fn json_reason_never_leaks_value() {
        #[derive(serde::Deserialize, Debug)]
        struct T {
            #[allow(dead_code)]
            a: u32,
        }
        let e = serde_json::from_str::<T>(r#"{"a":"sk-ant-sid01-secret"}"#).unwrap_err();
        assert_eq!(json_reason(&e), "schema_mismatch");
        let e2 = serde_json::from_str::<Value>("{").unwrap_err();
        assert_eq!(json_reason(&e2), "truncated");
    }

    #[test]
    fn tap_read_passes_through_and_label_is_filename_only() {
        let p = Path::new(r"C:\Users\bob\.claude\settings.json");
        assert_eq!(file_label(p), "settings.json");
        let r = tap_read("t", p, Err(std::io::Error::from(std::io::ErrorKind::NotFound)));
        assert!(r.is_err());
        assert!(tap_read("t", p, Ok("x".into())).is_ok());
    }
}
