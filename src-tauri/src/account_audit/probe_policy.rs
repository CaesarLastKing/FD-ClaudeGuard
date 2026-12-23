//! 云端核验限流与冷却策略辅助模块（D2）。
//!
//! 职责：
//! 1. 解析 HTTP `Retry-After` 响应头（支持整数秒与 RFC2822 日期，做合理上限钳位）；
//! 2. 区分真正本地网络错误、429 限流、CF 盾与上游 5xx 的冷却行为；
//! 3. 使用截止时刻表（`expires_at`）精确支持大于默认 60 秒的 `Retry-After` 冷却。

use super::cloud_probe::{CloudProbeError, CloudProbeErrorCode, RawHttpResponse};
use chrono::{DateTime, Utc};
use std::collections::HashMap;
use std::time::{Duration, Instant};

/// `Retry-After` 允许采信的最大秒数上限（防止上游畸形超大值永久锁死内存冷却）
pub const MAX_RETRY_AFTER_SECS: u64 = 3600;

/// 解析 `Retry-After` 响应头为秒数（支持非负整数秒与 HTTP-date RFC2822）。
pub(crate) fn parse_retry_after_header(raw: Option<&str>, now_utc: DateTime<Utc>) -> Option<u64> {
    let val = raw.map(str::trim).filter(|s| !s.is_empty())?;
    if let Ok(secs) = val.parse::<u64>() {
        return (secs > 0).then_some(secs.min(MAX_RETRY_AFTER_SECS));
    }
    if let Ok(dt) = DateTime::parse_from_rfc2822(val) {
        let delta = dt.with_timezone(&Utc).signed_duration_since(now_utc).num_seconds();
        if delta > 0 {
            return Some((delta as u64).min(MAX_RETRY_AFTER_SECS));
        }
    }
    None
}

/// 构造上游 JSON 429 限流错误（保留至少 `default_cooldown_secs` 或 `Retry-After` 的较大值）。
pub(crate) fn build_rate_limited_error(
    resp: &RawHttpResponse,
    default_cooldown_secs: u64,
    is_sub_endpoint: bool,
) -> CloudProbeError {
    let wait_secs = resp
        .retry_after_secs
        .unwrap_or(default_cooldown_secs)
        .max(default_cooldown_secs);
    let message = if is_sub_endpoint {
        format!(
            "子接口触发上游限流（HTTP 429），已立即停止后续请求并保留原完整快照；已按冷却策略锁定至少 {wait_secs} 秒，请稍后再试。"
        )
    } else {
        format!(
            "上游触发请求限流（HTTP 429），已保留至少 {wait_secs} 秒冷却锁以防加重账号风控，请稍后再试。"
        )
    };
    CloudProbeError {
        code: CloudProbeErrorCode::RateLimited,
        http_status: 429,
        message,
        retry_after_secs: Some(wait_secs),
    }
}

/// 构造非 429、非网络错误的上游异常错误（例如 5xx），不释放冷却，文案与代码行为一致。
pub(crate) fn build_upstream_non_ok_error(resp: &RawHttpResponse) -> CloudProbeError {
    let status = if resp.status_code >= 400 {
        resp.status_code
    } else {
        502
    };
    let message = match resp.error_message.as_deref() {
        Some(m) if !m.trim().is_empty() => format!("{m}（冷却锁已保留，请等待冷却结束后再试）"),
        _ => format!(
            "上游返回异常状态码 HTTP {status}（未释放冷却锁，请等待冷却结束后再试）"
        ),
    };
    CloudProbeError {
        code: CloudProbeErrorCode::ProxyOrUpstreamFailed,
        http_status: status,
        message,
        retry_after_secs: None,
    }
}

/// 判断是否应按上游 429 立即中止后续子接口请求（CF HTML 429 归 cf_blocked 分支，非 CF 的 429 归限流短路）。
pub(crate) fn is_sub_rate_limited(resp: &RawHttpResponse) -> bool {
    !resp.cf_blocked && resp.status_code == 429
}

/// 纯函数：检查并登记冷却截止时刻（支持大于默认 60 秒的 `Retry-After` 延长期）。
pub(crate) fn check_and_record_deadline(
    map: &mut HashMap<String, Instant>,
    fingerprint: &str,
    now: Instant,
    default_cooldown_secs: u64,
) -> Result<(), CloudProbeError> {
    map.retain(|_, expires_at| *expires_at > now);
    if let Some(expires_at) = map.get(fingerprint) {
        if *expires_at > now {
            let rem = expires_at.duration_since(now);
            let remain_secs = rem.as_secs() + u64::from(rem.subsec_nanos() > 0);
            return Err(CloudProbeError {
                code: CloudProbeErrorCode::RateLimited,
                http_status: 429,
                message: format!(
                    "同一 sessionKey 正在冷却保护期内，请 {remain_secs} 秒后重试"
                ),
                retry_after_secs: Some(remain_secs.max(1)),
            });
        }
    }
    map.insert(
        fingerprint.to_string(),
        now + Duration::from_secs(default_cooldown_secs),
    );
    Ok(())
}

/// 纯函数：为限流延长冷却截止时刻，取现有冷却与 `max(default_cooldown_secs, retry_after)` 的较大值。
pub(crate) fn extend_deadline_at_least(
    map: &mut HashMap<String, Instant>,
    fingerprint: &str,
    now: Instant,
    min_wait_secs: u64,
) {
    let target = now + Duration::from_secs(min_wait_secs.max(1));
    match map.get_mut(fingerprint) {
        Some(existing) => {
            if target > *existing {
                *existing = target;
            }
        }
        None => {
            map.insert(fingerprint.to_string(), target);
        }
    }
}

/// 纯函数：设置退避冷却截止时刻（如 CF 403 挑战退避 25 秒）。
pub(crate) fn set_backoff_deadline(
    map: &mut HashMap<String, Instant>,
    fingerprint: &str,
    now: Instant,
    backoff_secs: u64,
) {
    map.insert(
        fingerprint.to_string(),
        now + Duration::from_secs(backoff_secs.max(1)),
    );
}

/// 根据请求结果决定冷却动作：
/// - 仅 `network_error == true`（纯本地代理断流/超时）立即释放冷却；
/// - `RateLimited` 保留冷却，存在 `Retry-After` 时取较大值；
/// - `CfChallengeOrAuthExpired` 走退避冷却；
/// - 其余 `ProxyOrUpstreamFailed`（如 5xx、HTML 响应、任务异常）**不清零**冷却。
pub(crate) fn apply_cooldown_after_error(
    map: &mut HashMap<String, Instant>,
    fingerprint: &str,
    err: &CloudProbeError,
    is_network_error: bool,
    now: Instant,
    default_cooldown_secs: u64,
    cf_backoff_secs: u64,
) {
    match err.code {
        CloudProbeErrorCode::ProxyOrUpstreamFailed if is_network_error => {
            map.remove(fingerprint);
        }
        CloudProbeErrorCode::RateLimited => {
            let wait = err
                .retry_after_secs
                .unwrap_or(default_cooldown_secs)
                .max(default_cooldown_secs);
            extend_deadline_at_least(map, fingerprint, now, wait);
        }
        CloudProbeErrorCode::CfChallengeOrAuthExpired => {
            set_backoff_deadline(map, fingerprint, now, cf_backoff_secs);
        }
        _ => {}
    }
}
