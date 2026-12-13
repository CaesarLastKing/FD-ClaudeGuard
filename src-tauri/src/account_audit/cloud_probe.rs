//! 按需一次性 `sessionKey` 只读云端核验引擎（严格不耦合 Tauri `AppHandle`，供桌面端与外部 `POST /v1/audit/check-sk` 复用）。
//!
//! 核心安全与工程红线：
//! 1. 只发送 HTTP `GET` 只读请求，严禁调用任何写操作/吊销/刷新 KYC 接口；
//! 2. 支持直接粘贴 `sk-ant-sid...` 或整段 `Copy as cURL`，正则提取并立即丢弃其余内容；
//! 3. 通过 Windows 原生 `curl.exe` (Schannel) + 动态代理端口发起请求（绝不写死 7890）；
//! 4. `/api/organizations` 智能选主：优先选含 `capabilities: ["chat"]` 的主组织，绝不拿 Console API 组织查 `/usage`；
//! 5. 防串号保护：若本地已有主组织 `orgId` 且云端查回主组织不一致，拒绝覆盖并返回明确错误；
//! 6. 60 秒内存冷却锁（仅存短时 SHA-256 指纹，不落盘明文 `sk`）；
//! 7. `sessionKey` 与 `proxyUrl` 明文用完即焚，绝不打印进日志或报错信息。

use super::local_scan::{format_merchant_channel, normalize_plan_label};
use super::mask_email_readable;
use chrono::DateTime;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::process::Command;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const DEFAULT_BASE_URL: &str = "https://claude.ai";
const DEFAULT_USER_AGENT: &str =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36";
const DEFAULT_SEC_CH_UA: &str =
    "\"Chromium\";v=\"136\", \"Google Chrome\";v=\"136\", \"Not.A/Brand\";v=\"99\"";
const COOLDOWN_SECONDS: u64 = 60;
const CF_CHALLENGE_BACKOFF_SECONDS: u64 = 25;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// 外部 API 与桌面端统一错误码
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CloudProbeErrorCode {
    InvalidSkOrProxy,
    CfChallengeOrAuthExpired,
    RateLimited,
    ProxyOrUpstreamFailed,
    OrgMismatch,
}

/// 云端核验结构化错误（严禁包含明文 `sk` 或代理账密）
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CloudProbeError {
    pub code: CloudProbeErrorCode,
    pub http_status: u16,
    pub message: String,
    pub retry_after_secs: Option<u64>,
}

impl std::fmt::Display for CloudProbeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}

/// 云端核验脱敏结果（可安全序列化与持久化至 `account-audit-cache.json`）
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CloudProbeSnapshot {
    pub verified_at_ms: i64,
    pub checked_at_iso: String,
    pub email_masked: Option<String>,
    pub org_id_prefix8: Option<String>,
    pub plan: String,
    pub merchant_channel: Option<String>,
    pub workspace_geo: Option<String>,
    pub edge_country: Option<String>,
    pub edge_colo: Option<String>,
    pub account_age_days: Option<u64>,
    #[serde(default)]
    pub account_age_hours: Option<u64>,
    /// 官方账户创建 ISO 时间戳（用于本地跨天实时推算 account_age_days，避免缓存冻结）
    #[serde(default)]
    pub account_created_at: Option<String>,
    pub subscription_age_days: Option<u64>,
    #[serde(default)]
    pub subscription_age_hours: Option<u64>,
    /// 官方当期计费周期起点 ISO（Free 恒为 None；`subscription_created_at_source == Some("current_period_start")` 时可信）
    #[serde(default)]
    pub subscription_created_at: Option<String>,
    #[serde(default)]
    pub subscription_created_at_source: Option<String>,
    pub subscription_ends_at: Option<String>,
    /// `subscription_ends_at` 的语义来源：`"next_charge"`（下次扣款日，不参与过期判断）| `"plan_ending"`（周期到期日）
    #[serde(default)]
    pub subscription_ends_at_kind: Option<String>,
    pub chat_available: bool,
    /// P0-5：对话域探针三态（"ok" | "restricted" | "unknown"），防止网络超时/CF 弹盾/5xx 被误判为半封号 ≤15 分
    #[serde(default)]
    pub chat_probe_state: String,
    pub is_banned: bool,
    pub appeals_redirect_enabled: bool,
    pub has_monitoring_notice: bool,
    pub active_flag_types: Vec<String>,
    pub warning_summary_zh: Option<String>,
    pub persona_kyc_status: Option<String>,
    /// R2-P1-7 / P1-C2：标识 `/kyc_status` 接口是否确实成功返回（2xx 或明确 404），旧缓存缺字段保守按 false 处理不放水
    #[serde(default)]
    pub kyc_probe_ok: bool,
    pub persona_kyc_completed_at: Option<String>,
    pub persona_kyc_age_hours: Option<u64>,
    pub portal_hold: bool,
    pub portal_state: String,
    pub five_hour_pct: Option<f64>,
    pub five_hour_resets_at: Option<String>,
    pub seven_day_pct: Option<f64>,
    pub seven_day_resets_at: Option<String>,
    pub warnings: Vec<String>,
}

/// 单次云端核验选项
#[derive(Debug, Clone, Default)]
pub struct CloudProbeOptions {
    pub proxy_url: Option<String>,
    /// 若本地已有主组织 8 位前缀，传入用于防串号校验
    pub expected_org_prefix8: Option<String>,
    pub base_url: Option<String>,
    pub timeout_secs: Option<u64>,
    /// 单测中可关闭冷却锁
    pub bypass_cooldown: bool,
}

/// 从任意原始粘贴文本（支持纯 `sk` 或整段 `Copy as cURL`）中正则提取有效 `sessionKey`
pub fn extract_session_key(raw: &str) -> Option<String> {
    static RE_SK: OnceLock<Regex> = OnceLock::new();
    let re = RE_SK.get_or_init(|| Regex::new(r"sk-ant-sid[0-9a-zA-Z_-]{16,}").unwrap());
    re.find(raw).map(|m| m.as_str().to_string())
}

/// PROBE-01：从用户粘贴的 `Copy as cURL` 中白名单安全提取同源浏览器请求头与伴生风控 Cookie（用完即零化，严禁控制字符/引号注入）
#[derive(Debug, Clone, Default)]
pub(crate) struct ExtractedCurlBrowserContext {
    pub user_agent: Option<String>,
    pub sec_ch_ua: Option<String>,
    pub sec_ch_ua_mobile: Option<String>,
    pub sec_ch_ua_platform: Option<String>,
    pub accept_language: Option<String>,
    /// 仅包含白名单伴生安全 Cookie（如 `cf_clearance=...; __cf_bm=...; anthropic-device-id=...`），不含 `sessionKey`
    pub companion_cookies: String,
}

impl ExtractedCurlBrowserContext {
    fn zeroize(&mut self) {
        zeroize_string(&mut self.companion_cookies);
        for s in [
            &mut self.user_agent,
            &mut self.sec_ch_ua,
            &mut self.sec_ch_ua_mobile,
            &mut self.sec_ch_ua_platform,
            &mut self.accept_language,
        ]
        .into_iter()
        .flatten()
        {
            zeroize_string(s);
        }
    }
}

/// 单遍线性解转义 Windows `Copy as cURL (cmd)` 的 caret (`^`) 转义：
/// - 精准还原外层参数起止 `^"...^"` 为 `"..."`，同时将内嵌 `^\^"` / 内层 `^"` 还原为 `\"`（完整保留 RFC 8941 `Sec-Ch-Ua*` 结构化双引号）；
/// - 全程仅预分配单个 `String` 缓冲，避免链式 `.replace()` 在堆上遗留多份未擦除的明文 `sessionKey` / Cookie 副本。
fn unescape_cmd_curl_preserving_quotes(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    let mut in_single_quote = false;
    let mut in_double_quote = false;

    while let Some(ch) = chars.next() {
        if ch == '\'' && !in_double_quote {
            in_single_quote = !in_single_quote;
            out.push(ch);
            continue;
        }
        if in_single_quote {
            out.push(ch);
            continue;
        }
        if ch == '"' {
            in_double_quote = !in_double_quote;
            out.push('"');
            continue;
        }
        if ch == '\\' && chars.peek() == Some(&'"') {
            let _ = chars.next();
            out.push('\\');
            out.push('"');
            continue;
        }
        if ch == '^' {
            match chars.peek().copied() {
                Some('\r') => {
                    let _ = chars.next();
                    if chars.peek() == Some(&'\n') {
                        let _ = chars.next();
                    }
                    out.push(' ');
                }
                Some('\n') => {
                    let _ = chars.next();
                    out.push(' ');
                }
                Some('^') => {
                    let _ = chars.next();
                    out.push('^');
                }
                Some('\\') => {
                    let _ = chars.next();
                    let rest: String = chars.clone().take(2).collect();
                    if rest == "^\"" {
                        let _ = chars.next();
                        let _ = chars.next();
                        out.push('\\');
                        out.push('"');
                    } else {
                        out.push('\\');
                    }
                }
                Some('"') => {
                    let _ = chars.next();
                    let prev_is_arg_start = out
                        .chars()
                        .next_back()
                        .map(|p| p.is_whitespace() || p == '=')
                        .unwrap_or(true);
                    let next_is_arg_end = match chars.peek().copied() {
                        None => true,
                        Some(n) => n.is_whitespace() || n == '\r' || n == '\n',
                    };
                    if !in_double_quote && prev_is_arg_start {
                        in_double_quote = true;
                        out.push('"');
                    } else if in_double_quote && next_is_arg_end {
                        in_double_quote = false;
                        out.push('"');
                    } else {
                        out.push('\\');
                        out.push('"');
                    }
                }
                Some(other) => {
                    let _ = chars.next();
                    out.push(other);
                }
                None => out.push('^'),
            }
            continue;
        }
        out.push(ch);
    }
    out
}

fn sanitize_header_val_strict(val: &str, max_len: usize) -> Option<String> {
    let trimmed = val.trim();
    if trimmed.is_empty() || trimmed.len() > max_len {
        return None;
    }
    let clean: String = trimmed
        .chars()
        .filter(|c| !c.is_control() && *c != '\r' && *c != '\n')
        .collect();
    if clean.is_empty() {
        None
    } else {
        Some(clean)
    }
}

pub(crate) fn extract_browser_context_from_curl(raw: &str) -> ExtractedCurlBrowserContext {
    static RE_HEADER: OnceLock<Regex> = OnceLock::new();
    static RE_COOKIE_B: OnceLock<Regex> = OnceLock::new();
    let mut ctx = ExtractedCurlBrowserContext::default();
    if !raw.to_ascii_lowercase().contains("curl") && !raw.contains("-H ") && !raw.contains("--header") {
        return ctx;
    }
    // 兼容 bash 单引号 -H 'key: val' 与 Windows Chrome/Edge 原生 Copy as cURL (cmd) 的 -H ^"key: ^\^"val^\^"^"（单缓冲解转义并在退出前物理零化）
    let mut normalized = unescape_cmd_curl_preserving_quotes(raw);
    let re_h = RE_HEADER.get_or_init(|| {
        Regex::new(r#"(?i)(?:-H|--header)\s+(?:'([^'\r\n]+)'|"((?:\\.|[^"\\\r\n])+)")"#).unwrap()
    });
    let mut raw_cookie_blobs: Vec<String> = Vec::new();
    for caps in re_h.captures_iter(&normalized) {
        let Some(raw_line) = caps.get(1).or_else(|| caps.get(2)).map(|m| m.as_str()) else {
            continue;
        };
        let mut unescaped = raw_line.replace("\\\"", "\"");
        if let Some((k_raw, v_raw)) = unescaped.split_once(':') {
            let k = k_raw.trim().to_ascii_lowercase();
            let v = v_raw.trim();
            match k.as_str() {
                "user-agent" => ctx.user_agent = sanitize_header_val_strict(v, 256),
                "sec-ch-ua" => ctx.sec_ch_ua = sanitize_header_val_strict(v, 180),
                "sec-ch-ua-mobile" => ctx.sec_ch_ua_mobile = sanitize_header_val_strict(v, 16),
                "sec-ch-ua-platform" => ctx.sec_ch_ua_platform = sanitize_header_val_strict(v, 48),
                "accept-language" => ctx.accept_language = sanitize_header_val_strict(v, 128),
                "cookie" => raw_cookie_blobs.push(v.to_string()),
                _ => {}
            }
        }
        zeroize_string(&mut unescaped);
    }
    let re_b = RE_COOKIE_B.get_or_init(|| {
        Regex::new(r#"(?i)(?:-b|--cookie)\s+(?:'([^'\r\n]+)'|"((?:\\.|[^"\\\r\n])+)")"#).unwrap()
    });
    for caps in re_b.captures_iter(&normalized) {
        if let Some(c_str) = caps.get(1).or_else(|| caps.get(2)).map(|m| m.as_str()) {
            raw_cookie_blobs.push(c_str.to_string());
        }
    }
    zeroize_string(&mut normalized);
    const SAFE_COMPANION_COOKIES: &[&str] = &[
        "cf_clearance",
        "__cf_bm",
        "_cfuvid",
        "anthropic-device-id",
        "ant-did",
        "lastActiveOrg",
        "activitySessionId",
        "CH-prefers-color-scheme",
    ];
    let mut pairs: Vec<String> = Vec::new();
    let mut seen_names = std::collections::HashSet::<String>::new();
    for blob in &raw_cookie_blobs {
        for part in blob.split(';') {
            let Some((ck, cv)) = part.trim().split_once('=') else {
                continue;
            };
            let name = ck.trim();
            let val = cv.trim();
            if val.is_empty()
                || val.len() > 2048
                || val
                    .chars()
                    .any(|c| c.is_control() || matches!(c, ';' | '"' | '\\'))
            {
                continue;
            }
            if SAFE_COMPANION_COOKIES
                .iter()
                .any(|allowed| allowed.eq_ignore_ascii_case(name))
                && seen_names.insert(name.to_ascii_lowercase())
            {
                pairs.push(format!("{name}={val}"));
            }
        }
    }
    ctx.companion_cookies = pairs.join("; ");
    for mut b in raw_cookie_blobs {
        zeroize_string(&mut b);
    }
    for mut p in pairs {
        zeroize_string(&mut p);
    }
    ctx
}

/// 校验代理 URL 格式合法性（仅允许 `http://`、`https://`、`socks5://`、`socks5h://`，拒绝命令注入字符）
pub fn validate_proxy_url(raw: &str) -> Result<String, CloudProbeError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CloudProbeError {
            code: CloudProbeErrorCode::InvalidSkOrProxy,
            http_status: 400,
            message: "代理地址为空".into(),
            retry_after_secs: None,
        });
    }
    let lower = trimmed.to_ascii_lowercase();
    let scheme_ok = lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("socks5://")
        || lower.starts_with("socks5h://");
    let has_illegal = trimmed
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '"' | '\'' | ';' | '|' | '&'));
    if !scheme_ok || has_illegal {
        return Err(CloudProbeError {
            code: CloudProbeErrorCode::InvalidSkOrProxy,
            http_status: 400,
            message: "代理地址格式不合法，仅支持 http:// 或 socks5:// 代理地址".into(),
            retry_after_secs: None,
        });
    }
    Ok(trimmed.to_string())
}

/// 标准 SHA-256 实现（零外部 crate 依赖，用于内存短时 `sk` 冷却指纹，绝不落盘）
pub fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut hex = String::with_capacity(64);
    for word in h {
        hex.push_str(&format!("{word:08x}"));
    }
    hex
}

static COOLDOWN_MAP: OnceLock<Mutex<HashMap<String, Instant>>> = OnceLock::new();

fn cooldown_map() -> &'static Mutex<HashMap<String, Instant>> {
    COOLDOWN_MAP.get_or_init(|| Mutex::new(HashMap::new()))
}

/// 内存 60s 防刷冷却锁（键为 SHA-256 指纹，不存任何明文）
fn check_and_record_cooldown(fingerprint: &str) -> Result<(), CloudProbeError> {
    let mut guard = cooldown_map().lock().unwrap_or_else(|e| e.into_inner());
    let now = Instant::now();
    // 清理过期条目
    guard.retain(|_, ts| now.duration_since(*ts) < Duration::from_secs(COOLDOWN_SECONDS * 2));
    if let Some(prev) = guard.get(fingerprint) {
        let elapsed = now.duration_since(*prev);
        if elapsed < Duration::from_secs(COOLDOWN_SECONDS) {
            let remain = COOLDOWN_SECONDS - elapsed.as_secs();
            return Err(CloudProbeError {
                code: CloudProbeErrorCode::RateLimited,
                http_status: 429,
                message: format!(
                    "同一 sessionKey 需冷却 60 秒以防高频触发风控，请 {remain} 秒后重试"
                ),
                retry_after_secs: Some(remain),
            });
        }
    }
    guard.insert(fingerprint.to_string(), now);
    Ok(())
}

/// 纯本地代理网络不通时撤销冷却，允许用户开启/切好代理后立即重试
fn release_cooldown(fingerprint: &str) {
    let mut guard = cooldown_map().lock().unwrap_or_else(|e| e.into_inner());
    guard.remove(fingerprint);
}

/// PROBE-01：命中 Cloudflare 403 挑战或鉴权拒绝时缩减至 25s 退避冷却（严禁 0s 释放导致无限高频撞盾加重账号风控权重）
fn shorten_cooldown_to_backoff(fingerprint: &str, backoff_secs: u64) {
    let mut guard = cooldown_map().lock().unwrap_or_else(|e| e.into_inner());
    let now = Instant::now();
    let shift = COOLDOWN_SECONDS.saturating_sub(backoff_secs);
    if let Some(adjusted) = now.checked_sub(Duration::from_secs(shift)) {
        guard.insert(fingerprint.to_string(), adjusted);
    }
}

/// 从 `cf-ray` 响应头推导边缘机场码与国家码（AUDIT-01 扩充覆盖全球 200+ Cloudflare 官方 IATA 边缘节点）
pub fn parse_cf_edge_colo(cf_ray: Option<&str>) -> (Option<String>, Option<String>) {
    let Some(ray) = cf_ray else {
        return (None, None);
    };
    let Some(colo) = ray.trim().rsplit('-').next() else {
        return (None, None);
    };
    let upper = colo.to_ascii_uppercase();
    if upper.len() != 3 || !upper.chars().all(|c| c.is_ascii_uppercase()) {
        return (None, None);
    }
    let country = match upper.as_str() {
        // 北美：美国 & 加拿大 & 墨西哥
        "SJC" | "LAX" | "SEA" | "SFO" | "ORD" | "DFW" | "IAD" | "EWR" | "JFK" | "MIA"
        | "ATL" | "DEN" | "PHX" | "BOS" | "IAH" | "MSP" | "SLC" | "PDX" | "SAN" | "LAS"
        | "CLT" | "BNA" | "STL" | "CLE" | "PIT" | "MCI" | "AUS" | "RDU" | "TPA" | "MCO"
        | "IND" | "CMH" | "DTW" | "BWI" | "PHL" | "SMF" | "SAT" | "JAX" | "MEM" | "OMA"
        | "RIC" | "ORF" | "BUF" | "ALB" | "BDL" | "HNL" | "ANC" | "ABQ" | "OKC" | "TUL" => {
            Some("US")
        }
        "SJU" => Some("PR"),
        "YYZ" | "YVR" | "YUL" | "YYC" | "YOW" | "YWG" | "YHZ" | "YXE" => Some("CA"),
        "QRO" | "MEX" | "GDL" | "MTY" => Some("MX"),
        // 亚太
        "NRT" | "KIX" | "HND" | "FUK" | "OKA" | "NGO" | "CTS" => Some("JP"),
        "SIN" => Some("SG"),
        "HKG" => Some("HK"),
        "MFM" => Some("MO"),
        "PEK" | "PVG" | "CAN" | "SZX" | "CTU" | "HGH" | "TSN" | "TAO" | "WUH" | "XIY"
        | "CKG" | "NKG" | "CSX" | "CGO" | "FOC" | "XMN" | "DLC" | "SHE" => Some("CN"),
        "TPE" | "KHH" => Some("TW"),
        "ICN" | "GMP" | "PUS" => Some("KR"),
        "SYD" | "MEL" | "BNE" | "PER" | "ADL" | "CBR" | "HBA" => Some("AU"),
        "AKL" | "CHC" | "WLG" => Some("NZ"),
        "BOM" | "DEL" | "MAA" | "BLR" | "HYD" | "CCU" | "AMD" | "COK" | "NAG" | "PAT" => {
            Some("IN")
        }
        "BKK" | "CNX" | "URT" => Some("TH"),
        "KUL" | "JHB" => Some("MY"),
        "CGK" | "DPS" | "JOG" | "SUB" => Some("ID"),
        "MNL" | "CEB" | "CRK" => Some("PH"),
        "HAN" | "SGN" | "DAD" => Some("VN"),
        // 欧洲
        "LHR" | "MAN" | "EDI" | "BHX" => Some("GB"),
        "FRA" | "MUC" | "DUS" | "TXL" | "BER" | "HAM" | "STR" => Some("DE"),
        "AMS" => Some("NL"),
        "CDG" | "MRS" | "LYS" | "BOD" => Some("FR"),
        "ZRH" | "GVA" => Some("CH"),
        "VIE" => Some("AT"),
        "MAD" | "BCN" => Some("ES"),
        "LIS" => Some("PT"),
        "MXP" | "FCO" | "PMO" => Some("IT"),
        "DUB" | "ORK" => Some("IE"),
        "ARN" | "GOT" => Some("SE"),
        "OSL" => Some("NO"),
        "CPH" => Some("DK"),
        "HEL" => Some("FI"),
        "BRU" => Some("BE"),
        "LUX" => Some("LU"),
        "WAW" => Some("PL"),
        "PRG" => Some("CZ"),
        "BUD" => Some("HU"),
        "OTP" => Some("RO"),
        "SOF" => Some("BG"),
        "ATH" | "SKG" => Some("GR"),
        "ZAG" => Some("HR"),
        "BEG" => Some("RS"),
        "KBP" => Some("UA"),
        "SVO" | "DME" | "LED" | "KJA" | "KHV" | "YEK" => Some("RU"),
        "MSQ" => Some("BY"),
        // 中东 / 非洲 / 拉美
        "IST" | "ADB" => Some("TR"),
        "DXB" | "AUH" => Some("AE"),
        "DOH" => Some("QA"),
        "TLV" | "HFA" => Some("IL"),
        "RUH" | "JED" | "DMM" => Some("SA"),
        "JNB" | "CPT" | "DUR" => Some("ZA"),
        "GRU" | "GIG" | "BSB" | "CNF" | "POA" | "REC" | "FOR" | "CWB" => Some("BR"),
        "EZE" | "COR" | "NQN" => Some("AR"),
        "SCL" => Some("CL"),
        "BOG" | "MDE" => Some("CO"),
        "LIM" => Some("PE"),
        "PTY" => Some("PA"),
        _ => None,
    };
    (Some(upper), country.map(ToString::to_string))
}

/// 从 `/api/organizations` 列表中智能选主：优先含 `chat` 能力的 Claude.ai 聊天主组织，绝不误选 Console API 组织
pub fn select_primary_chat_org(orgs: &[Value]) -> Option<&Value> {
    if orgs.is_empty() {
        return None;
    }
    let mut best: Option<(i32, &Value)> = None;
    for (idx, org) in orgs.iter().enumerate() {
        let caps: Vec<String> = org
            .get("capabilities")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_str().map(|s| s.to_ascii_lowercase()))
                    .collect()
            })
            .unwrap_or_default();
        let has_chat = caps.iter().any(|c| c == "chat");
        let is_api_only =
            !has_chat && caps.iter().any(|c| c == "api" || c == "api_individual");
        let plan_rank = if caps.iter().any(|c| c == "claude_enterprise") {
            70
        } else if caps.iter().any(|c| c == "claude_team" || c == "raven") {
            60
        } else if caps.iter().any(|c| c == "claude_max") {
            40
        } else if caps.iter().any(|c| c == "claude_pro") {
            20
        } else if has_chat {
            10
        } else {
            0
        };
        let chat_bonus = if has_chat {
            1000
        } else if is_api_only {
            -500
        } else {
            0
        };
        let score = chat_bonus + plan_rank * 10 - (idx as i32);
        if best.map(|(s, _)| score > s).unwrap_or(true) {
            best = Some((score, org));
        }
    }
    best.map(|(_, o)| o)
}

#[derive(Debug, Clone, Default)]
pub struct RawHttpResponse {
    pub ok: bool,
    pub status_code: u16,
    pub cf_blocked: bool,
    pub network_error: bool,
    pub cf_ray: Option<String>,
    pub data: Option<Value>,
    pub error_message: Option<String>,
}

fn parse_header_block(raw_headers: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let last_block = raw_headers
        .trim()
        .rsplit("\r\n\r\n")
        .next()
        .or_else(|| raw_headers.trim().rsplit("\n\n").next())
        .unwrap_or("");
    for line in last_block.lines() {
        if let Some((k, v)) = line.split_once(':') {
            map.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    map
}

fn detect_cf_challenge(status_code: u16, headers: &HashMap<String, String>, body: &str) -> bool {
    if headers
        .get("cf-mitigated")
        .map(|v| v.to_ascii_lowercase().contains("challenge"))
        .unwrap_or(false)
    {
        return true;
    }
    if matches!(status_code, 403 | 429 | 503)
        && headers
            .get("server")
            .map(|v| v.to_ascii_lowercase().contains("cloudflare"))
            .unwrap_or(false)
        && headers
            .get("content-type")
            .map(|v| v.to_ascii_lowercase().contains("text/html"))
            .unwrap_or(false)
    {
        // Anthropic API 原生 403/429 响应均为 application/json；凡 Cloudflare 返回 text/html 的 403/429/503（含 Challenge / Error 1020 / Error 1015）一律归为 CF 拦截，严禁误判为账号封禁
        return true;
    }
    let _ = body;
    false
}

/// 构造通过 `curl.exe --config -`（stdin）传入的敏感配置文本，避免在 Windows 进程命令行明文暴露 `sessionKey`、伴生 Cookie 与代理账密
pub(crate) fn build_curl_stdin_config_with_companion(
    session_key: &str,
    companion_cookies: &str,
    proxy_url: Option<&str>,
) -> String {
    fn escape_curl_value(raw: &str) -> String {
        let mut out = String::with_capacity(raw.len());
        for ch in raw.chars() {
            if ch == '\r' || ch == '\n' || ch.is_control() {
                continue;
            }
            if ch == '\\' || ch == '"' {
                out.push('\\');
            }
            out.push(ch);
        }
        out
    }

    let safe_sk = escape_curl_value(session_key);
    let safe_comp = escape_curl_value(companion_cookies.trim());
    let cookie_line = if safe_comp.is_empty() {
        format!("sessionKey={safe_sk}")
    } else {
        format!("{safe_comp}; sessionKey={safe_sk}")
    };
    let mut cfg = format!("header = \"Cookie: {cookie_line}\"\n");
    if let Some(proxy) = proxy_url.map(str::trim).filter(|s| !s.is_empty()) {
        let safe_proxy = escape_curl_value(proxy);
        cfg.push_str(&format!("proxy = \"{safe_proxy}\"\n"));
    }
    cfg
}

#[cfg(test)]
pub(crate) fn build_curl_stdin_config(session_key: &str, proxy_url: Option<&str>) -> String {
    build_curl_stdin_config_with_companion(session_key, "", proxy_url)
}

/// 解析 Windows 系统盘 System32 绝对路径下的原生 `curl.exe`（防 PATH 劫持与非 Schannel TLS 指纹漂移）
#[cfg(windows)]
fn resolve_system32_curl_exe() -> std::path::PathBuf {
    extern "system" {
        fn GetSystemDirectoryW(lp_buffer: *mut u16, u_size: u32) -> u32;
    }
    let mut buf = [0u16; 512];
    let len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) };
    if len > 0 && (len as usize) < buf.len() {
        let dir = String::from_utf16_lossy(&buf[..len as usize]);
        let candidate = std::path::PathBuf::from(dir).join("curl.exe");
        if candidate.exists() {
            return candidate;
        }
    }
    if let Ok(sysroot) = std::env::var("SystemRoot") {
        let candidate = std::path::PathBuf::from(sysroot)
            .join("System32")
            .join("curl.exe");
        if candidate.exists() {
            return candidate;
        }
    }
    std::path::PathBuf::from(r"C:\Windows\System32\curl.exe")
}

/// 通过 Windows 原生 `%SystemRoot%\System32\curl.exe` (Schannel) 发送严格只读 HTTP `GET` 请求（首参 `-q` 禁 `_curlrc`、禁重定向、禁降级，敏感 Cookie 与代理经 stdin 传入）
pub(super) fn curl_readonly_get(
    url: &str,
    session_key: &str,
    browser_ctx: &ExtractedCurlBrowserContext,
    proxy_url: Option<&str>,
    timeout_secs: u64,
) -> RawHttpResponse {
    use std::io::Write;
    use std::process::Stdio;

    const MARKER: &str = "__FD_HTTP_META__";
    #[cfg(windows)]
    let mut cmd = Command::new(resolve_system32_curl_exe());
    #[cfg(not(windows))]
    let mut cmd = Command::new("curl");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let allowed_proto = if is_loopback_base_url(url) {
        "=http,https"
    } else {
        "=https"
    };
    // R2-P1-3：清空宿主机所有代理/旁路/证书/密钥日志环境变量并显式传 `--noproxy ""`，彻底防止残留 NO_PROXY=* 导致 sessionKey 绕过代理裸连发出！
    for env_key in [
        "NO_PROXY",
        "no_proxy",
        "HTTP_PROXY",
        "http_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
        "CURL_CA_BUNDLE",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "SSLKEYLOGFILE",
    ] {
        cmd.env_remove(env_key);
    }
    let ua = browser_ctx
        .user_agent
        .as_deref()
        .unwrap_or(DEFAULT_USER_AGENT);
    let sec_ch_ua = browser_ctx
        .sec_ch_ua
        .as_deref()
        .unwrap_or(DEFAULT_SEC_CH_UA);
    let sec_ch_mobile = browser_ctx.sec_ch_ua_mobile.as_deref().unwrap_or("?0");
    let sec_ch_platform = browser_ctx
        .sec_ch_ua_platform
        .as_deref()
        .unwrap_or("\"Windows\"");
    let accept_lang = browser_ctx
        .accept_language
        .as_deref()
        .unwrap_or("en-US,en;q=0.9");
    // ACC-P0-5 + PROBE-01：首参数必须为 `-q`（--disable），补齐真实/一致的 Sec-Ch-Ua* 与 Sec-Fetch-* 浏览器同源头
    cmd.args([
        "-q",
        "--noproxy",
        "",
        "--proto",
        allowed_proto,
        "--proto-redir",
        "=https",
        "--max-redirs",
        "0",
        "--tlsv1.2",
        "--silent",
        "--show-error",
        "--max-time",
        &timeout_secs.max(3).to_string(),
        "--compressed",
        "--include",
        "--request",
        "GET",
        "--config",
        "-",
        "-H",
        "anthropic-client-platform: web_claude_ai",
        "-H",
        &format!("User-Agent: {ua}"),
        "-H",
        &format!("Sec-Ch-Ua: {sec_ch_ua}"),
        "-H",
        &format!("Sec-Ch-Ua-Mobile: {sec_ch_mobile}"),
        "-H",
        &format!("Sec-Ch-Ua-Platform: {sec_ch_platform}"),
        "-H",
        "Sec-Fetch-Site: same-origin",
        "-H",
        "Sec-Fetch-Mode: cors",
        "-H",
        "Sec-Fetch-Dest: empty",
        "-H",
        "Accept: application/json, text/plain, */*",
        "-H",
        &format!("Accept-Language: {accept_lang}"),
        "-H",
        "Referer: https://claude.ai/",
        "-H",
        "Origin: https://claude.ai",
        "-w",
        &format!("\n{MARKER}%{{http_code}}"),
    ]);
    cmd.arg(url)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(_) => {
            return RawHttpResponse {
                network_error: true,
                error_message: Some("调用系统 curl.exe 失败，请检查代理或网络环境".into()),
                ..Default::default()
            };
        }
    };

    let mut stdin_cfg = build_curl_stdin_config_with_companion(
        session_key,
        &browser_ctx.companion_cookies,
        proxy_url,
    );
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(stdin_cfg.as_bytes());
        let _ = stdin.flush();
    }
    zeroize_string(&mut stdin_cfg);

    let out = match child.wait_with_output() {
        Ok(o) => o,
        Err(_) => {
            return RawHttpResponse {
                network_error: true,
                error_message: Some("等待系统 curl.exe 响应失败，请检查代理或网络环境".into()),
                ..Default::default()
            };
        }
    };

    if !out.status.success() && out.stdout.is_empty() {
        return RawHttpResponse {
            network_error: true,
            error_message: Some("经代理连接上游超时或网络不可达".into()),
            ..Default::default()
        };
    }

    // WIN-DECODE-ALLOW: curl.exe stdout 为远程 HTTPS 原始 HTTP 响应报文（RFC ASCII 响应头 + UTF-8 JSON/HTML 体），
    // 非 Windows OEM 控制台输出，绝不可按系统代码页转码。
    let stdout = String::from_utf8_lossy(&out.stdout);
    let (raw_resp, status_code) = match stdout.rfind(MARKER) {
        Some(idx) => {
            let code = stdout[idx + MARKER.len()..]
                .trim()
                .parse::<u16>()
                .unwrap_or(0);
            (&stdout[..idx], code)
        }
        None => (stdout.as_ref(), 0),
    };

    // BUG-P1-17：稳健拆分多段代理 CONNECT / 重定向响应头与正文（正确处理空正文与正文含空行）
    let (sep, parts): (&str, Vec<&str>) = if raw_resp.contains("\r\n\r\n") {
        ("\r\n\r\n", raw_resp.split("\r\n\r\n").collect())
    } else {
        ("\n\n", raw_resp.split("\n\n").collect())
    };
    let mut header_blocks = 0usize;
    for part in &parts {
        if part.trim_start().to_ascii_uppercase().starts_with("HTTP/") {
            header_blocks += 1;
        } else {
            break;
        }
    }
    let header_part = if header_blocks > 0 {
        parts[..header_blocks].join(sep)
    } else {
        String::new()
    };
    let body_text = if header_blocks == 0 {
        raw_resp.to_string()
    } else if header_blocks < parts.len() {
        parts[header_blocks..].join(sep)
    } else {
        String::new()
    };
    let body_trimmed = body_text.trim();

    let headers = parse_header_block(&header_part);
    let cf_blocked = detect_cf_challenge(status_code, &headers, body_trimmed);
    let data = serde_json::from_str::<Value>(body_trimmed).ok();
    let is_html = !cf_blocked
        && data.is_none()
        && (headers
            .get("content-type")
            .map(|v| v.to_ascii_lowercase().contains("text/html"))
            .unwrap_or(false)
            || body_trimmed.to_ascii_lowercase().starts_with("<!doctype html")
            || body_trimmed.to_ascii_lowercase().starts_with("<html"));

    let redirect_location = headers.get("location").map(|v| v.trim().to_string());
    let redirect_msg = if (300..400).contains(&status_code) {
        let loc_low = redirect_location
            .as_deref()
            .unwrap_or("")
            .to_ascii_lowercase();
        if loc_low.contains("portal.anthropic.com") || loc_low.contains("/verify") {
            Some("上游返回 3xx 重定向至 portal.anthropic.com/verify（账号可能触发官方核验/挂起，已安全中止跳转以防 Cookie 泄露）".into())
        } else if loc_low.contains("/login") {
            Some("上游返回 3xx 重定向至登录页（sessionKey 可能已失效或过期）".into())
        } else {
            Some(format!("上游返回 HTTP {status_code} 重定向（已安全拦截未携带 Cookie 跟随）"))
        }
    } else {
        None
    };

    RawHttpResponse {
        ok: (200..300).contains(&status_code) && !cf_blocked && !is_html,
        status_code,
        cf_blocked,
        network_error: status_code == 0,
        cf_ray: headers.get("cf-ray").cloned(),
        data,
        error_message: if cf_blocked {
            Some("Cloudflare 人机拦截挑战".into())
        } else if redirect_msg.is_some() {
            redirect_msg
        } else if is_html {
            Some("上游返回 HTML 而非 JSON".into())
        } else {
            None
        },
    }
}

/// 纯函数：将多端点 JSON 响应组装为脱敏 `CloudProbeSnapshot`（100% 可单测）
#[allow(clippy::too_many_arguments)]
pub fn assemble_cloud_snapshot(
    orgs_resp: &RawHttpResponse,
    account_resp: Option<&RawHttpResponse>,
    kyc_resp: Option<&RawHttpResponse>,
    usage_resp: Option<&RawHttpResponse>,
    chat_resp: Option<&RawHttpResponse>,
    sub_resp: Option<&RawHttpResponse>,
    portal_resp: Option<&RawHttpResponse>,
    expected_org_prefix8: Option<&str>,
    used_proxy: bool,
    now_ms: i64,
) -> Result<CloudProbeSnapshot, CloudProbeError> {
    if orgs_resp.cf_blocked {
        return Err(CloudProbeError {
            code: CloudProbeErrorCode::CfChallengeOrAuthExpired,
            http_status: 403,
            message: "请求被 Cloudflare 节点拦截盾拦截（非账号封禁），请切换干净节点后重试".into(),
            retry_after_secs: None,
        });
    }
    if orgs_resp.network_error {
        return Err(CloudProbeError {
            code: CloudProbeErrorCode::ProxyOrUpstreamFailed,
            http_status: 502,
            message: orgs_resp
                .error_message
                .clone()
                .unwrap_or_else(|| "代理或上游连接失败，请检查 Clash 是否在线".into()),
            retry_after_secs: None,
        });
    }

    let checked_at_iso = chrono::DateTime::<chrono::Utc>::from_timestamp_millis(now_ms)
        .map(|dt| dt.to_rfc3339())
        .unwrap_or_default();
    let (edge_colo, edge_country) = parse_cf_edge_colo(orgs_resp.cf_ray.as_deref());

    // 处理 401/403：区分实锤 account_banned 与普通凭据过期
    if orgs_resp.status_code == 401 || orgs_resp.status_code == 403 {
        let err_obj = orgs_resp.data.as_ref().and_then(|d| d.get("error"));
        let err_code = err_obj
            .and_then(|e| e.get("details"))
            .and_then(|d| d.get("error_code"))
            .and_then(|v| v.as_str())
            .or_else(|| err_obj.and_then(|e| e.get("message")).and_then(|v| v.as_str()))
            .unwrap_or("");
        let appeals_opt = err_obj.and_then(|e| e.get("details")).and_then(|d| d.get("appeals_redirect_enabled")).and_then(|v| v.as_bool());
        let appeals = appeals_opt.unwrap_or(false);
        let err_code_low = err_code.trim().to_ascii_lowercase();
        if matches!(err_code_low.as_str(), "account_banned" | "account_suspended" | "organization_disabled" | "ban_evasion") {
            // 封号时 /api/organizations 401/403 拿不到新 UUID，必须回填本机当前活跃 expected_org_prefix8
            let fallback_org = expected_org_prefix8.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
            let summary_zh = match (err_code_low.as_str(), appeals_opt) {
                ("organization_disabled", Some(true)) => "当前组织已停用 (organization_disabled · 支持官方申诉)".to_string(),
                ("organization_disabled", _) => "当前组织已停用 (organization_disabled · 组织级限制，可前往官方支持渠道核实)".to_string(),
                (_, Some(true)) => format!("官方实锤账号受限 ({err_code_low} · 返回了申诉跳转标记)"),
                (_, _) => format!("官方实锤账号受限 ({err_code_low} · 如需继续使用可通过官方申诉表单核实)"),
            };
            return Ok(CloudProbeSnapshot {
                verified_at_ms: now_ms,
                checked_at_iso,
                email_masked: None,
                org_id_prefix8: fallback_org,
                plan: "未知".into(),
                merchant_channel: None,
                workspace_geo: None,
                edge_country,
                edge_colo,
                account_age_days: None,
                account_age_hours: None,
                account_created_at: None,
                subscription_age_days: None,
                subscription_age_hours: None,
                subscription_created_at: None, subscription_created_at_source: None,
                subscription_ends_at: None,
                subscription_ends_at_kind: None,
                chat_available: false,
                chat_probe_state: "restricted".into(),
                is_banned: true,
                appeals_redirect_enabled: appeals,
                has_monitoring_notice: false,
                active_flag_types: vec![err_code_low],
                warning_summary_zh: Some(summary_zh),
                persona_kyc_status: None,
                kyc_probe_ok: false,
                persona_kyc_completed_at: None,
                persona_kyc_age_hours: None,
                portal_hold: false,
                portal_state: "banned".into(),
                five_hour_pct: None,
                five_hour_resets_at: None,
                seven_day_pct: None,
                seven_day_resets_at: None,
                warnings: Vec::new(),
            });
        }

        return Err(CloudProbeError {
            code: CloudProbeErrorCode::CfChallengeOrAuthExpired,
            http_status: 403,
            message: "sessionKey 无效或已过期（未命中 account_banned，未必代表封号），请在浏览器刷新后重新复制"
                .into(),
            retry_after_secs: None,
        });
    }

    if !orgs_resp.ok {
        return Err(CloudProbeError {
            code: CloudProbeErrorCode::ProxyOrUpstreamFailed,
            http_status: 502,
            message: orgs_resp
                .error_message
                .clone()
                .unwrap_or_else(|| format!("上游返回异常状态码 HTTP {}", orgs_resp.status_code)),
            retry_after_secs: None,
        });
    }

    let orgs_arr = orgs_resp
        .data
        .as_ref()
        .and_then(|v| v.as_array())
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let primary_org = select_primary_chat_org(orgs_arr);
    let org_uuid = primary_org
        .and_then(|o| o.get("uuid"))
        .and_then(|v| v.as_str());
    let org_id_prefix8 = org_uuid.map(|u| u.chars().take(8).collect::<String>().to_ascii_lowercase());

    // 防串号保护
    if let (Some(expected), Some(actual)) = (
        expected_org_prefix8.filter(|s| !s.trim().is_empty()),
        org_id_prefix8.as_deref(),
    ) {
        if !expected.eq_ignore_ascii_case(actual) {
            return Err(CloudProbeError {
                code: CloudProbeErrorCode::OrgMismatch,
                http_status: 409,
                message: format!(
                    "检测到浏览器登录账号（组织 {actual}）与本机 CLI 主号（组织 {expected}）不一致，已阻止覆写以防串号"
                ),
                retry_after_secs: None,
            });
        }
    }

    let acct_data = account_resp.and_then(|r| if r.ok { r.data.as_ref() } else { None });
    let email_masked = acct_data
        .and_then(|a| {
            a.get("email_address")
                .or_else(|| a.get("email"))
                .and_then(|v| v.as_str())
        })
        .map(mask_email_readable);

    let matched_membership_org = acct_data
        .and_then(|a| a.get("memberships"))
        .and_then(|m| m.as_array())
        .and_then(|arr| {
            arr.iter()
                .filter_map(|m| m.get("organization"))
                .find(|o| o.get("uuid").and_then(|v| v.as_str()) == org_uuid)
        });

    let workspace_geo = matched_membership_org
        .and_then(|o| o.get("default_workspace_geo"))
        .and_then(|v| v.as_str())
        .or_else(|| {
            primary_org
                .and_then(|o| o.get("default_workspace_geo"))
                .and_then(|v| v.as_str())
        })
        .map(|s| s.trim().to_ascii_uppercase())
        .filter(|s| !s.is_empty());

    let sub_data = sub_resp.and_then(|r| if r.ok { r.data.as_ref() } else { None });
    let plan = {
        let caps_joined = primary_org
            .and_then(|o| o.get("capabilities"))
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_str())
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .unwrap_or_default();
        let tier = primary_org
            .and_then(|o| o.get("rate_limit_tier"))
            .and_then(|v| v.as_str())
            .or_else(|| {
                sub_data
                    .and_then(|s| s.get("rate_limit_tier"))
                    .and_then(|v| v.as_str())
            });
        let raven = primary_org
            .and_then(|o| o.get("raven_type"))
            .and_then(|v| v.as_str());
        normalize_plan_label(Some(&caps_joined), raven, tier).unwrap_or_else(|| "Free".into())
    };

    let merchant_channel = format_merchant_channel(
        primary_org
            .and_then(|o| o.get("billing_type"))
            .and_then(|v| v.as_str())
            .or_else(|| {
                sub_data
                    .and_then(|s| s.get("billing_type"))
                    .and_then(|v| v.as_str())
            }),
        primary_org
            .and_then(|o| o.get("merchant_of_record"))
            .and_then(|v| v.as_str())
            .or_else(|| {
                sub_data
                    .and_then(|s| s.get("merchant_of_record"))
                    .and_then(|v| v.as_str())
            }),
    );

    let parse_hours = |iso: Option<&str>| -> Option<u64> {
        let dt = DateTime::parse_from_rfc3339(iso?).ok()?;
        let elapsed = crate::config::elapsed_ms_checked(dt.timestamp_millis(), now_ms)?;
        Some(elapsed / 3_600_000)
    };
    let account_created_at = acct_data
        .and_then(|a| a.get("created_at"))
        .and_then(|v| v.as_str())
        .or_else(|| {
            primary_org
                .and_then(|o| o.get("created_at"))
                .and_then(|v| v.as_str())
        })
        .map(ToString::to_string);
    let account_age_hours = parse_hours(account_created_at.as_deref());
    let account_age_days = account_age_hours.map(|h| h / 24);
    let is_free_plan = plan.eq_ignore_ascii_case("Free");
    let subscription_created_at = (!is_free_plan)
        .then(|| super::subscription_label::extract_subscription_created_at(sub_data))
        .flatten();
    let subscription_created_at_source = subscription_created_at.as_ref().map(|_| {
        super::subscription_label::SUBSCRIPTION_CREATED_AT_SOURCE_CURRENT_PERIOD.to_string()
    });
    let subscription_age_hours = parse_hours(subscription_created_at.as_deref());
    let subscription_age_days = subscription_age_hours.map(|h| h / 24);
    let (subscription_ends_at, subscription_ends_at_kind) = if is_free_plan { (None, None) } else {
        super::subscription_label::extract_subscription_end_date(sub_data)
    };

    // 官方 4 大风控标记槽位 + active_flags
    let mut active_flag_types: Vec<String> = Vec::new();
    let check_truthy = |field: &str| -> bool {
        let v1 = primary_org.and_then(|o| o.get(field));
        let v2 = matched_membership_org.and_then(|o| o.get(field));
        [v1, v2].into_iter().flatten().any(|v| match v {
            Value::Null => false,
            Value::Bool(b) => *b,
            Value::String(s) => !s.trim().is_empty(),
            Value::Array(a) => !a.is_empty(),
            Value::Object(m) => !m.is_empty(),
            Value::Number(_) => true,
        })
    };
    let mut warning_parts_zh: Vec<String> = Vec::new();
    if check_truthy("monitoring_notice") {
        active_flag_types.push("monitoring_notice".into());
        warning_parts_zh.push("后台观察标".into());
    }
    if check_truthy("billing_issue") {
        active_flag_types.push("billing_issue".into());
        warning_parts_zh.push("账单异常".into());
    }
    if check_truthy("subscription_pause") {
        active_flag_types.push("subscription_pause".into());
        warning_parts_zh.push("订阅暂停".into());
    }
    if check_truthy("access_block") {
        active_flag_types.push("access_block".into());
        warning_parts_zh.push("访问封锁".into());
    }
    if let Some(reason) = primary_org
        .and_then(|o| o.get("api_disabled_reason"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("out_of_credits"))
    {
        let key = format!("api_disabled:{reason}");
        if !active_flag_types.iter().any(|x| x == &key) {
            active_flag_types.push(key);
            warning_parts_zh.push(format!("API 受限({reason})"));
        }
    }
    if check_truthy("billable_usage_paused_until")
        && !active_flag_types.iter().any(|x| x == "billable_usage_paused") {
            active_flag_types.push("billable_usage_paused".into());
            warning_parts_zh.push("计费额度暂停".into());
        }
    if let Some(flags) = primary_org
        .and_then(|o| o.get("active_flags"))
        .and_then(|v| v.as_array())
    {
        // ACC-P1-2：改用反向白名单（仅忽略明确无害的运营/功能灰度标，其余所有未知非空 active_flags 一律保留预警，防新增风控标漏检）
        let is_benign_marketing_flag = |low: &str| -> bool {
            low.is_empty()
                || low.starts_with("beta_")
                || low.starts_with("feature_")
                || low.starts_with("experiment_")
                || low.starts_with("promo_")
                || low.starts_with("onboarding")
                || low.starts_with("welcome")
                || low.starts_with("marketing")
                || low.starts_with("early_access")
                || low.contains("artifact")
                || low.contains("newsletter")
        };
        for flag in flags {
            let ftype = flag
                .as_str()
                .or_else(|| flag.get("type").and_then(|v| v.as_str()))
                .or_else(|| flag.get("name").and_then(|v| v.as_str()))
                .unwrap_or("")
                .trim();
            let lower = ftype.to_ascii_lowercase();
            if !is_benign_marketing_flag(&lower) && !active_flag_types.iter().any(|x| x == ftype) {
                active_flag_types.push(ftype.to_string());
                warning_parts_zh.push(format!("风控标记({ftype})"));
            }
        }
    }

    // KYC 状态（接口非网络超时返回 4xx/5xx 时如实预警，不静默假绿）
    let kyc_probe_ok = kyc_resp
        .map(|kr| kr.ok || (!kr.network_error && !kr.cf_blocked && kr.status_code == 404))
        .unwrap_or(false);
    let kyc_data = kyc_resp.and_then(|r| if r.ok { r.data.as_ref() } else { None });
    if let Some(kr) = kyc_resp {
        if !kr.ok && !kr.network_error && !kr.cf_blocked && kr.status_code != 404 {
            warning_parts_zh.push(format!("KYC 状态接口返回 HTTP {}（待复核）", kr.status_code));
        }
    }
    let persona_kyc_status = kyc_data
        .and_then(|k| k.get("status"))
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase());
    let kyc_is_blocked =
        crate::account_audit::disambiguate::is_kyc_blocked_status(persona_kyc_status.as_deref());
    if kyc_is_blocked {
        if let Some(ref st) = persona_kyc_status {
            let key = format!("kyc_{st}");
            if !active_flag_types.iter().any(|x| x == &key) {
                active_flag_types.push(key);
                warning_parts_zh.push(format!("KYC 待核验/受限({st})"));
            }
        }
    }
    // P1-C3：has_monitoring_notice 仅统计非 kyc_* 的静默风控/观察标，防止 KYC 阻塞态被当成观察标重复扣 -10
    let has_monitoring_notice = active_flag_types
        .iter()
        .any(|f| !f.starts_with("kyc_"));
    let warning_summary_zh = if warning_parts_zh.is_empty() {
        None
    } else {
        Some(warning_parts_zh.join(" · "))
    };
    let persona_kyc_completed_at = kyc_data
        .and_then(|k| k.get("completed_at").or_else(|| k.get("completedAt")))
        .and_then(|v| v.as_str())
        .map(ToString::to_string);
    let persona_kyc_age_hours = persona_kyc_completed_at
        .as_deref()
        .and_then(|iso| DateTime::parse_from_rfc3339(iso).ok())
        .and_then(|dt| crate::config::elapsed_ms_checked(dt.timestamp_millis(), now_ms))
        .map(|elapsed| elapsed / 3_600_000);

    // Portal 挂起状态（严格遵循不造假绿灯原则：多路探测响应体与错误码，接口不可达/无 hold_notice 诚实返回 unknown 而非 clear）
    let resp_signals_portal_hold = |resp: Option<&RawHttpResponse>| -> bool {
        let Some(r) = resp else {
            return false;
        };
        if let Some(ref msg) = r.error_message {
            let lm = msg.to_ascii_lowercase();
            if lm.contains("portal.anthropic.com/verify")
                || lm.contains("can't receive replies")
                || lm.contains("verification_required")
            {
                return true;
            }
        }
        if let Some(ref d) = r.data {
            if let Some(obj) = d.as_object() {
                if let Some(hn) = obj.get("hold_notice") {
                    if !hn.is_null() {
                        return true;
                    }
                }
            }
            if let Ok(s) = serde_json::to_string(d) {
                let ls = s.to_ascii_lowercase();
                if ls.contains("portal.anthropic.com/verify")
                    || ls.contains("can't receive replies")
                    || ls.contains("verification_required")
                    || ls.contains("account_restricted")
                {
                    return true;
                }
            }
        }
        false
    };

    let multi_resp_portal_hold = resp_signals_portal_hold(portal_resp)
        || resp_signals_portal_hold(chat_resp)
        || resp_signals_portal_hold(Some(orgs_resp))
        || resp_signals_portal_hold(account_resp)
        || resp_signals_portal_hold(kyc_resp);

    let (portal_hold, portal_state) = if multi_resp_portal_hold {
        (true, "hold".into())
    } else {
        match portal_resp.and_then(|r| {
            if r.ok {
                r.data.as_ref().and_then(|d| d.as_object())
            } else {
                None
            }
        }) {
            Some(obj) if obj.contains_key("hold_notice") => {
                if obj.get("hold_notice").map(|v| v.is_null()).unwrap_or(true) {
                    (false, "clear".into())
                } else {
                    (true, "hold".into())
                }
            }
            // 接口 404/不可达/返回 HTML 或不含 hold_notice 字段时，绝不伪造 clear 绿灯
            _ => (false, "unknown".into()),
        }
    };

    let mut warnings: Vec<String> = Vec::new();

    // P0-5：区分「明确受限（非网络错、非 CF 盾的 3xx/400/401/403/451）」与「探针受网络/CF/5xx 波动未完成 (unknown)」，
    // 绝不将瞬时超时或 CF 限流误判为半封号致命熔断 (≤15 分)，同时如实附带提示
        let (chat_available, chat_probe_state) = match chat_resp {
        Some(r) if r.ok => (true, "ok".to_string()),
        Some(r)
            if !r.network_error
                && !r.cf_blocked
                && ((matches!(r.status_code, 400 | 403 | 451) && r.data.is_some())
                    || ((300..400).contains(&r.status_code)
                        && !r
                            .error_message
                            .as_deref()
                            .is_some_and(|m| m.contains("登录页")))) =>
        {
            (false, "restricted".to_string())
        }
        _ => {
            warnings.push("对话域接口本次探测受网络/CF/服务端波动未完成（已按未知放行，未误判为封号）".into());
            (true, "unknown".to_string())
        }
    };

    // 实时用量窗口（过滤 NaN/Inf 并钳位 0..=100，同步执行物理上界 Fail-Closed 校验防异常上游载荷污染缓存）
    let usage_data = usage_resp.and_then(|r| if r.ok { r.data.as_ref() } else { None });
    let raw_five_pct = usage_data
        .and_then(|u| u.get("five_hour"))
        .and_then(|f| f.get("utilization"))
        .and_then(|v| v.as_f64())
        .filter(|v| v.is_finite())
        .map(|v| v.clamp(0.0, 100.0));
    let raw_five_resets = usage_data
        .and_then(|u| u.get("five_hour"))
        .and_then(|f| f.get("resets_at"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let raw_seven_pct = usage_data
        .and_then(|u| u.get("seven_day"))
        .and_then(|f| f.get("utilization"))
        .and_then(|v| v.as_f64())
        .filter(|v| v.is_finite())
        .map(|v| v.clamp(0.0, 100.0));
    let raw_seven_resets = usage_data
        .and_then(|u| u.get("seven_day"))
        .and_then(|f| f.get("resets_at"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

    let five_oob = super::statusline_bridge::is_quota_reset_out_of_bounds(
        raw_five_resets.as_deref(),
        now_ms,
        super::statusline_bridge::FIVE_HOUR_MAX_FUTURE_MS,
    );
    let seven_oob = super::statusline_bridge::is_quota_reset_out_of_bounds(
        raw_seven_resets.as_deref(),
        now_ms,
        super::statusline_bridge::SEVEN_DAY_MAX_FUTURE_MS,
    );
    let (five_hour_pct, five_hour_resets_at, seven_day_pct, seven_day_resets_at) =
        if is_free_plan {
            (None, None, None, None)
        } else if five_oob || seven_oob {
            warnings.push("云端额度窗口返回了超出物理上界或畸形的重置时间，已拦截本次异常额度样本".into());
            (None, None, None, None)
        } else {
            (raw_five_pct, raw_five_resets, raw_seven_pct, raw_seven_resets)
        };

    if !used_proxy {
        warnings.push("未指定独立代理节点，当前请求走了默认出口，建议传入个人固定干净代理".into());
    }

    Ok(CloudProbeSnapshot {
        verified_at_ms: now_ms,
        checked_at_iso,
        email_masked,
        org_id_prefix8,
        plan,
        merchant_channel,
        workspace_geo,
        edge_country,
        edge_colo,
        account_age_days,
        account_age_hours,
        account_created_at,
        subscription_age_days,
        subscription_age_hours,
        subscription_created_at, subscription_created_at_source,
        subscription_ends_at,
        subscription_ends_at_kind,
        chat_available,
        chat_probe_state,
        is_banned: false,
        appeals_redirect_enabled: false,
        has_monitoring_notice,
        active_flag_types,
        warning_summary_zh,
        persona_kyc_status,
        kyc_probe_ok,
        persona_kyc_completed_at,
        persona_kyc_age_hours,
        portal_hold,
        portal_state,
        five_hour_pct,
        five_hour_resets_at,
        seven_day_pct,
        seven_day_resets_at,
        warnings,
    })
}

/// 判断目标基准 URL 是否为本机回环测试地址（仅限 127.0.0.1 / localhost / [::1]，严禁匹配外域伪造前缀）
fn is_loopback_base_url(url: &str) -> bool {
    let lower = url.trim().to_ascii_lowercase();
    let rest = if let Some(r) = lower.strip_prefix("http://") {
        r
    } else if let Some(r) = lower.strip_prefix("https://") {
        r
    } else {
        return false;
    };
    for host in ["127.0.0.1", "localhost", "[::1]"] {
        if let Some(after) = rest.strip_prefix(host) {
            if after.is_empty() || after.starts_with(':') || after.starts_with('/') {
                return true;
            }
        }
    }
    false
}

const RECENT_SNAPSHOT_TTL_SECS: u64 = 90;

static RECENT_SNAPSHOT_CACHE: OnceLock<Mutex<HashMap<String, (Instant, CloudProbeSnapshot)>>> =
    OnceLock::new();

fn recent_snapshot_cache() -> &'static Mutex<HashMap<String, (Instant, CloudProbeSnapshot)>> {
    RECENT_SNAPSHOT_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn lookup_recent_snapshot(cache_key: &str) -> Option<CloudProbeSnapshot> {
    let mut guard = recent_snapshot_cache()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let now = Instant::now();
    guard.retain(|_, (ts, _)| now.duration_since(*ts) < Duration::from_secs(RECENT_SNAPSHOT_TTL_SECS));
    guard.get(cache_key).map(|(_, snap)| snap.clone())
}

fn store_recent_snapshot(cache_key: &str, snap: &CloudProbeSnapshot) {
    let mut guard = recent_snapshot_cache()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let now = Instant::now();
    guard.retain(|_, (ts, _)| now.duration_since(*ts) < Duration::from_secs(RECENT_SNAPSHOT_TTL_SECS));
    if guard.len() >= 32 {
        if let Some(oldest_key) = guard
            .iter()
            .min_by_key(|(_, (ts, _))| *ts)
            .map(|(k, _)| k.clone())
        {
            guard.remove(&oldest_key);
        }
    }
    guard.insert(cache_key.to_string(), (now, snap.clone()));
}

/// 异步执行按需只读云端核验（明文 `sessionKey` 用完即焚，支持整段 `Copy as cURL`）
pub async fn probe_session_key_readonly(
    raw_input: &str,
    opts: CloudProbeOptions,
) -> Result<CloudProbeSnapshot, CloudProbeError> {
    let mut sk = extract_session_key(raw_input).ok_or_else(|| CloudProbeError {
        code: CloudProbeErrorCode::InvalidSkOrProxy,
        http_status: 400,
        message: "未识别到有效的 sessionKey（需包含 sk-ant-sid...）".into(),
        retry_after_secs: None,
    }).inspect_err(|e| { super::obs::note_probe_err(e); })?;
    let mut browser_ctx = extract_browser_context_from_curl(raw_input);

    let mut validated_proxy = match opts.proxy_url.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(p) => match validate_proxy_url(p) {
            Ok(vp) => Some(vp),
            Err(err) => {
                zeroize_string(&mut sk);
                browser_ctx.zeroize();
                return super::obs::tap_probe_err(Err(err));
            }
        },
        None => None,
    };

    let base_url = opts
        .base_url
        .unwrap_or_else(|| DEFAULT_BASE_URL.to_string())
        .trim_end_matches('/')
        .to_string();

    // ACC-P0-5：生产构建强制锁死仅允许访问官方 https://claude.ai，杜绝向任意第三方/明文 HTTP 发送 sessionKey
    #[cfg(not(test))]
    if !base_url.eq_ignore_ascii_case(DEFAULT_BASE_URL) {
        zeroize_string(&mut sk);
        browser_ctx.zeroize();
        if let Some(ref mut p) = validated_proxy {
            zeroize_string(p);
        }
        return super::obs::tap_probe_err(Err(CloudProbeError {
            code: CloudProbeErrorCode::InvalidSkOrProxy,
            http_status: 400,
            message: "安全保护：生产态仅允许向官方 https://claude.ai 发起只读核验".into(),
            retry_after_secs: None,
        }));
    }

    // 方案 A 硬防线：访问真实外部域名时强制要求本机代理非空，严禁通过本机真实公网 IP 裸连 claude.ai 发送 sessionKey
    if validated_proxy.is_none() && !is_loopback_base_url(&base_url) {
        zeroize_string(&mut sk);
        browser_ctx.zeroize();
        return super::obs::tap_probe_err(Err(CloudProbeError {
            code: CloudProbeErrorCode::InvalidSkOrProxy,
            http_status: 400,
            message: "代理未在线或未提供本机代理地址，已拒绝裸连 claude.ai（严禁直接通过本机真实公网 IP 发送 sessionKey）。请先启动并确保 Clash Verge 在线后再重试。".into(),
            retry_after_secs: None,
        }));
    }

    let fingerprint = sha256_hex(sk.as_bytes());
    let expected_org_norm = opts
        .expected_org_prefix8
        .as_deref()
        .map(str::trim)
        .unwrap_or("")
        .to_ascii_lowercase();
    let cache_key = sha256_hex(
        format!(
            "{fingerprint}|{}|{base_url}|{expected_org_norm}",
            validated_proxy.as_deref().unwrap_or("")
        )
        .as_bytes(),
    );

    // PROBE-01：二次确认切号覆盖等 bypass_cooldown 路径在 90s 内直接复用刚拿到的脱敏快照，0 次重复 HTTP 请求防连撞 Cloudflare
    if opts.bypass_cooldown {
        if let Some(cached) = lookup_recent_snapshot(&cache_key) {
            zeroize_string(&mut sk);
            browser_ctx.zeroize();
            if let Some(ref mut p) = validated_proxy {
                zeroize_string(p);
            }
            return Ok(cached);
        }
    } else if let Err(err) = super::obs::tap_probe_err(check_and_record_cooldown(&fingerprint)) {
        zeroize_string(&mut sk);
        browser_ctx.zeroize();
        if let Some(ref mut p) = validated_proxy {
            zeroize_string(p);
        }
        return Err(err);
    }

    let timeout_secs = opts.timeout_secs.unwrap_or(15);
    let expected_org = opts.expected_org_prefix8.clone();

    let result = tokio::task::spawn_blocking(move || {
        // ACC-P1-5 + PROBE-01：通过 Drop 守卫确保不论成功、提前返回还是 panic，sk、伴生 Cookie 与代理账密堆内存均被零化擦除
        struct SecretDropGuard {
            sk: String,
            proxy: Option<String>,
            browser_ctx: ExtractedCurlBrowserContext,
        }
        impl Drop for SecretDropGuard {
            fn drop(&mut self) {
                zeroize_string(&mut self.sk);
                if let Some(ref mut p) = self.proxy {
                    zeroize_string(p);
                }
                self.browser_ctx.zeroize();
            }
        }
        let guard = SecretDropGuard {
            sk,
            proxy: validated_proxy.take(),
            browser_ctx,
        };
        let validated_proxy_present = guard.proxy.is_some();
        let sk = guard.sk.as_str();
        let proxy_ref = guard.proxy.as_deref();
        let ctx_ref = &guard.browser_ctx;
        let pacing_ms = if is_loopback_base_url(&base_url) { 10 } else { 180 };

        let orgs_resp = super::obs::get_logged(
            &format!("{base_url}/api/organizations"),
            sk,
            ctx_ref,
            proxy_ref,
            timeout_secs,
        );

        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);

        // 若组织接口未 200，立即中止（绝不继续发多余请求），并立即焚毁 sk
        if !orgs_resp.ok {
            return assemble_cloud_snapshot(
                &orgs_resp,
                None,
                None,
                None,
                None,
                None,
                None,
                expected_org.as_deref(),
                proxy_ref.is_some(),
                now_ms,
            );
        }

        // 先做一次防串号早停校验：如不一致绝不继续查后续子接口
        let orgs_arr = orgs_resp
            .data
            .as_ref()
            .and_then(|v| v.as_array())
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let primary_org = select_primary_chat_org(orgs_arr);
        let org_uuid = primary_org
            .and_then(|o| o.get("uuid"))
            .and_then(|v| v.as_str())
            .map(ToString::to_string);
        let actual_prefix = org_uuid
            .as_deref()
            .map(|u| u.chars().take(8).collect::<String>().to_ascii_lowercase());
        if let (Some(exp), Some(act)) = (
            expected_org.as_deref().filter(|s| !s.trim().is_empty()),
            actual_prefix.as_deref(),
        ) {
            if !exp.eq_ignore_ascii_case(act) {
                return Err(CloudProbeError {
                    code: CloudProbeErrorCode::OrgMismatch,
                    http_status: 409,
                    message: format!(
                        "检测到浏览器登录账号（组织 {act}）与本机 CLI 主号（组织 {exp}）不一致，已阻止覆写以防串号"
                    ),
                    retry_after_secs: None,
                });
            }
        }

        // PROBE-01：彻底取消 6 个独立 curl.exe 瞬时并发爆发（避免无 HTTP/2 连接复用的 6 路 TLS 握手撞 Cloudflare 速率墙），
        // 改为带 180ms 温和间隔的单线程顺序只读请求；任一步遭遇 cf_blocked 立即短路停手！
        let is_free = primary_org
            .and_then(|o| o.get("billing_type"))
            .and_then(|v| v.as_str())
            .map(|b| b.eq_ignore_ascii_case("none"))
            .unwrap_or(false);
        let enc_org = org_uuid
            .as_deref()
            .map(|oid| urlencoding::encode(oid).into_owned());

        std::thread::sleep(Duration::from_millis(pacing_ms));
        let account_resp = super::obs::get_logged(
            &format!("{base_url}/api/account"),
            sk,
            ctx_ref,
            proxy_ref,
            timeout_secs,
        );
        let is_sub_auth_or_cf_abort = |r: &RawHttpResponse| -> bool {
            r.cf_blocked
                || r.status_code == 401
                || ((300..400).contains(&r.status_code)
                    && r.error_message
                        .as_deref()
                        .is_some_and(|m| m.contains("登录页")))
        };
        let mut cf_short_circuit = is_sub_auth_or_cf_abort(&account_resp);

        let mut next_scoped_get = |url: String| -> Option<RawHttpResponse> {
            if cf_short_circuit {
                return None;
            }
            std::thread::sleep(Duration::from_millis(pacing_ms));
            let resp = super::obs::get_logged(&url, sk, ctx_ref, proxy_ref, timeout_secs);
            if is_sub_auth_or_cf_abort(&resp) {
                cf_short_circuit = true;
            }
            Some(resp)
        };

        let kyc_resp = enc_org
            .as_ref()
            .and_then(|enc| next_scoped_get(format!("{base_url}/api/organizations/{enc}/kyc_status")));
        let usage_resp = enc_org
            .as_ref()
            .and_then(|enc| next_scoped_get(format!("{base_url}/api/organizations/{enc}/usage")));
        let chat_resp = enc_org.as_ref().and_then(|enc| {
            next_scoped_get(format!(
                "{base_url}/api/organizations/{enc}/chat_conversations?limit=1"
            ))
        });
        let sub_resp = if !is_free {
            enc_org.as_ref().and_then(|enc| {
                next_scoped_get(format!(
                    "{base_url}/api/organizations/{enc}/subscription_details"
                ))
            })
        } else {
            None
        };
        let portal_resp = enc_org.as_ref().and_then(|enc| {
            next_scoped_get(format!(
                "{base_url}/edge-api/organizations/{enc}/billing_portal"
            ))
        });

        // 用完即焚：退出闭包时 SecretDropGuard::drop 自动覆写清零 sk、伴生 Cookie 与代理账密堆内存
        drop(guard);

        // Zone-B P2-3：若后续子接口中途撞上 Cloudflare 403 盾短路，返回 CfChallengeOrAuthExpired 进 25s 退避并保护本地已有完整快照不被残缺结果覆写
        if cf_short_circuit {
            return Err(CloudProbeError {
                code: CloudProbeErrorCode::CfChallengeOrAuthExpired,
                http_status: 403,
                message: "子接口触发 Cloudflare 安全验证挑战，已停止后续请求并保留原完整快照；建议在浏览器 Network 右键请求选择 Copy as cURL 携带 cf_clearance 后重试。".into(),
                retry_after_secs: Some(CF_CHALLENGE_BACKOFF_SECONDS),
            });
        }

        assemble_cloud_snapshot(
            &orgs_resp,
            Some(&account_resp),
            kyc_resp.as_ref(),
            usage_resp.as_ref(),
            chat_resp.as_ref(),
            sub_resp.as_ref(),
            portal_resp.as_ref(),
            expected_org.as_deref(),
            validated_proxy_present,
            now_ms,
        )
    })
    .await.inspect_err(|e| super::obs::swallow("cloud_probe_task_join_failed", Err::<(), _>(e)))
    .map_err(|_| CloudProbeError {
        code: CloudProbeErrorCode::ProxyOrUpstreamFailed,
        http_status: 502,
        message: "云端核验异步任务中断".into(),
        retry_after_secs: None,
    })?;

    match result {
        Ok(ref snap) => {
            store_recent_snapshot(&cache_key, snap);
        }
        Err(ref e) => match super::obs::note_probe_err(e) {
            // 纯本地代理断流/超时：释放冷却以便用户开启或切节点后立即重试
            CloudProbeErrorCode::ProxyOrUpstreamFailed => {
                release_cooldown(&fingerprint);
            }
            // PROBE-01：命中 Cloudflare 403 挑战或会话失效时保留 25s 退避锁（禁止 0s 释放引发连点刷盾）
            CloudProbeErrorCode::CfChallengeOrAuthExpired => {
                shorten_cooldown_to_backoff(&fingerprint, CF_CHALLENGE_BACKOFF_SECONDS);
            }
            _ => {}
        },
    }

    result
}

/// 显式清零内存中的敏感字符串（防止残留堆内存）
pub(crate) fn zeroize_string(s: &mut String) {
    unsafe {
        let bytes = s.as_bytes_mut();
        for b in bytes.iter_mut() {
            std::ptr::write_volatile(b, 0);
        }
    }
    s.clear();
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn extract_sk_from_raw_and_copy_as_curl() {
        let curl_str = "curl 'https://claude.ai/api/organizations' -H 'cookie: cf_clearance=abc; sessionKey=sk-ant-sid01-DemoOnlyExampleToken9942a8f1; other=1'";
        assert_eq!(
            extract_session_key(curl_str).as_deref(),
            Some("sk-ant-sid01-DemoOnlyExampleToken9942a8f1")
        );
        assert!(extract_session_key("invalid-token").is_none());
    }

    #[test]
    fn sha256_matches_standard_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn select_primary_chat_org_skips_console_api_org() {
        let orgs = vec![
            json!({
                "uuid": "11111111-api-only",
                "capabilities": ["api", "api_individual"],
                "api_disabled_reason": "out_of_credits"
            }),
            json!({
                "uuid": "7aacf131-chat-main",
                "capabilities": ["chat", "claude_pro"],
                "billing_type": "stripe_subscription"
            }),
        ];
        let picked = select_primary_chat_org(&orgs).unwrap();
        assert_eq!(
            picked.get("uuid").and_then(|v| v.as_str()),
            Some("7aacf131-chat-main")
        );
    }

    #[test]
    fn org_mismatch_blocks_overwrite() {
        let orgs_resp = RawHttpResponse {
            ok: true,
            status_code: 200,
            cf_ray: Some("8f123456-SYD".into()),
            data: Some(json!([{
                "uuid": "bbbbbbbb-9999-8888-7777-666655554444",
                "capabilities": ["chat", "claude_pro"]
            }])),
            ..Default::default()
        };
        let err = assemble_cloud_snapshot(
            &orgs_resp,
            None,
            None,
            None,
            None,
            None,
            None,
            Some("7aacf131"),
            true,
            1_795_500_000_000,
        )
        .unwrap_err();
        assert_eq!(err.code, CloudProbeErrorCode::OrgMismatch);
        assert!(err.message.contains("串号"));
    }

    #[test]
    fn assemble_snapshot_detects_banned_and_appeals() {
        let banned_resp = RawHttpResponse {
            ok: false,
            status_code: 403,
            cf_ray: Some("8f123456-SJC".into()),
            data: Some(json!({
                "error": {
                    "type": "permission_error",
                    "message": "account_banned",
                    "details": {
                        "error_code": "account_banned",
                        "appeals_redirect_enabled": true
                    }
                }
            })),
            ..Default::default()
        };
        let snap = assemble_cloud_snapshot(
            &banned_resp,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            true,
            1_795_500_000_000,
        )
        .unwrap();
        assert!(snap.is_banned);
        assert!(snap.appeals_redirect_enabled);
        assert!(!snap.chat_available);
    }

    #[test]
    fn curl_stdin_config_keeps_secrets_escaped_and_strips_newlines() {
        let cfg = build_curl_stdin_config(
            "sk-ant-sid01-abc\r\nurl = \"https://evil.com\"",
            Some("http://user:p\"w@127.0.0.1:7897\n--output evil"),
        );
        // 严格只有两行配置，不可注入新配置指令
        assert_eq!(cfg.lines().count(), 2);
        assert!(cfg.contains("header = \"Cookie: sessionKey=sk-ant-sid01-abc"));
        assert!(cfg.contains("proxy = \"http://user:p\\\"w@127.0.0.1:7897--output evil\""));
    }

    #[test]
    fn portal_probe_never_fake_clears_and_detects_chat_body_kyc_and_flags() {
        let base_orgs = RawHttpResponse {
            ok: true,
            status_code: 200,
            cf_ray: Some("8f123456-SJC".into()),
            data: Some(json!([{
                "uuid": "ce65bc28-1111-2222-3333-444455556666",
                "capabilities": ["chat", "claude_pro"],
                "billing_type": "stripe_subscription"
            }])),
            ..Default::default()
        };

        // 1. portal_resp 返回 404 / None 时，严禁假绿 clear，必须诚实返回 unknown
        let portal_404 = RawHttpResponse {
            ok: false,
            status_code: 404,
            error_message: Some("Not Found".into()),
            ..Default::default()
        };
        let snap_unknown = assemble_cloud_snapshot(
            &base_orgs,
            None,
            None,
            None,
            None,
            None,
            Some(&portal_404),
            None,
            true,
            1_795_500_000_000,
        )
        .unwrap();
        assert!(!snap_unknown.portal_hold);
        assert_eq!(snap_unknown.portal_state, "unknown");

        // 2. 仅当 portal_resp 200 OK 且明确返回 hold_notice: null 时才返回 clear
        let portal_explicit_clear = RawHttpResponse {
            ok: true,
            status_code: 200,
            data: Some(json!({ "hold_notice": null })),
            ..Default::default()
        };
        let snap_clear = assemble_cloud_snapshot(
            &base_orgs,
            None,
            None,
            None,
            None,
            None,
            Some(&portal_explicit_clear),
            None,
            true,
            1_795_500_000_000,
        )
        .unwrap();
        assert!(!snap_clear.portal_hold);
        assert_eq!(snap_clear.portal_state, "clear");

        // 3. chat_resp 返回 403 且正文含 portal.anthropic.com/verify 或 can't receive replies 时，必须识别为 portal_hold=true
        let chat_portal_403 = RawHttpResponse {
            ok: false,
            status_code: 403,
            data: Some(json!({
                "error": {
                    "type": "permission_error",
                    "message": "Your account can't receive replies from Claude. Visit https://portal.anthropic.com/verify"
                }
            })),
            ..Default::default()
        };
        let snap_chat_hold = assemble_cloud_snapshot(
            &base_orgs,
            None,
            None,
            None,
            Some(&chat_portal_403),
            None,
            Some(&portal_404),
            None,
            true,
            1_795_500_000_000,
        )
        .unwrap();
        assert!(snap_chat_hold.portal_hold);
        assert_eq!(snap_chat_hold.portal_state, "hold");
        assert!(!snap_chat_hold.chat_available);

        // 4. kyc_status=pending 与 active_flags 含 verification_required 必须进入监控标警
        let orgs_flagged = RawHttpResponse {
            ok: true,
            status_code: 200,
            cf_ray: Some("8f123456-SJC".into()),
            data: Some(json!([{
                "uuid": "bce33885-1111-2222-3333-444455556666",
                "capabilities": ["chat", "claude_pro"],
                "active_flags": [{ "type": "verification_required" }]
            }])),
            ..Default::default()
        };
        let kyc_pending = RawHttpResponse {
            ok: true,
            status_code: 200,
            data: Some(json!({ "status": "pending" })),
            ..Default::default()
        };
        let snap_kyc = assemble_cloud_snapshot(
            &orgs_flagged,
            None,
            Some(&kyc_pending),
            None,
            None,
            None,
            None,
            None,
            true,
            1_795_500_000_000,
        )
        .unwrap();
        assert!(snap_kyc.has_monitoring_notice);
        assert!(snap_kyc.active_flag_types.iter().any(|f| f == "verification_required"));
        assert!(snap_kyc.active_flag_types.iter().any(|f| f == "kyc_pending"));

        // 5. RT2 P0-5：对话域接口遭遇单路网络超时或 CF 弹盾时绝不可误判为半封号（chat_available=false）
        let chat_timeout = RawHttpResponse {
            ok: false,
            status_code: 0,
            network_error: true,
            ..Default::default()
        };
        let snap_timeout = assemble_cloud_snapshot(
            &base_orgs,
            None,
            None,
            None,
            Some(&chat_timeout),
            None,
            None,
            None,
            true,
            1_795_500_000_000,
        )
        .unwrap();
        assert!(snap_timeout.chat_available, "单路网络超时绝不可误判为半封号受限");
        assert_eq!(snap_timeout.chat_probe_state, "unknown");
    }

    #[test]
    fn extract_browser_context_from_curl_whitelists_companion_cookies_and_headers() {
        let raw_curl = r#"curl "https://claude.ai/api/organizations" ^
  -H "accept-language: en-US,en;q=0.9" ^
  -H "sec-ch-ua: ^\"Google Chrome^\";v=^\"137^\", ^\"Chromium^\";v=^\"137^\"" ^
  -H "sec-ch-ua-platform: ^\"Windows^\"" ^
  -H "user-agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/137.0.0.0 Safari/537.36" ^
  -b "cf_clearance=cf_tok_123; __cf_bm=bm_456; sessionKey=sk-ant-sid01-DemoOnlyExampleToken9942a8f1; __stripe_mid=should_not_forward; evil_cookie=drop_me""#;

        let ctx = extract_browser_context_from_curl(raw_curl);
        assert!(ctx.user_agent.as_deref().unwrap_or("").contains("Chrome/137.0.0.0"));
        assert!(ctx.sec_ch_ua.as_deref().unwrap_or("").contains("137"));
        assert!(ctx.companion_cookies.contains("cf_clearance=cf_tok_123"));
        assert!(ctx.companion_cookies.contains("__cf_bm=bm_456"));
        assert!(!ctx.companion_cookies.contains("sessionKey"));
        assert!(!ctx.companion_cookies.contains("__stripe_mid"));
        assert!(!ctx.companion_cookies.contains("evil_cookie"));

        let stdin_cfg = build_curl_stdin_config_with_companion(
            "sk-ant-sid01-DemoOnlyExampleToken9942a8f1",
            &ctx.companion_cookies,
            Some("http://127.0.0.1:7897"),
        );
        assert!(stdin_cfg.contains("cf_clearance=cf_tok_123; __cf_bm=bm_456; sessionKey=sk-ant-sid01-DemoOnlyExampleToken9942a8f1"));
    }

    #[test]
    fn parse_cf_edge_colo_covers_200_plus_global_airports() {
        assert_eq!(parse_cf_edge_colo(Some("8f123-PDX")), (Some("PDX".into()), Some("US".into())));
        assert_eq!(parse_cf_edge_colo(Some("8f123-ZRH")), (Some("ZRH".into()), Some("CH".into())));
        assert_eq!(parse_cf_edge_colo(Some("8f123-BKK")), (Some("BKK".into()), Some("TH".into())));
        assert_eq!(parse_cf_edge_colo(Some("8f123-BOM")), (Some("BOM".into()), Some("IN".into())));
        assert_eq!(parse_cf_edge_colo(Some("8f123-SVO")), (Some("SVO".into()), Some("RU".into())));
    }

    #[test]
    fn windows_native_cmd_curl_caret_quotes_and_cf_html_403_never_false_restrict() {
        let win_cmd_curl = "curl ^\"https://claude.ai/api/organizations^\" ^\r\n  -H ^\"accept-language: zh-CN,zh;q=0.9,en;q=0.8^\" ^\r\n  -H ^\"sec-ch-ua: ^\\^\"Google Chrome^\\^\";v=^\\^\"137^\\^\", ^\\^\"Chromium^\\^\";v=^\\^\"137^\\^\"^\" ^\r\n  -H ^\"sec-ch-ua-platform: ^\\^\"Windows^\\^\"^\" ^\r\n  -H ^\"user-agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/137.0.0.0 Safari/537.36^\" ^\r\n  -b ^\"cf_clearance=win_cf_999; __cf_bm=win_bm_888; sessionKey=sk-ant-sid01-DemoOnlyExampleToken9942a8f1^\"";
        let ctx = extract_browser_context_from_curl(win_cmd_curl);
        assert_eq!(
            ctx.sec_ch_ua.as_deref(),
            Some("\"Google Chrome\";v=\"137\", \"Chromium\";v=\"137\"")
        );
        assert_eq!(ctx.sec_ch_ua_platform.as_deref(), Some("\"Windows\""));
        assert!(ctx.companion_cookies.contains("cf_clearance=win_cf_999"));
        assert!(ctx.companion_cookies.contains("__cf_bm=win_bm_888"));
        assert!(!ctx.companion_cookies.contains("sessionKey"));

        // Cloudflare HTML 403/429（如 Error 1020 / Rate Limit，不含 Just a moment 词）必须识别为 CF 拦截
        let mut cf_headers = HashMap::new();
        cf_headers.insert("server".into(), "cloudflare".into());
        cf_headers.insert("content-type".into(), "text/html; charset=UTF-8".into());
        assert!(detect_cf_challenge(403, &cf_headers, "<html><body>Access denied | Error 1020</body></html>"));
        assert!(detect_cf_challenge(429, &cf_headers, "<html><body>Error 1015 You are being rate limited</body></html>"));
    }
}
