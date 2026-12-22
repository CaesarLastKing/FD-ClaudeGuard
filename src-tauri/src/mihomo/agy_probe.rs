//! Google Antigravity (AGY) 无状态地区准入与风控探针（独立子模块）。
//!
//! 优化要点：
//! 1. 统一使用 `redirect::Policy::none()` 无跳转客户端：
//!    - `www.google.com` 改用 `HEAD` 仅检查 `Location` 响应头，避免下载完整首页 HTML；
//!    - `daily-cloudcode-pa.sandbox.googleapis.com` 禁止跟随 `302` 跳转到登录页，省去 2~3s 无谓往返；
//! 2. 独立连接池 + 宽松超时 + 1 次冷握手重试（`6s -> 7s`），与 Claude 探针同级韧性，
//!    彻底根治高延迟住宅节点（~300ms）切节点后因 4s 超时批量误判「AGY 待测」的问题。

use std::time::{Duration, Instant};

use super::classify_gemini_probe_response;

const AGY_PROBE_UA: &str =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/134.0.0.0 Safari/537.36";
const AGY_GOOGLE_GEO_URL: &str = "https://www.google.com/";
const AGY_AISTUDIO_URL: &str = "https://aistudio.google.com/";
const AGY_GENERATIVE_API_URL: &str =
    "https://generativelanguage.googleapis.com/v1beta/models?key=AIzaSyA0000000000000000000000000000000";
const AGY_CLOUDCODE_URL: &str = "https://daily-cloudcode-pa.sandbox.googleapis.com/";
const AGY_YOUTUBE_GL_URL: &str = "https://www.youtube.com/premium";
const AGY_YOUTUBE_GL_MAX_BYTES: usize = 192 * 1024;

/// 无状态 AGY 探测结果（含 Google 识别归属国，用于服务端跨区分流检测）
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AgyProbeOutcome {
    pub status: &'static str,
    pub label: &'static str,
    pub google_country: String,
}

/// 纯函数：校验两位 ASCII 大写国家码是否有效（排除 ISO 3166-1 保留段及常见非国家码伪值）
pub(crate) fn is_valid_gl_country_code(cc: &str) -> bool {
    let bytes = cc.as_bytes();
    if bytes.len() != 2 || !bytes[0].is_ascii_uppercase() || !bytes[1].is_ascii_uppercase() {
        return false;
    }
    if cc == "AA"
        || cc == "ZZ"
        || (bytes[0] == b'Q' && (b'M'..=b'Z').contains(&bytes[1]))
        || bytes[0] == b'X'
        || matches!(cc, "EU" | "UN" | "OK" | "GL" | "EZ")
    {
        return false;
    }
    true
}

fn extract_gl_after_needle(text: &str, needle: &str, require_json_field_bounds: bool) -> Option<String> {
    let bytes = text.as_bytes();
    let mut offset = 0usize;
    while let Some(rel) = text[offset..].find(needle) {
        let key_start = offset + rel;
        let val_start = key_start + needle.len();
        let rest = &text[val_start..];
        let rb = rest.as_bytes();
        if rb.len() >= 3 && rb[0].is_ascii_uppercase() && rb[1].is_ascii_uppercase() && rb[2] == b'"' {
            let bounds_ok = if require_json_field_bounds {
                let prev_ok = text[..key_start]
                    .bytes()
                    .rev()
                    .find(|b| !b.is_ascii_whitespace())
                    .is_some_and(|b| matches!(b, b'{' | b','));
                let next_ok = bytes[val_start + 3..]
                    .iter()
                    .copied()
                    .find(|b| !b.is_ascii_whitespace())
                    .is_some_and(|b| matches!(b, b',' | b'}'));
                prev_ok && next_ok
            } else {
                true
            };
            if bounds_ok {
                let cc = &rest[..2];
                if is_valid_gl_country_code(cc) {
                    return Some(cc.to_string());
                }
            }
        }
        offset = val_start;
    }
    None
}

/// 纯函数：仅从高置信长键 `INNERTUBE_CONTEXT_GL` 提取合法两位 ISO 国家码（开启 JSON 字段边界检查，防 HTML 注释伪造注入）
pub(crate) fn parse_google_gl_country_long(text: &str) -> Option<String> {
    extract_gl_after_needle(text, "\"INNERTUBE_CONTEXT_GL\":\"", true)
}

/// 纯函数：从 YouTube 公开页面/JSON 片段提取 Google 识别的两位 ISO 国家码。
/// 优先匹配高置信长键 `INNERTUBE_CONTEXT_GL`；弃用对整页 HTML 盲扫裸短键 `"GL":"`，
/// 仅在 `ytcfg.set({...})` 配置块或纯 JSON 对象明确字段上下文中接受 `"GL"` 字段。
pub(crate) fn parse_google_gl_country(text: &str) -> Option<String> {
    if let Some(cc) = parse_google_gl_country_long(text) {
        return Some(cc);
    }
    // 1) HTML 中仅信任 `ytcfg.set({ ... })` 明确 YouTube 配置 JSON 窗口内的 `"GL"` 字段
    let mut scan = 0usize;
    while let Some(rel) = text[scan..].find("ytcfg.set(") {
        let start = scan + rel + "ytcfg.set(".len();
        let mut max_end = text.len().min(start + 8192);
        while max_end > start && !text.is_char_boundary(max_end) {
            max_end -= 1;
        }
        let slice = &text[start..max_end];
        let end = slice.find(");").unwrap_or(slice.len());
        if let Some(cc) = extract_gl_after_needle(&slice[..end], "\"GL\":\"", true) {
            return Some(cc);
        }
        scan = start;
    }
    // 2) 非 HTML 的纯 JSON 对象片段允许严格 JSON 键边界下的 `"GL"` 字段
    let trimmed = text.trim();
    if trimmed.starts_with('{') && trimmed.ends_with('}') && !trimmed.contains('<') {
        return extract_gl_after_needle(trimmed, "\"GL\":\"", true);
    }
    None
}

/// 纯函数：从欧洲 GDPR `consent.youtube.com` / `consent.google.com` 3xx 跳转 URL 提取合法 `gl` 国家码
pub(crate) fn extract_consent_redirect_gl_country(location: &str) -> Option<String> {
    let loc_trimmed = location.trim();
    if loc_trimmed.is_empty() {
        return None;
    }
    let parsed = match reqwest::Url::parse(loc_trimmed) {
        Ok(u) => u,
        Err(_) => return None,
    };
    if !matches!(parsed.scheme(), "https" | "http")
        || !matches!(
            parsed.host_str(),
            Some("consent.youtube.com" | "consent.google.com")
        )
    {
        return None;
    }
    for (k, v) in parsed.query_pairs() {
        if k.eq_ignore_ascii_case("gl") {
            let cc = v.trim().to_ascii_uppercase();
            if is_valid_gl_country_code(&cc) {
                return Some(cc);
            }
        }
    }
    None
}

/// 纯函数：分类 YouTube 3xx `Location` 归属国（`google.cn` -> `CN`，其余送中域 -> `HK`，GDPR consent -> `gl` 参数）
pub(crate) fn classify_youtube_redirect_gl_country(location: &str) -> Option<String> {
    let loc_low = location.trim().to_ascii_lowercase();
    if loc_low.contains("google.cn") {
        return Some("CN".to_string());
    }
    if is_google_cn_or_hk_redirect(location) {
        return Some("HK".to_string());
    }
    extract_consent_redirect_gl_country(location)
}

/// 纯函数：判定 `www.google.com` 的 `Location` 响应头是否指向中国大陆/香港送中域
pub(crate) fn is_google_cn_or_hk_redirect(location: &str) -> bool {
    let loc = location.trim().to_ascii_lowercase();
    loc.contains("google.com.hk") || loc.contains("hkredirect") || loc.contains("google.cn")
}

/// 纯函数：落地国属于已知 Google/AGY 不支持禁区（CN/HK/MO/RU/BY/KP/IR/SY/CU）时，
/// 强制收敛为 `AGY 限区`，杜绝因 `API_KEY_INVALID` 提前短路导致的「香港落地却标 AGY ✓」假勾。
pub(crate) fn apply_country_restriction_to_agy(
    country_code: &str,
    gemini_status: String,
    gemini_label: String,
) -> (String, String) {
    if super::is_blocked_country(country_code) {
        ("restricted".to_string(), "AGY 限区".to_string())
    } else {
        (gemini_status, gemini_label)
    }
}

/// 单轮基础 URL 百分比解码（将 `%XX` 还原为 UTF-8）
fn percent_decode_once_lossy(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = |b: u8| -> Option<u8> {
                match b {
                    b'0'..=b'9' => Some(b - b'0'),
                    b'a'..=b'f' => Some(b - b'a' + 10),
                    b'A'..=b'F' => Some(b - b'A' + 10),
                    _ => None,
                }
            };
            if let (Some(hi), Some(lo)) = (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// 轻量 URL 百分比解码（最多 3 轮有上限迭代，收敛即提前返回；若 3 轮后仍未收敛即再解一轮仍有变化，视为 4 重及以上编码绕过，Fail-Closed 返回 `None`）
fn percent_decode_url_bounded(input: &str) -> Option<String> {
    let mut cur = input.to_string();
    for _ in 0..3 {
        let next = percent_decode_once_lossy(&cur);
        if next == cur {
            return Some(cur);
        }
        cur = next;
    }
    if percent_decode_once_lossy(&cur) != cur {
        return None;
    }
    Some(cur)
}

/// 精确匹配路径段标记（仅当标记后为串尾或 `/`/`?`/`#`/`&` 分隔符时命中，避免误杀 `/unsupported-browser`）
fn has_path_token(s: &str, token: &str) -> bool {
    let bytes = s.as_bytes();
    let mut start = 0;
    while let Some(rel) = s[start..].find(token) {
        let end = start + rel + token.len();
        if end == bytes.len() || matches!(bytes[end], b'/' | b'?' | b'#' | b'&') {
            return true;
        }
        start += rel + token.len();
    }
    false
}

fn contains_aistudio_restricted_marker(s: &str) -> bool {
    is_google_cn_or_hk_redirect(s)
        || s.contains("available_regions")
        || s.contains("/unavailable")
        || has_path_token(s, "/unsupported")
        || s.contains("unsupported_country")
        || s.contains("unsupported_region")
        || s.contains("location_unsupported")
}

/// 检查原始或最多 3 轮百分比解码后的 URL 是否命中限区标记；
/// 返回 `Some(true)` = 明确限区、`Some(false)` = 未命中限区且解码收敛、`None` = 3 轮后仍含 `%25`（4 重编码绕过，Fail-Closed）
fn check_restricted_or_quad_encoded(raw: &str) -> Option<bool> {
    if contains_aistudio_restricted_marker(&raw.to_ascii_lowercase()) {
        return Some(true);
    }
    let decoded = percent_decode_url_bounded(raw)?;
    Some(contains_aistudio_restricted_marker(&decoded.to_ascii_lowercase()))
}

/// 纯函数：分类 `aistudio.google.com` 在无跳转模式下的地区硬拦截响应：
/// - `Some(true)`（明确限区）：`403` / `451`，或 `3xx` 且 `Location`（含相对路径与基础 URL 解码）指向 `available_regions` / `unavailable` / `unsupported` / 送中域；
/// - `Some(false)`（确认放行）：`2xx`，或 `3xx` 且严格解析 `Location`（兼容相对路径）为 `https://aistudio.google.com/...`（非限区页）或 Google 官方登录页；
/// - `None`（无结论）：其他 4xx/5xx、空 Location、4 重编码绕过或伪造跳转域，绝不假绿。
pub(crate) fn classify_aistudio_status(status: u16, location: &str) -> Option<bool> {
    if matches!(status, 403 | 451) {
        return Some(true);
    }
    if (300..400).contains(&status) {
        let loc_trimmed = location.trim();
        if loc_trimmed.is_empty() {
            return None;
        }
        if check_restricted_or_quad_encoded(loc_trimmed)? {
            return Some(true);
        }
        let parsed = match reqwest::Url::parse(loc_trimmed) {
            Ok(u) => Some(u),
            Err(_) => reqwest::Url::parse(AGY_AISTUDIO_URL)
                .ok() // swallow-ok: 静态常量 URL 解析失败返回 None 绝不假绿
                .and_then(|base| base.join(loc_trimmed).ok()), // swallow-ok: 非法相对跳转 URL 返回 None 绝不假绿
        };
        if let Some(parsed) = parsed {
            if check_restricted_or_quad_encoded(parsed.as_str())? {
                return Some(true);
            }
            if parsed.scheme() == "https"
                && matches!(
                    parsed.host_str(),
                    Some(
                        "aistudio.google.com"
                            | "accounts.google.com"
                            | "accounts.youtube.com"
                    )
                )
            {
                return Some(false);
            }
        }
        return None;
    }
    if (200..300).contains(&status) {
        return Some(false);
    }
    None
}

/// 纯函数：融合四路无状态 AGY 探针信号（Google 送中头、AI Studio 地区硬检、GenerativeLanguage API、CloudCode）
/// 规则：任一路明确限区即一票否决（防 `API_KEY_INVALID` 在做地区校验前短路放行限区节点）。
pub(crate) fn combine_agy_probe_signals(
    google_cn_redirect: bool,
    aistudio_restricted: Option<bool>,
    api_result: Option<(u16, &str, &str)>,
    cloudcode_restricted: Option<bool>,
) -> (&'static str, &'static str) {
    if google_cn_redirect {
        return ("cn_redirect", "AGY 限区");
    }
    if aistudio_restricted == Some(true) || cloudcode_restricted == Some(true) {
        return ("restricted", "AGY 限区");
    }
    if let Some((status, final_url, snippet)) = api_result {
        let (st, lbl) = classify_gemini_probe_response(status, final_url, snippet);
        if st != "ok" {
            return (st, lbl);
        }
        if (300..400).contains(&status) {
            if percent_decode_url_bounded(final_url).is_none() {
                return ("unknown", "AGY 待测");
            }
            if let Some(decoded_target) = region_block_redirect_target(final_url) {
                if is_google_cn_or_hk_redirect(&decoded_target) {
                    return ("cn_redirect", "AGY 限区");
                }
                return ("restricted", "AGY 限区");
            }
        }
        return ("ok", "AGY 连通");
    }
    if aistudio_restricted == Some(false) || cloudcode_restricted == Some(false) {
        return ("ok", "AGY 连通");
    }
    ("unknown", "AGY 待测")
}

/// 纯函数：判断磁盘缓存中的节点记录是否缺失有效 AGY 实测结果（Claude 已测通但 AGY 仍待测时应自动补测）
pub(crate) fn needs_agy_backfill(claude_status: &str, gemini_status: &str) -> bool {
    gemini_status == "unknown" && claude_status != "unknown" && claude_status != "blocked"
}

/// 纯函数：无跳转模式下收到 3xx 时，仅当 `Location`（含原文及最多 3 轮 URL 百分比解码）命中送中/限区特征
/// 才返回解码后的跳转目标供分类器判限区；其余 3xx（如登录页）不足以证明地区准入，返回 `None` 视为本路无结论，绝不反判 `AGY ✓`。
pub(crate) fn region_block_redirect_target(location: &str) -> Option<String> {
    let loc = location.trim();
    if loc.is_empty() {
        return None;
    }
    let loc_lower = loc.to_ascii_lowercase();
    if contains_aistudio_restricted_marker(&loc_lower) {
        return Some(loc.to_string());
    }
    let decoded = percent_decode_url_bounded(loc)?;
    if contains_aistudio_restricted_marker(&decoded.to_ascii_lowercase()) {
        Some(decoded)
    } else {
        None
    }
}

/// 纯函数：将 `generativelanguage` 3xx 重定向收敛为送入融合层的信号。
/// - 命中送中/限区目标：返回解码目标供融合层判限区；
/// - 命中 4 重及以上未收敛多编码：返回原始 `Location` 供融合层显式收敛为 `unknown`（阻断其他路误放行）；
/// - 普通非限区 3xx（如正常登录页）：返回 `None` 视为本路无结论。
pub(crate) fn classify_api_redirect_for_combine(
    status: u16,
    location: &str,
) -> (Option<(u16, String, String)>, bool) {
    let loc = location.trim();
    if let Some(target) = region_block_redirect_target(loc) {
        return (Some((status, target, String::new())), false);
    }
    if !loc.is_empty() && percent_decode_url_bounded(loc).is_none() {
        return (Some((status, loc.to_string(), String::new())), true);
    }
    (None, false)
}

/// 纯函数：分类 `daily-cloudcode-pa.sandbox.googleapis.com` 在无跳转模式下的 HTTP 响应：
/// - `Some(true)`（明确限区）：`403` / `451`，或 `3xx` 且 `Location` 指向送中/限区页；
/// - `Some(false)`（确认可达）：`2xx`，或 `3xx` 且 `Location` 经严格 URL 解析为 `https://accounts.google.com` / `https://accounts.youtube.com` 登录页；
/// - `None`（无结论）：`5xx`、`429`、其他 `4xx`、伪造子域/查询串欺骗或未知 `3xx` 跳转，绝不把服务异常或门户劫持假绿成 `AGY ✓`。
pub(crate) fn classify_cloudcode_status(status: u16, location: &str) -> Option<bool> {
    if matches!(status, 403 | 451) {
        return Some(true);
    }
    if (300..400).contains(&status) {
        let loc_trimmed = location.trim();
        if loc_trimmed.is_empty() {
            return None;
        }
        if check_restricted_or_quad_encoded(loc_trimmed)? {
            return Some(true);
        }
        if let Ok(parsed) = reqwest::Url::parse(loc_trimmed) {
            if check_restricted_or_quad_encoded(parsed.as_str())? {
                return Some(true);
            }
            if parsed.scheme() == "https"
                && matches!(
                    parsed.host_str(),
                    Some("accounts.google.com" | "accounts.youtube.com")
                )
            {
                return Some(false);
            }
        }
        return None;
    }
    if (200..300).contains(&status) {
        return Some(false);
    }
    None
}

fn location_header(resp: &reqwest::Response) -> &str {
    resp.headers()
        .get("location")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
}

fn build_no_redir_proxy_client(proxy_url: &str, timeout_secs: u64) -> Option<reqwest::Client> {
    reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(proxy_url).inspect_err(|e| super::log_throttle::swallow("agy_proxy_url_invalid", "parse_error", e)).ok()?)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(timeout_secs))
        .user_agent(AGY_PROBE_UA)
        .build()
        .inspect_err(|e| super::log_throttle::swallow("agy_client_build_failed", "io_error", e))
        .ok()
}

/// 经由无跳转代理探测 YouTube 服务端分配的 Google 归属国（处理送中/GDPR 302、强制 identity 防压缩盲区、流式重叠窗口 O(N) 长键匹配）
async fn probe_youtube_gl_country(client: &reqwest::Client) -> Option<String> {
    let t0 = Instant::now();
    let mut resp = match client
        .get(AGY_YOUTUBE_GL_URL)
        .header("Accept-Language", "en-US,en;q=0.9")
        .header("Accept-Encoding", "identity")
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => {
            super::log_throttle::swallow_reqwest(
                "agy_youtube_gl_probe_failed",
                &e,
                Some(t0.elapsed().as_millis() as u64),
            );
            return None;
        }
    };
    let status = resp.status();
    if status.is_redirection() {
        let loc = location_header(&resp);
        if let Some(cc) = classify_youtube_redirect_gl_country(loc) {
            return Some(cc);
        }
        super::log_throttle::failure(
            "agy_youtube_gl_unexpected_redirect",
            "not_ready",
            &status.as_u16().to_string(),
            Some(t0.elapsed().as_millis() as u64),
            format!("youtube_gl 收到未识别 3xx 重定向 HTTP {}", status.as_u16()),
        );
        return None;
    }
    if !status.is_success() {
        super::log_throttle::failure(
            "agy_youtube_gl_non_2xx",
            "not_ready",
            &status.as_u16().to_string(),
            Some(t0.elapsed().as_millis() as u64),
            format!("youtube_gl 返回非 2xx 状态 HTTP {}", status.as_u16()),
        );
        return None;
    }
    let content_encoding = resp
        .headers()
        .get(reqwest::header::CONTENT_ENCODING)
        .and_then(|v| match v.to_str() {
            Ok(s) => Some(s.trim()),
            Err(_) => None,
        })
        .unwrap_or("");
    if !content_encoding.is_empty() && !content_encoding.eq_ignore_ascii_case("identity") {
        super::log_throttle::failure(
            "agy_youtube_gl_compressed",
            "parse_error",
            content_encoding,
            Some(t0.elapsed().as_millis() as u64),
            format!("youtube_gl 响应仍含压缩编码 Content-Encoding={content_encoding}"),
        );
        return None;
    }
    let mut buf = Vec::with_capacity(64 * 1024);
    while buf.len() < AGY_YOUTUBE_GL_MAX_BYTES {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                let remain = AGY_YOUTUBE_GL_MAX_BYTES.saturating_sub(buf.len());
                let added = chunk.len().min(remain);
                buf.extend_from_slice(&chunk[..added]);
                let win_start = buf.len().saturating_sub(added + 64);
                let window_text = String::from_utf8_lossy(&buf[win_start..]);
                if let Some(cc) = parse_google_gl_country_long(&window_text) {
                    return Some(cc);
                }
            }
            Ok(None) => break,
            Err(e) => {
                super::log_throttle::swallow_reqwest(
                    "agy_youtube_gl_chunk_failed",
                    &e,
                    Some(t0.elapsed().as_millis() as u64),
                );
                break;
            }
        }
    }
    parse_google_gl_country(&String::from_utf8_lossy(&buf))
}

async fn run_single_agy_probe_attempt(
    proxy_url: &str,
    timeout_secs: u64,
) -> AgyProbeOutcome {
    let Some(client) = build_no_redir_proxy_client(proxy_url, timeout_secs) else {
        return AgyProbeOutcome { status: "unknown", label: "AGY 待测", google_country: String::new() };
    };

    let google_geo_fut = async {
        let t0 = Instant::now();
        match client.head(AGY_GOOGLE_GEO_URL).send().await {
            Ok(resp) => resp
                .headers()
                .get("location")
                .and_then(|v| v.to_str().ok())
                .map(is_google_cn_or_hk_redirect)
                .unwrap_or(false),
            Err(e) => {
                super::log_throttle::swallow_reqwest(
                    "agy_google_geo_probe_failed",
                    &e,
                    Some(t0.elapsed().as_millis() as u64),
                );
                false
            }
        }
    };

    let api_fut = async {
        let t0 = Instant::now();
        match client.get(AGY_GENERATIVE_API_URL).send().await {
            Ok(resp) => {
                let status = resp.status().as_u16();
                // 无跳转模式下 `resp.url()` 恒为请求地址：3xx 必须改用 `Location` 判定，命中限区或未收敛多编码均需上送融合层防误放行
                if resp.status().is_redirection() {
                    let loc = location_header(&resp);
                    let (redirect_res, unconverged) = classify_api_redirect_for_combine(status, loc);
                    if unconverged {
                        super::log_throttle::failure(
                            "agy_api_probe_unconverged_redirect",
                            "parse_error",
                            &status.to_string(),
                            Some(t0.elapsed().as_millis() as u64),
                            format!("generativelanguage 3xx 重定向含未收敛多编码 Location HTTP {status}"),
                        );
                    }
                    return redirect_res;
                }
                let final_url = resp.url().to_string();
                let body = super::gpt_probe::read_resp_text_capped(
                    resp,
                    super::gpt_probe::PROBE_BODY_MAX_BYTES,
                )
                .await
                .unwrap_or_else(|e| {
                    super::log_throttle::swallow_reqwest(
                        "agy_api_probe_body",
                        &e,
                        Some(t0.elapsed().as_millis() as u64),
                    );
                    String::new()
                });
                let snippet: String = body.chars().take(1200).collect();
                Some((status, final_url, snippet))
            }
            Err(e) => {
                super::log_throttle::swallow_reqwest(
                    "agy_api_probe_failed",
                    &e,
                    Some(t0.elapsed().as_millis() as u64),
                );
                None
            }
        }
    };

    let aistudio_fut = async {
        let t0 = Instant::now();
        match client.head(AGY_AISTUDIO_URL).send().await {
            Ok(r) => classify_aistudio_status(r.status().as_u16(), location_header(&r)),
            Err(e) => {
                super::log_throttle::swallow_reqwest(
                    "agy_aistudio_probe_failed",
                    &e,
                    Some(t0.elapsed().as_millis() as u64),
                );
                None
            }
        }
    };

    let cloudcode_fut = async {
        let t0 = Instant::now();
        match client.get(AGY_CLOUDCODE_URL).send().await {
            Ok(r) => classify_cloudcode_status(r.status().as_u16(), location_header(&r)),
            Err(e) => {
                super::log_throttle::swallow_reqwest(
                    "agy_cloudcode_probe_failed",
                    &e,
                    Some(t0.elapsed().as_millis() as u64),
                );
                None
            }
        }
    };

    let youtube_gl_fut = probe_youtube_gl_country(&client);

    let (google_cn_redirect, aistudio_restricted, api_res, cloudcode_restricted, youtube_gl) =
        tokio::join!(google_geo_fut, aistudio_fut, api_fut, cloudcode_fut, youtube_gl_fut);

    let google_country = youtube_gl.unwrap_or_default();
    let gl_blocked = !google_country.is_empty() && super::is_blocked_country(&google_country);
    let api_ref = api_res
        .as_ref()
        .map(|(st, url, snip)| (*st, url.as_str(), snip.as_str()));
    let (status, label) = combine_agy_probe_signals(
        google_cn_redirect || gl_blocked,
        aistudio_restricted,
        api_ref,
        cloudcode_restricted,
    );
    AgyProbeOutcome { status, label, google_country }
}

/// 经由本地 Clash 混合代理执行 AGY 无状态探测（返回状态、文案与 Google 识别归属国，含冷握手 1 次自动重试）
pub(crate) async fn probe_agy_via_proxy_detailed(proxy_url: &str) -> AgyProbeOutcome {
    let mut last_gl = String::new();
    for (attempt, timeout_secs) in [(0usize, 6u64), (1usize, 7u64)] {
        let res = run_single_agy_probe_attempt(proxy_url, timeout_secs).await;
        if !res.google_country.is_empty() {
            last_gl = res.google_country.clone();
        }
        if res.status != "unknown" {
            return AgyProbeOutcome {
                status: res.status,
                label: res.label,
                google_country: if res.google_country.is_empty() { last_gl } else { res.google_country },
            };
        }
        if attempt == 0 {
            tokio::time::sleep(Duration::from_millis(400)).await;
        }
    }
    AgyProbeOutcome { status: "unknown", label: "AGY 待测", google_country: last_gl }
}

/// 兼容入口：仅返回 `(status, label)`
#[allow(dead_code)]
pub(crate) async fn probe_agy_via_proxy(proxy_url: &str) -> (&'static str, &'static str) {
    let out = probe_agy_via_proxy_detailed(proxy_url).await;
    (out.status, out.label)
}

#[cfg(test)]
#[path = "agy_probe_tests.rs"]
mod tests;
