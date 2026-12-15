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
const AGY_GENERATIVE_API_URL: &str =
    "https://generativelanguage.googleapis.com/v1beta/models?key=AIzaSyA0000000000000000000000000000000";
const AGY_CLOUDCODE_URL: &str = "https://daily-cloudcode-pa.sandbox.googleapis.com/";

/// 纯函数：判定 `www.google.com` 的 `Location` 响应头是否指向中国大陆/香港送中域
pub(crate) fn is_google_cn_or_hk_redirect(location: &str) -> bool {
    let loc = location.trim().to_ascii_lowercase();
    loc.contains("google.com.hk") || loc.contains("hkredirect") || loc.contains("google.cn")
}

/// 纯函数：融合三路无状态 AGY 探针信号（Google 送中头、GenerativeLanguage API 响应、CloudCode 状态码）
pub(crate) fn combine_agy_probe_signals(
    google_cn_redirect: bool,
    api_result: Option<(u16, &str, &str)>,
    cloudcode_restricted: Option<bool>,
) -> (&'static str, &'static str) {
    if google_cn_redirect {
        return ("cn_redirect", "AGY 限区");
    }
    if let Some((status, final_url, snippet)) = api_result {
        let (st, lbl) = classify_gemini_probe_response(status, final_url, snippet);
        if st != "ok" {
            return (st, lbl);
        }
        if cloudcode_restricted == Some(true) {
            return ("restricted", "AGY 限区");
        }
        return ("ok", "AGY ✓");
    }
    match cloudcode_restricted {
        Some(true) => ("restricted", "AGY 限区"),
        Some(false) => ("ok", "AGY ✓"),
        None => ("unknown", "AGY 待测"),
    }
}

/// 纯函数：判断磁盘缓存中的节点记录是否缺失有效 AGY 实测结果（Claude 已测通但 AGY 仍待测时应自动补测）
pub(crate) fn needs_agy_backfill(claude_status: &str, gemini_status: &str) -> bool {
    gemini_status == "unknown" && claude_status != "unknown" && claude_status != "blocked"
}

/// 纯函数：无跳转模式下收到 3xx 时，仅当 `Location` 指向送中/限区页（google.com.hk / google.cn / hkredirect / `/unavailable`）
/// 才返回该跳转目标供分类器判限区；其余 3xx（如登录页）不足以证明地区准入，返回 `None` 视为本路无结论，绝不反判 `AGY ✓`。
pub(crate) fn region_block_redirect_target(location: &str) -> Option<String> {
    let loc = location.trim();
    if is_google_cn_or_hk_redirect(loc) || loc.to_ascii_lowercase().contains("/unavailable") {
        Some(loc.to_string())
    } else {
        None
    }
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
        if region_block_redirect_target(location).is_some() {
            return Some(true);
        }
        if let Ok(parsed) = reqwest::Url::parse(location.trim()) {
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

async fn run_single_agy_probe_attempt(
    proxy_url: &str,
    timeout_secs: u64,
) -> (&'static str, &'static str) {
    let Some(client) = build_no_redir_proxy_client(proxy_url, timeout_secs) else {
        return ("unknown", "AGY 待测");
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
                // 无跳转模式下 `resp.url()` 恒为请求地址：3xx 必须改用 `Location` 判定，否则跳往限区页会因状态码落入 200..400 被误判通过
                if resp.status().is_redirection() {
                    return region_block_redirect_target(location_header(&resp))
                        .map(|target| (status, target, String::new()));
                }
                let final_url = resp.url().to_string();
                let body = resp.text().await.unwrap_or_else(|e| {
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

    let (google_cn_redirect, api_res, cloudcode_restricted) =
        tokio::join!(google_geo_fut, api_fut, cloudcode_fut);

    let api_ref = api_res
        .as_ref()
        .map(|(st, url, snip)| (*st, url.as_str(), snip.as_str()));
    combine_agy_probe_signals(google_cn_redirect, api_ref, cloudcode_restricted)
}

/// 经由本地 Clash 混合代理执行 AGY 无状态探测（带独立连接池 + 冷握手 1 次自动重试：`6s -> 7s`）
pub(crate) async fn probe_agy_via_proxy(proxy_url: &str) -> (&'static str, &'static str) {
    for (attempt, timeout_secs) in [(0usize, 6u64), (1usize, 7u64)] {
        let res = run_single_agy_probe_attempt(proxy_url, timeout_secs).await;
        if res.0 != "unknown" {
            return res;
        }
        if attempt == 0 {
            tokio::time::sleep(Duration::from_millis(400)).await;
        }
    }
    ("unknown", "AGY 待测")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn google_redirect_detector_catches_hk_and_cn_only() {
        assert!(is_google_cn_or_hk_redirect("https://www.google.com.hk/?gfe_rd=cr"));
        assert!(is_google_cn_or_hk_redirect("https://www.google.com/ncr?hkredirect=1"));
        assert!(is_google_cn_or_hk_redirect("https://www.google.cn/"));
        assert!(!is_google_cn_or_hk_redirect("https://www.google.com/"));
        assert!(!is_google_cn_or_hk_redirect(""));
    }

    #[test]
    fn combine_agy_signals_handles_ok_restricted_cn_redirect_and_transport_timeout() {
        let api_ok = Some((
            400u16,
            "https://generativelanguage.googleapis.com/v1beta/models",
            r#"{"error":{"code":400,"status":"INVALID_ARGUMENT","details":[{"reason":"API_KEY_INVALID"}]}}"#,
        ));
        // 正常美区节点：API 返回 API_KEY_INVALID 且 cloudcode 非 403/451（302 -> false）
        assert_eq!(combine_agy_probe_signals(false, api_ok, Some(false)), ("ok", "AGY ✓"));
        // 送中重定向优先级最高
        assert_eq!(
            combine_agy_probe_signals(true, api_ok, Some(false)),
            ("cn_redirect", "AGY 限区")
        );
        // API 通过但 cloudcode 明确 403/451 仍判限区
        assert_eq!(
            combine_agy_probe_signals(false, api_ok, Some(true)),
            ("restricted", "AGY 限区")
        );
        // API 传输超时但 cloudcode 302 可达仍可确认通过
        assert_eq!(combine_agy_probe_signals(false, None, Some(false)), ("ok", "AGY ✓"));
        // 全部传输超时才归 unknown / AGY 待测
        assert_eq!(combine_agy_probe_signals(false, None, None), ("unknown", "AGY 待测"));
    }

    #[test]
    fn redirect_to_region_block_page_is_restricted_and_other_3xx_is_inconclusive() {
        // 跳往送中/限区页：必须保留跳转目标交给分类器判限区，绝不因 302 落入 200..400 误判 AGY ✓
        let hk = region_block_redirect_target("https://www.google.com.hk/url?hkredirect=1");
        assert_eq!(
            combine_agy_probe_signals(false, hk.as_deref().map(|u| (302u16, u, "")), Some(false)),
            ("cn_redirect", "AGY 限区")
        );
        let unavailable = region_block_redirect_target("https://ai.google.dev/unavailable");
        assert!(unavailable.is_some());
        assert_eq!(
            combine_agy_probe_signals(
                false,
                unavailable.as_deref().map(|u| (302u16, u, "")),
                None
            ),
            ("cn_redirect", "AGY 限区")
        );
        // 普通登录页跳转与空 Location：本路无结论，仅凭 cloudcode 无结论时退回待测而非假绿
        assert_eq!(region_block_redirect_target("https://accounts.google.com/ServiceLogin"), None);
        assert_eq!(region_block_redirect_target(""), None);
        assert_eq!(combine_agy_probe_signals(false, None, None), ("unknown", "AGY 待测"));
    }

    #[test]
    fn needs_agy_backfill_triggers_only_when_agy_pending_on_usable_node() {
        assert!(needs_agy_backfill("ok", "unknown"));
        assert!(needs_agy_backfill("cf_challenge", "unknown"));
        assert!(!needs_agy_backfill("ok", "ok"));
        assert!(!needs_agy_backfill("ok", "restricted"));
        assert!(!needs_agy_backfill("blocked", "unknown"));
        assert!(!needs_agy_backfill("unknown", "unknown"));
    }

    #[test]
    fn classify_cloudcode_status_prevents_false_green_on_5xx_429_and_unknown_3xx() {
        // 5xx、429 及其他未明确状态必须返回 None（无结论），不得在 API 路超时时假绿为 AGY ✓
        for status in [500u16, 502, 503, 504, 429, 404, 400] {
            assert_eq!(
                classify_cloudcode_status(status, ""),
                None,
                "status={status} 不得被判成可达或限区"
            );
            assert_eq!(
                combine_agy_probe_signals(false, None, classify_cloudcode_status(status, "")),
                ("unknown", "AGY 待测")
            );
        }
        // 403 / 451 与跳往限区页/送中页 → Some(true)
        assert_eq!(classify_cloudcode_status(403, ""), Some(true));
        assert_eq!(classify_cloudcode_status(451, ""), Some(true));
        assert_eq!(
            classify_cloudcode_status(302, "https://ai.google.dev/unavailable"),
            Some(true)
        );
        assert_eq!(
            classify_cloudcode_status(302, "https://www.google.com.hk/?hkredirect=1"),
            Some(true)
        );
        // 2xx 与跳往 Google 登录页 → Some(false)（保持 API 超时但 cloudcode 302 登录页仍判通过）
        assert_eq!(classify_cloudcode_status(200, ""), Some(false));
        assert_eq!(
            classify_cloudcode_status(302, "https://accounts.google.com/ServiceLogin?continue=..."),
            Some(false)
        );
        assert_eq!(
            combine_agy_probe_signals(
                false,
                None,
                classify_cloudcode_status(302, "https://accounts.google.com/ServiceLogin"),
            ),
            ("ok", "AGY ✓")
        );
        // 空 Location、门户劫持或伪造子域/查询参数/明文 HTTP 欺骗的 302 → 一律返回 None（绝不假绿）
        for spoof in [
            "",
            "https://captive.portal.local/",
            "https://captive.portal.local/auth?next=https://accounts.google.com/ServiceLogin",
            "https://accounts.google.com.evil.example/login",
            "https://proxy.blocked.example/ServiceLogin",
            "http://accounts.google.com/ServiceLogin",
            "/ServiceLogin",
        ] {
            assert_eq!(
                classify_cloudcode_status(302, spoof),
                None,
                "欺骗 Location={spoof:?} 绝不得判为可达"
            );
            assert_eq!(
                combine_agy_probe_signals(false, None, classify_cloudcode_status(302, spoof)),
                ("unknown", "AGY 待测")
            );
        }
    }

    #[tokio::test]
    #[ignore = "真机只读 AGY 探针验收：经本机代理 127.0.0.1:7890 实测当前节点返回 AGY ✓（绝不长时间卡 AGY 待测）"]
    async fn live_host_probe_agy_via_local_proxy_returns_conclusive_result() {
        let t0 = std::time::Instant::now();
        let (st, lbl) = probe_agy_via_proxy("http://127.0.0.1:7890").await;
        println!("LIVE AGY PROBE: status={st} label={lbl} elapsed={}ms", t0.elapsed().as_millis());
        assert_ne!(st, "unknown", "真机正常代理下 AGY 探针不应超时退回 AGY 待测");
    }
}
