//! ChatGPT / OpenAI / Codex 无状态节点准入与 VPN 风控探针（独立子模块）。
//!
//! 设计原则：
//! 1. 零账号凭据、零额度消耗、统一 `redirect::Policy::none()` 无跳转客户端 + 独立连接池 + 冷握手 1 次重试（`6s -> 7s`）；
//! 2. 并发探测 2 路信号：
//!    - 路 1：`GET https://api.openai.com/v1/models`（无 Authorization，检测 Codex / API 入口可用性与地区封禁）；
//!    - 路 2：`GET https://chatgpt.com/`（无跳转，精准识别 `Unable to load site / If you are using a VPN`、CF 弹盾与地区不支持）；
//! 3. 绝不因 GPT 不可用拉黑可用 Claude 节点，仅作为三平台支持度展示与诊断明细。

use std::time::{Duration, Instant};

const GPT_PROBE_UA: &str =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/134.0.0.0 Safari/537.36";
const GPT_API_MODELS_URL: &str = "https://api.openai.com/v1/models";
const GPT_WEB_HOME_URL: &str = "https://chatgpt.com/";

/// 单路无状态 GPT 探针分类结果
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum GptSignal {
    Ok(String),
    Restricted(String),
    Blocked(String),
    CfChallenge(String),
    Unknown(String),
}

fn contains_region_block_marker(low: &str) -> bool {
    low.contains("unsupported_country_region_territory")
        || low.contains("unsupported_country")
        || low.contains("not available in your country")
        || low.contains("country, region, or territory not supported")
        || low.contains("region is not supported")
}

fn contains_cf_challenge_marker(cf_mitigated_low: &str, body_low: &str) -> bool {
    cf_mitigated_low.contains("challenge")
        || body_low.contains("just a moment")
        || body_low.contains("challenge-platform")
        || body_low.contains("cf-chl-")
        || body_low.contains("turnstile")
}

fn contains_vpn_or_waf_block_marker(body_low: &str) -> bool {
    body_low.contains("unable to load site")
        || body_low.contains("if you are using a vpn")
        || body_low.contains("you do not have access to chatgpt.com")
        || body_low.contains("sorry, you have been blocked")
        || body_low.contains("access denied")
        || body_low.contains("error 1020")
        || body_low.contains("cf-error-code")
}

/// 纯函数：分类路 1 `GET https://api.openai.com/v1/models` 响应
pub(crate) fn classify_gpt_api_response(status: u16, cf_mitigated: &str, body: &str) -> GptSignal {
    let body_low = body.to_ascii_lowercase();
    let cf_low = cf_mitigated.trim().to_ascii_lowercase();

    if contains_region_block_marker(&body_low) {
        return GptSignal::Restricted(format!("api.openai.com 地区受限 (HTTP {status})"));
    }
    if matches!(status, 403 | 451) {
        if contains_cf_challenge_marker(&cf_low, &body_low) {
            return GptSignal::CfChallenge("api.openai.com 触发 Cloudflare 人机盾 (HTTP 403)".into());
        }
        if contains_vpn_or_waf_block_marker(&body_low) || body_low.contains("cloudflare") {
            return GptSignal::Blocked("api.openai.com 被 Cloudflare/VPN 风控拦截 (HTTP 403)".into());
        }
        return GptSignal::Blocked(format!("api.openai.com 拒绝访问 (HTTP {status})"));
    }
    if status == 401 {
        if contains_cf_challenge_marker(&cf_low, &body_low) {
            return GptSignal::CfChallenge("api.openai.com 触发 Cloudflare 人机盾 (HTTP 401)".into());
        }
        if contains_vpn_or_waf_block_marker(&body_low) {
            return GptSignal::Blocked("api.openai.com 拦截 (HTTP 401)".into());
        }
        return GptSignal::Ok("api.openai.com 畅通 (HTTP 401)".into());
    }
    if (200..300).contains(&status) {
        return GptSignal::Ok(format!("api.openai.com 畅通 (HTTP {status})"));
    }
    GptSignal::Unknown(format!("api.openai.com 返回非确定状态 (HTTP {status})"))
}

/// 纯函数：校验无跳转模式下 `chatgpt.com` 的 `Location` 是否为合法 OpenAI / ChatGPT 登录或站内跳转
fn is_legit_chatgpt_redirect_location(location: &str) -> bool {
    let trimmed = location.trim();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.starts_with('/') && !trimmed.starts_with("//") {
        return true;
    }
    let Ok(parsed) = reqwest::Url::parse(trimmed) else {
        return false;
    };
    parsed.scheme() == "https"
        && matches!(
            parsed.host_str(),
            Some(
                "chatgpt.com"
                    | "www.chatgpt.com"
                    | "chat.openai.com"
                    | "auth.openai.com"
                    | "auth0.openai.com"
                    | "openai.com"
                    | "www.openai.com"
            )
        )
}

/// 纯函数：分类路 2 `GET https://chatgpt.com/` 响应（重点识别 VPN 封禁页 `Unable to load site / If you are using a VPN` 与 CF 弹盾）
pub(crate) fn classify_gpt_web_response(
    status: u16,
    location: &str,
    cf_mitigated: &str,
    body: &str,
) -> GptSignal {
    let body_low = body.to_ascii_lowercase();
    let loc_low = location.trim().to_ascii_lowercase();
    let cf_low = cf_mitigated.trim().to_ascii_lowercase();

    if contains_region_block_marker(&body_low) || contains_region_block_marker(&loc_low) {
        return GptSignal::Restricted(format!("chatgpt.com 地区不支持 (HTTP {status})"));
    }
    if contains_vpn_or_waf_block_marker(&body_low) {
        return GptSignal::Blocked(format!(
            "chatgpt.com 拦截（疑似 VPN/数据中心 IP，HTTP {status}）"
        ));
    }
    // 仅在 cf-mitigated 头明确触发或状态码为 403/429/503 时判 CF 人机盾，避免 2xx 正常页内嵌 turnstile 脚本引发误报
    let challenge_status = matches!(status, 403 | 429 | 503);
    if cf_low.contains("challenge") || (challenge_status && contains_cf_challenge_marker(&cf_low, &body_low)) {
        return GptSignal::CfChallenge(format!("chatgpt.com 触发 Cloudflare 人机盾 (HTTP {status})"));
    }
    if matches!(status, 403 | 451) {
        return GptSignal::Blocked(format!("chatgpt.com 拒绝访问 (HTTP {status})"));
    }
    if (200..300).contains(&status) {
        return GptSignal::Ok(format!("chatgpt.com 畅通 (HTTP {status})"));
    }
    if (300..400).contains(&status) && is_legit_chatgpt_redirect_location(location) {
        return GptSignal::Ok(format!("chatgpt.com 正常跳转 (HTTP {status})"));
    }
    GptSignal::Unknown(format!("chatgpt.com 返回非确定状态 (HTTP {status})"))
}

fn join_detail(primary: &str, secondary: &str) -> String {
    match (primary.trim(), secondary.trim()) {
        ("", "") => String::new(),
        (a, "") => a.to_string(),
        ("", b) => b.to_string(),
        (a, b) if a == b => a.to_string(),
        (a, b) => format!("{a}；{b}"),
    }
}

fn signal_detail(sig: &GptSignal) -> &str {
    match sig {
        GptSignal::Ok(d)
        | GptSignal::Restricted(d)
        | GptSignal::Blocked(d)
        | GptSignal::CfChallenge(d)
        | GptSignal::Unknown(d) => d.as_str(),
    }
}

/// 纯函数：融合 API 入口与 ChatGPT 网页入口两路无状态信号
/// - 优先级：`restricted` > `blocked` > `cf_challenge` > `ok` > `unknown`
/// - 若 API 畅通但网页明确报 VPN 封禁（`Unable to load site`），诚实判 `blocked` / `"GPT 拉黑"` 并在明细中保留两路实况。
pub(crate) fn combine_gpt_probe_signals(
    api: &GptSignal,
    web: &GptSignal,
) -> (&'static str, &'static str, String) {
    if matches!(api, GptSignal::Restricted(_)) || matches!(web, GptSignal::Restricted(_)) {
        let detail = if matches!(web, GptSignal::Restricted(_)) {
            join_detail(signal_detail(web), signal_detail(api))
        } else {
            join_detail(signal_detail(api), signal_detail(web))
        };
        return ("restricted", "GPT 限区", detail);
    }
    if matches!(api, GptSignal::Blocked(_)) || matches!(web, GptSignal::Blocked(_)) {
        let detail = if matches!(web, GptSignal::Blocked(_)) {
            join_detail(signal_detail(web), signal_detail(api))
        } else {
            join_detail(signal_detail(api), signal_detail(web))
        };
        return ("blocked", "GPT 拉黑", detail);
    }
    if matches!(api, GptSignal::CfChallenge(_)) || matches!(web, GptSignal::CfChallenge(_)) {
        let detail = if matches!(web, GptSignal::CfChallenge(_)) {
            join_detail(signal_detail(web), signal_detail(api))
        } else {
            join_detail(signal_detail(api), signal_detail(web))
        };
        return ("cf_challenge", "GPT 弹盾", detail);
    }
    if matches!(api, GptSignal::Ok(_)) || matches!(web, GptSignal::Ok(_)) {
        return (
            "ok",
            "GPT ✓",
            join_detail(signal_detail(api), signal_detail(web)),
        );
    }
    (
        "unknown",
        "GPT 待测",
        join_detail(signal_detail(api), signal_detail(web)),
    )
}

/// 纯函数：判断持久化缓存记录是否需要自动补测缺失的 GPT 状态（向后兼容旧缓存）
pub(crate) fn needs_gpt_backfill(claude_status: &str, gpt_status: &str) -> bool {
    (gpt_status.is_empty() || gpt_status == "unknown")
        && claude_status != "unknown"
        && claude_status != "blocked"
}

/// 规范化缺失或旧缓存中的 GPT 状态与标签
pub(crate) fn normalize_gpt_status_and_label(
    status: String,
    label: String,
) -> (String, String) {
    if status.trim().is_empty() {
        ("unknown".to_string(), "GPT 待测".to_string())
    } else if label.trim().is_empty() {
        let fallback = match status.as_str() {
            "ok" => "GPT ✓",
            "restricted" => "GPT 限区",
            "blocked" => "GPT 拉黑",
            "cf_challenge" => "GPT 弹盾",
            _ => "GPT 待测",
        };
        (status, fallback.to_string())
    } else {
        (status, label)
    }
}

/// 构造默认待测 `DualAiProbeResult`（用于客户端初始化失败兜底）
pub(crate) fn unknown_dual_ai_result(detail: &str) -> super::DualAiProbeResult {
    super::DualAiProbeResult {
        claude_status: "unknown".into(),
        claude_label: "Claude 待测".into(),
        claude_probe_detail: detail.into(),
        gemini_status: "unknown".into(),
        gemini_label: "AGY 待测".into(),
        gpt_status: "unknown".into(),
        gpt_label: "GPT 待测".into(),
        gpt_probe_detail: String::new(),
        cf_blocked: false,
        web_cf_challenge: false,
        claude_delay_ms: None,
        probed_at: Instant::now(),
    }
}

/// 将实时多平台探针结果同步回写到既有持久化节点记录
pub(crate) fn apply_live_dual_ai_to_record(
    rec: &mut super::VerifiedNodeRecord,
    live: &super::DualAiProbeResult,
) {
    rec.claude_status = live.claude_status.clone();
    rec.claude_label = live.claude_label.clone();
    rec.claude_probe_detail = live.claude_probe_detail.clone();
    rec.gemini_status = live.gemini_status.clone();
    rec.gemini_label = live.gemini_label.clone();
    rec.gpt_status = live.gpt_status.clone();
    rec.gpt_label = live.gpt_label.clone();
    rec.gpt_probe_detail = live.gpt_probe_detail.clone();
    rec.cf_blocked = live.cf_blocked;
    rec.web_cf_challenge = live.web_cf_challenge;
    rec.claude_delay_ms = live.claude_delay_ms;
    rec.verified_at_unix = chrono::Utc::now().timestamp();
}

/// 读取节点既有的 AGY / GPT 实测字段（优先磁盘，其次内存，默认待测）
pub(crate) fn existing_non_claude_ai_fields(
    disk: Option<super::VerifiedNodeRecord>,
    mem: Option<super::DualAiProbeResult>,
) -> (String, String, String, String, String) {
    disk.map(|r| {
        let (gs, gl) = normalize_gpt_status_and_label(r.gpt_status, r.gpt_label);
        (r.gemini_status, r.gemini_label, gs, gl, r.gpt_probe_detail)
    })
    .or_else(|| {
        mem.map(|d| (d.gemini_status, d.gemini_label, d.gpt_status, d.gpt_label, d.gpt_probe_detail))
    })
    .unwrap_or_else(|| {
        (
            "unknown".to_string(),
            "AGY 待测".to_string(),
            "unknown".to_string(),
            "GPT 待测".to_string(),
            String::new(),
        )
    })
}

/// 从持久化核验记录构造带 GPT 默认值兼容的 `DualAiProbeResult`
pub(crate) fn dual_ai_from_verified_record(
    rec: &super::VerifiedNodeRecord,
) -> super::DualAiProbeResult {
    let (gpt_status, gpt_label) =
        normalize_gpt_status_and_label(rec.gpt_status.clone(), rec.gpt_label.clone());
    super::DualAiProbeResult {
        claude_status: rec.claude_status.clone(),
        claude_label: rec.claude_label.clone(),
        claude_probe_detail: rec.claude_probe_detail.clone(),
        gemini_status: rec.gemini_status.clone(),
        gemini_label: rec.gemini_label.clone(),
        gpt_status,
        gpt_label,
        gpt_probe_detail: rec.gpt_probe_detail.clone(),
        cf_blocked: rec.cf_blocked,
        web_cf_challenge: rec.web_cf_challenge,
        claude_delay_ms: rec.claude_delay_ms,
        probed_at: Instant::now(),
    }
}

fn header_str(resp: &reqwest::Response, name: &str) -> String {
    resp.headers()
        .get(name)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string()
}

fn build_no_redir_proxy_client(proxy_url: &str, timeout_secs: u64) -> Option<reqwest::Client> {
    reqwest::Client::builder()
        .proxy(
            reqwest::Proxy::all(proxy_url)
                .inspect_err(|e| {
                    super::log_throttle::swallow("gpt_proxy_url_invalid", "parse_error", e)
                })
                .ok()?,
        )
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(timeout_secs))
        .user_agent(GPT_PROBE_UA)
        .build()
        .inspect_err(|e| super::log_throttle::swallow("gpt_client_build_failed", "io_error", e))
        .ok()
}

async fn run_single_gpt_probe_attempt(
    proxy_url: &str,
    timeout_secs: u64,
) -> (&'static str, &'static str, String) {
    let Some(client) = build_no_redir_proxy_client(proxy_url, timeout_secs) else {
        return ("unknown", "GPT 待测", "GPT 探针客户端初始化失败".into());
    };

    let api_fut = async {
        let t0 = Instant::now();
        match client.get(GPT_API_MODELS_URL).send().await {
            Ok(resp) => {
                let status = resp.status().as_u16();
                let cf_mit = header_str(&resp, "cf-mitigated");
                let body = resp.text().await.unwrap_or_else(|e| {
                    super::log_throttle::swallow_reqwest(
                        "gpt_api_probe_body",
                        &e,
                        Some(t0.elapsed().as_millis() as u64),
                    );
                    String::new()
                });
                let snippet: String = body.chars().take(1500).collect();
                classify_gpt_api_response(status, &cf_mit, &snippet)
            }
            Err(e) => {
                super::log_throttle::swallow_reqwest(
                    "gpt_api_probe_failed",
                    &e,
                    Some(t0.elapsed().as_millis() as u64),
                );
                let reason = if e.is_timeout() {
                    format!("api.openai.com 超时 (>{timeout_secs}s)")
                } else {
                    "api.openai.com 连接失败".to_string()
                };
                GptSignal::Unknown(reason)
            }
        }
    };

    let web_fut = async {
        let t0 = Instant::now();
        match client.get(GPT_WEB_HOME_URL).send().await {
            Ok(resp) => {
                let status = resp.status().as_u16();
                let loc = header_str(&resp, "location");
                let cf_mit = header_str(&resp, "cf-mitigated");
                let body = resp.text().await.unwrap_or_else(|e| {
                    super::log_throttle::swallow_reqwest(
                        "gpt_web_probe_body",
                        &e,
                        Some(t0.elapsed().as_millis() as u64),
                    );
                    String::new()
                });
                let snippet: String = body.chars().take(2400).collect();
                classify_gpt_web_response(status, &loc, &cf_mit, &snippet)
            }
            Err(e) => {
                super::log_throttle::swallow_reqwest(
                    "gpt_web_probe_failed",
                    &e,
                    Some(t0.elapsed().as_millis() as u64),
                );
                let reason = if e.is_timeout() {
                    format!("chatgpt.com 超时 (>{timeout_secs}s)")
                } else {
                    "chatgpt.com 连接失败".to_string()
                };
                GptSignal::Unknown(reason)
            }
        }
    };

    let (api_sig, web_sig) = tokio::join!(api_fut, web_fut);
    combine_gpt_probe_signals(&api_sig, &web_sig)
}

/// 经由本地 Clash 混合代理执行 ChatGPT / OpenAI / Codex 无状态探测（独立连接池 + 冷握手 1 次自动重试：`6s -> 7s`）
pub(crate) async fn probe_gpt_via_proxy(proxy_url: &str) -> (&'static str, &'static str, String) {
    let mut last_detail = String::new();
    for (attempt, timeout_secs) in [(0usize, 6u64), (1usize, 7u64)] {
        let res = run_single_gpt_probe_attempt(proxy_url, timeout_secs).await;
        if res.0 != "unknown" {
            return res;
        }
        last_detail = res.2;
        if attempt == 0 {
            tokio::time::sleep(Duration::from_millis(400)).await;
        }
    }
    ("unknown", "GPT 待测", last_detail)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gpt_api_401_and_web_200_yields_ok() {
        let api = classify_gpt_api_response(
            401,
            "",
            r#"{"error":{"message":"You didn't provide an API key.","type":"invalid_request_error"}}"#,
        );
        let web = classify_gpt_web_response(200, "", "", "<html><title>ChatGPT</title></html>");
        let (st, lbl, detail) = combine_gpt_probe_signals(&api, &web);
        assert_eq!((st, lbl), ("ok", "GPT ✓"));
        assert!(detail.contains("api.openai.com"));
        assert!(detail.contains("chatgpt.com"));
    }

    #[test]
    fn vpn_unable_to_load_site_blocks_even_when_api_401_passes() {
        let api = classify_gpt_api_response(
            401,
            "",
            r#"{"error":{"type":"invalid_request_error","message":"Missing API key"}}"#,
        );
        let web = classify_gpt_web_response(
            403,
            "",
            "",
            "<html><body><h1>Unable to load site</h1><p>If you are using a VPN, try turning it off.</p></body></html>",
        );
        let (st, lbl, detail) = combine_gpt_probe_signals(&api, &web);
        assert_eq!((st, lbl), ("blocked", "GPT 拉黑"));
        assert!(detail.contains("VPN"), "detail={detail}");
        assert!(detail.contains("api.openai.com"), "detail={detail}");
    }

    #[test]
    fn unsupported_country_region_territory_maps_to_restricted() {
        let api = classify_gpt_api_response(
            403,
            "",
            r#"{"error":{"code":"unsupported_country_region_territory","message":"Country, region, or territory not supported"}}"#,
        );
        let web = classify_gpt_web_response(200, "", "", "<html>ChatGPT</html>");
        let (st, lbl, _) = combine_gpt_probe_signals(&api, &web);
        assert_eq!((st, lbl), ("restricted", "GPT 限区"));
    }

    #[test]
    fn cf_challenge_on_web_marks_cf_challenge() {
        let api = classify_gpt_api_response(401, "", r#"{"error":{"type":"invalid_request_error"}}"#);
        let web = classify_gpt_web_response(
            403,
            "",
            "challenge",
            "<html><title>Just a moment...</title><script src=\"/cdn-cgi/challenge-platform/...\"></script></html>",
        );
        let (st, lbl, _) = combine_gpt_probe_signals(&api, &web);
        assert_eq!((st, lbl), ("cf_challenge", "GPT 弹盾"));
    }

    #[test]
    fn server_5xx_and_spoofed_redirect_never_produce_false_green() {
        for status in [500u16, 502, 503, 504, 429] {
            let api = classify_gpt_api_response(status, "", "upstream error");
            let web = classify_gpt_web_response(status, "", "", "service unavailable");
            let (st, lbl, _) = combine_gpt_probe_signals(&api, &web);
            assert_eq!((st, lbl), ("unknown", "GPT 待测"), "status={status}");
        }
        let spoof_web = classify_gpt_web_response(302, "https://captive.portal.local/login", "", "");
        assert!(matches!(spoof_web, GptSignal::Unknown(_)));
        let legit_web = classify_gpt_web_response(302, "https://auth.openai.com/authorize", "", "");
        assert!(matches!(legit_web, GptSignal::Ok(_)));
    }

    #[test]
    fn single_leg_timeout_degrades_gracefully_without_false_block() {
        let api_timeout = GptSignal::Unknown("api.openai.com 超时 (>6s)".into());
        let web_ok = classify_gpt_web_response(200, "", "", "<html>ChatGPT</html>");
        assert_eq!(
            combine_gpt_probe_signals(&api_timeout, &web_ok).0,
            "ok"
        );
        let api_ok = classify_gpt_api_response(401, "", r#"{"error":{"type":"invalid_request_error"}}"#);
        let web_timeout = GptSignal::Unknown("chatgpt.com 超时 (>6s)".into());
        let (st, _, detail) = combine_gpt_probe_signals(&api_ok, &web_timeout);
        assert_eq!(st, "ok");
        assert!(detail.contains("chatgpt.com 超时"), "单腿 Unknown 明细不得被丢弃: {detail}");
        assert_eq!(
            combine_gpt_probe_signals(&api_timeout, &web_timeout).0,
            "unknown"
        );
        // 401 响应若同时包含 unauthorized 与 VPN 拦截文案，必须优先识别为 Blocked 绝不假绿
        assert!(matches!(
            classify_gpt_api_response(401, "", "Unauthorized: Unable to load site. If you are using a VPN"),
            GptSignal::Blocked(_)
        ));
        // 2xx 正常页面内嵌 turnstile / challenge-platform 脚本引用绝不得误判为 CF 弹盾
        let ok_with_turnstile = classify_gpt_web_response(
            200,
            "",
            "",
            r#"<html><script src="https://challenges.cloudflare.com/turnstile/v0/api.js"></script><script src="/cdn-cgi/challenge-platform/scripts/jsd/main.js"></script></html>"#,
        );
        assert!(
            matches!(ok_with_turnstile, GptSignal::Ok(_)),
            "200 正常页内嵌 turnstile 脚本不得误判弹盾: {ok_with_turnstile:?}"
        );
    }

    #[test]
    fn needs_gpt_backfill_handles_legacy_empty_and_unknown_only() {
        assert!(needs_gpt_backfill("ok", ""));
        assert!(needs_gpt_backfill("ok", "unknown"));
        assert!(needs_gpt_backfill("cf_challenge", ""));
        assert!(!needs_gpt_backfill("ok", "ok"));
        assert!(!needs_gpt_backfill("ok", "blocked"));
        assert!(!needs_gpt_backfill("blocked", "unknown"));
        assert!(!needs_gpt_backfill("unknown", "unknown"));
    }
}
