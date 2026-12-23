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
pub(super) const PROBE_BODY_MAX_BYTES: usize = 64 * 1024;

/// 统一有界流式 HTTP 文本读体原语：最多读取 `max_bytes` 字节即停止，按 UTF-8 安全解码，防恶意代理响应流引发 OOM
pub(super) async fn read_resp_text_capped(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<String, reqwest::Error> {
    let mut buf = Vec::with_capacity(max_bytes.min(16 * 1024));
    while buf.len() < max_bytes {
        match resp.chunk().await? {
            Some(chunk) => {
                let remain = max_bytes.saturating_sub(buf.len());
                buf.extend_from_slice(&chunk[..chunk.len().min(remain)]);
            }
            None => break,
        }
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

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

fn contains_strict_vpn_block_marker(body_low: &str) -> bool {
    body_low.contains("unable to load site")
        || body_low.contains("if you are using a vpn")
        || body_low.contains("you do not have access to chatgpt.com")
        || body_low.contains("sorry, you have been blocked")
        || body_low.contains("error 1020")
        || body_low.contains("cf-error-code")
}

fn contains_vpn_or_waf_block_marker(body_low: &str) -> bool {
    contains_strict_vpn_block_marker(body_low) || body_low.contains("access denied")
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
    // P2-6：2xx 正常页面仅认强 VPN/WAF 封禁特征，避免前端 bundle/文案偶含泛化词 "access denied" 误判拉黑
    let hit_vpn_block = if (200..300).contains(&status) {
        contains_strict_vpn_block_marker(&body_low)
    } else {
        contains_vpn_or_waf_block_marker(&body_low)
    };
    if hit_vpn_block {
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
        agy_country_code: String::new(),
        gpt_status: "unknown".into(),
        gpt_label: "GPT 待测".into(),
        gpt_probe_detail: String::new(),
        cf_blocked: false,
        web_cf_challenge: false,
        claude_delay_ms: None,
        verified_at_unix: 0,
        probed_at_ms: 0,
        probed_at: Instant::now(),
    }
}

/// 判定单次 Claude 探测是否属于「有 HTTP 响应的未归类 unknown」（例如 B9 未归类 403，此时 `claude_delay_ms.is_some()`）。
pub(crate) fn is_claude_unknown_with_http_response(live: &super::DualAiProbeResult) -> bool {
    live.claude_status == "unknown" && live.claude_delay_ms.is_some()
}

/// 将实时多平台探针结果按平台独立合并回写到既有持久化节点记录，返回是否有任意平台字段实际更新：
/// - B1：无 HTTP 响应的 `unknown` 绝不改写已有确定结论与时间戳；各平台（Claude / AGY / GPT）字段独立合并；
/// - B9：有 HTTP 响应的 `unknown`（如未归类 403）可推翻旧的 `ok`/`cf_challenge`/`offline`，但绝不得洗白 `blocked`/`cf_403`；
/// - `force_reprobe=true` 时仅在 AGY 本次拿到有效非 `unknown` 结论时允许清空旧脏 `agy_country_code`。
pub(crate) fn apply_live_dual_ai_to_record_with_force(
    rec: &mut super::VerifiedNodeRecord,
    live: &super::DualAiProbeResult,
    probe_ts: i64,
    force_reprobe: bool,
) -> bool {
    let mut updated_any = false;

    // 1. Claude 平台独立合并
    let cur_claude_hard_blocked =
        rec.blocked_country || matches!(rec.claude_status.as_str(), "blocked" | "cf_403");
    let claude_has_http_unknown = is_claude_unknown_with_http_response(live);
    let allow_claude_update = if live.claude_status == "unknown" {
        if claude_has_http_unknown {
            !cur_claude_hard_blocked
        } else {
            rec.claude_status == "unknown" && !live.claude_probe_detail.is_empty()
        }
    } else {
        !(rec.blocked_country && live.claude_status != "blocked")
    };
    if allow_claude_update {
        rec.claude_status = live.claude_status.clone();
        rec.claude_label = live.claude_label.clone();
        rec.claude_probe_detail = live.claude_probe_detail.clone();
        rec.cf_blocked = live.cf_blocked || rec.blocked_country;
        rec.web_cf_challenge = live.web_cf_challenge;
        rec.claude_delay_ms = live.claude_delay_ms.or(rec.claude_delay_ms);
        updated_any = true;
    }

    // 2. AGY / Gemini 平台独立合并（无响应 unknown 不覆盖已有确定结论与国码）
    if live.gemini_status != "unknown" {
        rec.gemini_status = live.gemini_status.clone();
        rec.gemini_label = live.gemini_label.clone();
        if force_reprobe || !live.agy_country_code.is_empty() {
            rec.agy_country_code = live.agy_country_code.clone();
        }
        updated_any = true;
    } else if !live.agy_country_code.is_empty() && rec.agy_country_code.is_empty() {
        rec.agy_country_code = live.agy_country_code.clone();
        updated_any = true;
    }

    // 3. GPT 平台独立合并（无响应 unknown 不覆盖已有确定结论）
    if live.gpt_status != "unknown" {
        rec.gpt_status = live.gpt_status.clone();
        rec.gpt_label = live.gpt_label.clone();
        rec.gpt_probe_detail = live.gpt_probe_detail.clone();
        updated_any = true;
    }

    if updated_any {
        // B4：AI 复测仅更新独立 ai_probed_at_unix，严禁改写深测 verified_at_unix 续期 72h 缓存
        rec.ai_probed_at_unix = probe_ts;
    }
    updated_any
}

/// 纯状态机核心：在已持有的磁盘缓存与稳定性缓存一致状态内校验单调护栏并合并双平台探测结果。
/// - 返回 `(accepted, stab_dirty, effective_rec)`：
///   - 命中磁盘已有更新记录或并发恢复护栏时：`accepted = false, stab_dirty = false`，绝不推进稳定性离线轮次，返回磁盘最新记录；
///   - 护栏通过时：在同临界区内推进稳定性离线轮次（或优先使用 `latest_stab_offline_rounds`），写入真实 `probe_ts` 并返回最新合并记录。
#[allow(clippy::too_many_arguments)]
pub(crate) fn merge_dual_ai_into_maps_guarded(
    disk_map: &mut std::collections::HashMap<String, super::VerifiedNodeRecord>,
    stab_map: Option<&mut std::collections::HashMap<String, super::NodeStabilityRecord>>,
    node_name: &str,
    probe_ts: i64,
    now_secs: i64,
    fallback_base: super::VerifiedNodeRecord,
    live: &super::DualAiProbeResult,
    updated_offline_rounds: Option<u8>,
    force_reprobe: bool,
) -> (bool, bool, Option<super::VerifiedNodeRecord>) {
    let latest_stab_offline_rounds = stab_map
        .as_deref()
        .and_then(|m| m.get(node_name))
        .map(|r| super::effective_offline_rounds(r, now_secs));
    let latest_claude_probe_ts = stab_map
        .as_deref()
        .and_then(|m| m.get(node_name))
        .map(|r| r.claude_verified_at_unix)
        .filter(|&ts| ts > 0);
    let existing = disk_map.get(node_name);
    if !super::node_health_policy::should_accept_dual_ai_disk_merge_with_claude_ts(
        existing,
        probe_ts,
        &live.claude_status,
        latest_stab_offline_rounds,
        latest_claude_probe_ts,
    ) {
        return (false, false, existing.cloned());
    }
    let mut merged = existing.cloned().unwrap_or(fallback_base);
    let mut adjusted_live = live.clone();
    if !merged.country_code.is_empty() {
        (adjusted_live.gemini_status, adjusted_live.gemini_label) =
            super::agy_probe::apply_country_restriction_to_agy(
                &merged.country_code,
                adjusted_live.gemini_status,
                adjusted_live.gemini_label,
            );
    }
    let updated_any =
        apply_live_dual_ai_to_record_with_force(&mut merged, &adjusted_live, probe_ts, force_reprobe);
    if !updated_any && existing.is_some() {
        return (false, false, existing.cloned());
    }
    let mut stab_dirty = false;
    let advanced_rounds = if updated_offline_rounds.is_none() {
        if let Some(smap) = stab_map {
            if matches!(live.claude_status.as_str(), "ok" | "cf_challenge" | "offline") {
                let entry = smap.entry(node_name.to_string()).or_default();
                if entry.last_offline_round_unix > probe_ts
                    && entry.last_offline_round_unix <= now_secs.max(probe_ts)
                {
                    None
                } else {
                    stab_dirty = true;
                    Some(super::apply_offline_round_to_record(
                        entry,
                        live.claude_status == "offline",
                        probe_ts,
                    ))
                }
            } else {
                None
            }
        } else {
            None
        }
    } else {
        None
    };
    // 优先使用稳定性缓存权威最新离线轮次（锁内刚推进的或已有最新值），仅在缺失时回退调用方传入值
    if let Some(rounds) = advanced_rounds
        .or(latest_stab_offline_rounds)
        .or(updated_offline_rounds)
    {
        merged.consecutive_offline_rounds = rounds;
    }
    disk_map.insert(node_name.to_string(), merged.clone());
    (true, stab_dirty, Some(merged))
}

/// 带单调时间戳护栏与 `force_reprobe` 语义的磁盘合并回写（严格锁序 `verified_disk_cache` → `stability_cache` 消除 TOCTOU）：
/// - 命中磁盘已有更新记录的护栏时，不推进稳定性离线轮次、不覆写磁盘，直接返回磁盘最新记录而非过时的 `live`。
pub(crate) fn persist_dual_ai_with_monotonic_guard_force(
    node_name: &str,
    probe_ts: i64,
    fallback_base: super::VerifiedNodeRecord,
    live: &super::DualAiProbeResult,
    updated_offline_rounds: Option<u8>,
    force_reprobe: bool,
) -> Option<super::VerifiedNodeRecord> {
    if node_name.trim().is_empty() {
        return None;
    }
    let now_secs = chrono::Utc::now().timestamp();
    let (accepted, effective_rec) = match super::verified_disk_cache().write() {
        Ok(mut disk_map) => {
            let mut stab_guard = match super::stability_cache().write() {
                Ok(g) => Some(g),
                Err(e) => {
                    crate::logger::log_swallow("mihomo", "stability_cache_write_poisoned", &e);
                    None
                }
            };
            let (accepted, stab_dirty, rec) = merge_dual_ai_into_maps_guarded(
                &mut disk_map,
                stab_guard.as_deref_mut(),
                node_name,
                probe_ts,
                now_secs,
                fallback_base,
                live,
                updated_offline_rounds,
                force_reprobe,
            );
            if stab_dirty {
                if let Some(smap) = stab_guard.as_deref() {
                    super::persist_stability_map(smap);
                }
            }
            if accepted {
                super::persist_verified_disk_map(&disk_map);
            }
            (accepted, rec)
        }
        Err(e) => {
            crate::logger::log_swallow("mihomo", "verified_disk_cache_write_poisoned", &e);
            (false, None)
        }
    };
    if accepted {
        if let Some(ref rec) = effective_rec {
            super::sync_verified_memory_caches(node_name, rec);
        }
    }
    effective_rec
}

/// 读取节点既有的 AGY / GPT 实测字段（优先磁盘，其次内存，默认待测；保留内存 `agy_country_code` 不擦除）
pub(crate) fn existing_non_claude_ai_fields(
    disk: Option<super::VerifiedNodeRecord>,
    mem: Option<super::DualAiProbeResult>,
) -> (String, String, String, String, String, String) {
    let agy_cc = disk
        .as_ref()
        .map(|r| r.agy_country_code.clone())
        .filter(|s| !s.is_empty())
        .or_else(|| mem.as_ref().map(|d| d.agy_country_code.clone()).filter(|s| !s.is_empty()))
        .unwrap_or_default();
    disk.map(|r| {
        let (gs, gl) = normalize_gpt_status_and_label(r.gpt_status, r.gpt_label);
        (r.gemini_status, r.gemini_label, gs, gl, r.gpt_probe_detail, agy_cc.clone())
    })
    .or_else(|| {
        mem.map(|d| (d.gemini_status, d.gemini_label, d.gpt_status, d.gpt_label, d.gpt_probe_detail, agy_cc.clone()))
    })
    .unwrap_or_else(|| {
        (
            "unknown".to_string(),
            "AGY 待测".to_string(),
            "unknown".to_string(),
            "GPT 待测".to_string(),
            String::new(),
            agy_cc,
        )
    })
}

/// 从持久化核验记录构造带 GPT 默认值兼容的 `DualAiProbeResult`（使用独立 AI 探测时间戳）
pub(crate) fn dual_ai_from_verified_record(
    rec: &super::VerifiedNodeRecord,
) -> super::DualAiProbeResult {
    let (gpt_status, gpt_label) =
        normalize_gpt_status_and_label(rec.gpt_status.clone(), rec.gpt_label.clone());
    let ai_ts = rec.effective_ai_probed_at_unix();
    super::DualAiProbeResult {
        claude_status: rec.claude_status.clone(),
        claude_label: rec.claude_label.clone(),
        claude_probe_detail: rec.claude_probe_detail.clone(),
        gemini_status: rec.gemini_status.clone(),
        gemini_label: rec.gemini_label.clone(),
        agy_country_code: rec.agy_country_code.clone(),
        gpt_status,
        gpt_label,
        gpt_probe_detail: rec.gpt_probe_detail.clone(),
        cf_blocked: rec.cf_blocked,
        web_cf_challenge: rec.web_cf_challenge,
        claude_delay_ms: rec.claude_delay_ms,
        verified_at_unix: ai_ts,
        probed_at_ms: ai_ts.saturating_mul(1000),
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
                let body = read_resp_text_capped(resp, PROBE_BODY_MAX_BYTES)
                    .await
                    .unwrap_or_else(|e| {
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
                let body = read_resp_text_capped(resp, PROBE_BODY_MAX_BYTES)
                    .await
                    .unwrap_or_else(|e| {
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
        // 2xx 正常页面内嵌 turnstile / challenge-platform 脚本引用或泛化词 "access denied" 绝不得误判为弹盾或拉黑
        let ok_with_turnstile = classify_gpt_web_response(
            200,
            "",
            "",
            r#"<html><script src="https://challenges.cloudflare.com/turnstile/v0/api.js"></script><script src="/cdn-cgi/challenge-platform/scripts/jsd/main.js"></script><script>const MSG="Access denied";</script></html>"#,
        );
        assert!(
            matches!(ok_with_turnstile, GptSignal::Ok(_)),
            "200 正常页内嵌 turnstile 脚本或泛化词 access denied 不得误判弹盾/拉黑: {ok_with_turnstile:?}"
        );
        assert!(matches!(
            classify_gpt_web_response(403, "", "", "<html>Access Denied</html>"),
            GptSignal::Blocked(_)
        ));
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

    #[test]
    fn force_reprobe_overwrites_stale_agy_country_code_while_backfill_preserves_it() {
        let mut rec = super::super::VerifiedNodeRecord {
            country_code: "US".into(),
            masked_ip: "1.2.xx.xx".into(),
            asn_org: "Test".into(),
            asn_purity: "ISP".into(),
            risk_level: "isp".into(),
            risk_detail: String::new(),
            blocked_country: false,
            claude_status: "ok".into(),
            claude_label: "Claude ✓".into(),
            claude_probe_detail: String::new(),
            gemini_status: "ok".into(),
            gemini_label: "AGY 连通".into(),
            agy_country_code: "SG".into(),
            gpt_status: "ok".into(),
            gpt_label: "GPT ✓".into(),
            gpt_probe_detail: String::new(),
            cf_blocked: false,
            web_cf_challenge: false,
            claude_delay_ms: Some(120),
            multi_ip_pool: false,
            multi_ip_sample_count: 1,
            exit_trace_success_count: 3,
            ipv6_leak_risk: false,
            ipv6_leak_detail: String::new(),
            verified_at_unix: 1000,
            ai_probed_at_unix: 1000,
            probe_schema_version: 3,
            consecutive_offline_rounds: 0,
        };
        let empty_live = unknown_dual_ai_result("");
        // B1：无 HTTP 响应的全 unknown 不改写已有确定结论、跨区国码与时间戳（即使 force_reprobe=true）
        assert!(!apply_live_dual_ai_to_record_with_force(&mut rec, &empty_live, 1234, false));
        assert_eq!(rec.agy_country_code, "SG");
        assert_eq!(rec.verified_at_unix, 1000);
        assert_eq!(rec.ai_probed_at_unix, 1000);
        assert!(!apply_live_dual_ai_to_record_with_force(&mut rec, &empty_live, 1500, true));
        assert_eq!(rec.agy_country_code, "SG");
        assert_eq!(rec.verified_at_unix, 1000);
        assert_eq!(rec.ai_probed_at_unix, 1000);

        // B4：AGY 拿到有效响应时仅更新独立 ai_probed_at_unix，深测 verified_at_unix 保持 1000 不续期
        let mut agy_ok_live = unknown_dual_ai_result("");
        agy_ok_live.gemini_status = "ok".into();
        agy_ok_live.gemini_label = "AGY 连通".into();
        assert!(apply_live_dual_ai_to_record_with_force(&mut rec, &agy_ok_live, 1234, false));
        assert_eq!(rec.agy_country_code, "SG");
        assert_eq!(rec.ai_probed_at_unix, 1234);
        assert_eq!(rec.verified_at_unix, 1000);
        assert!(apply_live_dual_ai_to_record_with_force(&mut rec, &agy_ok_live, 1500, true));
        assert_eq!(rec.agy_country_code, "");
        assert_eq!(rec.ai_probed_at_unix, 1500);
        assert_eq!(rec.verified_at_unix, 1000);
    }

    #[test]
    fn rt_p1_2_monotonic_guard_returns_newer_disk_record_prevents_toctou_and_prefers_latest_stab_rounds() {
        use std::collections::HashMap;

        let make_rec = |ts: i64, status: &str, rounds: u8| super::super::VerifiedNodeRecord {
            country_code: "US".into(),
            masked_ip: "1.2.xx.xx".into(),
            asn_org: "Test".into(),
            asn_purity: "ISP".into(),
            risk_level: "isp".into(),
            risk_detail: String::new(),
            blocked_country: false,
            claude_status: status.into(),
            claude_label: if status == "ok" { "Claude ✓" } else { "Claude 超时" }.into(),
            claude_probe_detail: String::new(),
            gemini_status: "ok".into(),
            gemini_label: "AGY 连通".into(),
            agy_country_code: "US".into(),
            gpt_status: "ok".into(),
            gpt_label: "GPT ✓".into(),
            gpt_probe_detail: String::new(),
            cf_blocked: false,
            web_cf_challenge: false,
            claude_delay_ms: Some(120),
            multi_ip_pool: false,
            multi_ip_sample_count: 1,
            exit_trace_success_count: 3,
            ipv6_leak_risk: false,
            ipv6_leak_detail: String::new(),
            verified_at_unix: ts,
            ai_probed_at_unix: ts,
            probe_schema_version: 3,
            consecutive_offline_rounds: rounds,
        };

        let mut disk_map = HashMap::new();
        let mut stab_map = HashMap::new();
        // 磁盘已有更新时间戳 ts=2000 的 ok 记录
        disk_map.insert("node-a".into(), make_rec(2000, "ok", 0));
        let mut stale_offline = unknown_dual_ai_result("timeout");
        stale_offline.claude_status = "offline".into();
        stale_offline.claude_label = "Claude 超时".into();

        // 1) 较早 probe_ts=1900 落盘被护栏拒绝：不推进 stability_cache，且返回磁盘最新 ok 记录而非过时 live
        let (accepted, stab_dirty, effective) = merge_dual_ai_into_maps_guarded(
            &mut disk_map,
            Some(&mut stab_map),
            "node-a",
            1900,
            2050,
            make_rec(1800, "ok", 0),
            &stale_offline,
            None,
            false,
        );
        assert!(!accepted);
        assert!(!stab_dirty, "护栏拒绝时绝不得推进 stability_cache 离线轮次");
        assert!(!stab_map.contains_key("node-a"));
        let ret = effective.expect("护栏拒绝时应返回磁盘最新记录");
        assert_eq!(ret.claude_status, "ok");
        assert_eq!(ret.verified_at_unix, 2000);
        assert_eq!(ret.ai_probed_at_unix, 2000);

        // 2) 护栏通过但调用方传入过时 updated_offline_rounds=Some(3)，而 stability_cache 最新有效轮次为 0 -> 优先用 0，且 ai_probed_at_unix 写入真实 probe_ts=2100（不以 now_secs=2600 覆写），同时深测 verified_at_unix 保持 2000 不续期
        let mut stab_rec = super::super::NodeStabilityRecord::default();
        super::super::apply_offline_round_to_record(&mut stab_rec, false, 2090);
        stab_map.insert("node-a".into(), stab_rec);
        let mut ok_live = unknown_dual_ai_result("");
        ok_live.claude_status = "ok".into();
        ok_live.claude_label = "Claude ✓".into();
        ok_live.gemini_status = "ok".into();
        ok_live.gemini_label = "AGY 连通".into();
        let (accepted2, _, effective2) = merge_dual_ai_into_maps_guarded(
            &mut disk_map,
            Some(&mut stab_map),
            "node-a",
            2100,
            2600,
            make_rec(2000, "ok", 0),
            &ok_live,
            Some(3),
            false,
        );
        assert!(accepted2);
        let ret2 = effective2.expect("写盘通过应返回合并记录");
        assert_eq!(ret2.consecutive_offline_rounds, 0, "必须优先采用 latest_stab_offline_rounds=0 而非过时传参 3");
        assert_eq!(ret2.ai_probed_at_unix, 2100, "必须写入真实 probe_ts，不得以落盘延迟时刻 now_secs=2600 覆写");
        assert_eq!(ret2.verified_at_unix, 2000, "AI 复测不得改写深测 verified_at_unix");

        // 3) P2 #6：stab_map 已有较新 last_offline_round_unix=2200，乱序旧 probe_ts=2150 不得误重置或推进离线轮次
        let mut stale_stab = super::super::NodeStabilityRecord {
            consecutive_offline_rounds: 2,
            last_offline_round_unix: 2200,
            ..Default::default()
        };
        assert_eq!(
            super::super::apply_offline_round_to_record(&mut stale_stab, true, 2150),
            2,
            "更早 probe_ts 不得重置已有更新的离线轮次"
        );
        assert_eq!(stale_stab.last_offline_round_unix, 2200);
        assert_eq!(
            super::super::apply_offline_round_to_record(&mut stale_stab, false, 2150),
            2,
            "更早 probe_ts 的恢复信号也不得清零更新的离线轮次"
        );
        let mut disk_map2 = HashMap::new();
        let mut stab_map2 = HashMap::new();
        stab_map2.insert("node-b".into(), stale_stab);
        let (acc3, dirty3, _) = merge_dual_ai_into_maps_guarded(
            &mut disk_map2,
            Some(&mut stab_map2),
            "node-b",
            2150,
            2250,
            make_rec(2000, "offline", 2),
            &stale_offline,
            None,
            false,
        );
        assert!(acc3);
        assert!(!dirty3, "entry.last_offline_round_unix > probe_ts 时不得脏写 stability_cache");
        assert_eq!(stab_map2.get("node-b").unwrap().consecutive_offline_rounds, 2);
    }
}
