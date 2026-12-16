//! 多 AI 平台（Claude / Gemini·AGY / GPT·Codex）实时连接收录、归属识别与用途分类（独立子模块）。
//!
//! 职责边界：
//! - 严格保留 Claude 原有全部收录、分类与脱组判定口径；
//! - 精准收录 Gemini / Antigravity 与 ChatGPT / OpenAI / Codex 连接并标注 `ai_platform`；
//! - 严禁收录浏览器访问普通 `google.com` / `youtube.com` / `gstatic.com` 的无关网页流量。

use super::extract_host_without_port;

pub(super) fn host_matches_suffix(host: &str, suffix: &str) -> bool {
    host == suffix || host.ends_with(&format!(".{suffix}"))
}

pub(super) fn is_ip_or_local_host(host: &str) -> bool {
    let trimmed = host.trim().trim_matches(|c| c == '[' || c == ']');
    trimmed.is_empty()
        || trimmed == "unknown"
        || trimmed == "localhost"
        || trimmed.ends_with(".local")
        || trimmed.ends_with(".lan")
        || trimmed.parse::<std::net::IpAddr>().is_ok()
}

/// 默认平台标识（用于兼容旧版序列化数据）
pub(crate) fn default_ai_platform() -> String {
    "claude".to_string()
}

/// Gemini / Antigravity (AGY) 核心 AI 业务域（绝不含普通 `google.com`/`youtube.com`/`gstatic.com`）
pub const GEMINI_AI_CORE_DOMAINS: &[&str] = &[
    "gemini.google.com",
    "generativelanguage.googleapis.com",
    "aistudio.google.com",
    "ai.google.dev",
    "ai.dev",
    "antigravity.google",
    "cloudcode-pa.googleapis.com",
    "daily-cloudcode-pa.googleapis.com",
    "daily-cloudcode-pa.sandbox.googleapis.com",
    "aicode.googleapis.com",
    "businessaicode.googleapis.com",
    "deepmind.google",
    "deepmind.com",
    "makersuite.google.com",
    "alkalimakersuite-pa.clients6.google.com",
];

/// Gemini / Antigravity 客户端与语言服务进程（小写归一化匹配）
pub const GEMINI_AI_PROCESSES: &[&str] = &[
    "antigravity.exe",
    "antigravity",
    "agy.exe",
    "agy",
    "language_server.exe",
    "language_server_windows_x64.exe",
];

/// ChatGPT / OpenAI / Codex 核心 AI 业务域
pub const GPT_AI_CORE_DOMAINS: &[&str] = &[
    "openai.com",
    "chatgpt.com",
    "oaistatic.com",
    "oaiusercontent.com",
    "chat.com",
    "sora.com",
];

/// ChatGPT / Codex 桌面端与 CLI 进程（小写归一化匹配）
pub const GPT_AI_PROCESSES: &[&str] = &[
    "chatgpt.exe",
    "chatgpt",
    "codex.exe",
    "codex",
];

pub fn is_gemini_ai_domain(host_only: &str) -> bool {
    GEMINI_AI_CORE_DOMAINS
        .iter()
        .any(|&d| host_matches_suffix(host_only, d))
}

pub fn is_gemini_ai_process(proc_name: &str) -> bool {
    let low = proc_name.trim().to_ascii_lowercase();
    GEMINI_AI_PROCESSES.iter().any(|&p| low == p)
}

pub fn is_gpt_ai_domain(host_only: &str) -> bool {
    GPT_AI_CORE_DOMAINS
        .iter()
        .any(|&d| host_matches_suffix(host_only, d))
}

pub fn is_gpt_ai_process(proc_name: &str) -> bool {
    let low = proc_name.trim().to_ascii_lowercase();
    GPT_AI_PROCESSES.iter().any(|&p| low == p)
}

/// 判定单条 Mihomo 实时连接是否应收录至 AI 实时连接表（涵盖 Claude / Gemini·AGY / GPT·Codex）
pub(crate) fn is_audited_ai_connection(
    host_only: &str,
    effective_proc: &str,
    via_claude_fixed: bool,
    custom_claude_domains: &[String],
    lock_cf_and_stripe: bool,
) -> bool {
    let lower_proc = effective_proc.trim().to_ascii_lowercase();

    let is_kyc_domain = host_matches_suffix(host_only, "withpersona.com")
        || host_matches_suffix(host_only, "persona.co");
    let is_claude_exclusive_domain = !is_kyc_domain
        && crate::mihomo::CLAUDE_CORE_DOMAINS
            .iter()
            .any(|&d| host_matches_suffix(host_only, d));
    let is_claude_proc = lower_proc.contains("claude")
        || lower_proc == "cowork-svc.exe"
        || lower_proc == "cli-spawn-host.exe"
        || (lower_proc == "chrome-native-host.exe"
            && (is_claude_exclusive_domain || is_kyc_domain));

    let is_cf_hcaptcha_or_stripe = crate::mihomo::CF_STRIPE_OPTIONAL_DOMAINS
        .iter()
        .any(|&d| host_matches_suffix(host_only, d));
    let is_custom_claude_domain = custom_claude_domains
        .iter()
        .any(|d| host_matches_suffix(host_only, d));
    let is_cf_or_stripe_audited =
        is_cf_hcaptcha_or_stripe && (lock_cf_and_stripe || via_claude_fixed);

    let is_gemini = is_gemini_ai_domain(host_only) || is_gemini_ai_process(&lower_proc);
    let is_gpt = is_gpt_ai_domain(host_only) || is_gpt_ai_process(&lower_proc);

    is_claude_proc
        || is_claude_exclusive_domain
        || is_kyc_domain
        || is_custom_claude_domain
        || is_cf_or_stripe_audited
        || is_gemini
        || is_gpt
}

/// 精准判定单条连接的 AI 平台归属（域名优先，进程兜底，默认 `"claude"`）
pub fn resolve_conn_ai_platform(host_only: &str, proc_name: &str) -> &'static str {
    if is_gpt_ai_domain(host_only) {
        return "gpt";
    }
    if is_gemini_ai_domain(host_only) {
        return "gemini";
    }
    let is_claude_domain = crate::mihomo::CLAUDE_CORE_DOMAINS
        .iter()
        .any(|&d| host_matches_suffix(host_only, d));
    if is_claude_domain {
        return "claude";
    }
    if is_gpt_ai_process(proc_name) {
        return "gpt";
    }
    if is_gemini_ai_process(proc_name) {
        return "gemini";
    }
    "claude"
}

/// 针对 GPT / Gemini 已知业务域与 AGY 精准遥测域返回中文用途分类；未命中时返回 `None` 交回 Claude 主分类器
pub fn classify_multi_ai_domain_purpose(
    host_raw: &str,
    ai_platform: &str,
) -> Option<(&'static str, &'static str, &'static str, bool)> {
    let h = extract_host_without_port(host_raw);

    // 1. GPT / OpenAI / Codex 细分业务域
    if h == "api.openai.com" || h == "platform.openai.com" {
        return Some((
            "core_api",
            "OpenAI API",
            "OpenAI / Codex 模型推理与开发者平台核心接口",
            false,
        ));
    }
    if h == "auth.openai.com" || h == "auth0.openai.com" {
        return Some((
            "oauth",
            "OpenAI 登录",
            "ChatGPT / Codex 账号认证与 OAuth 授权登录接口",
            false,
        ));
    }
    if host_matches_suffix(&h, "oaistatic.com") || host_matches_suffix(&h, "oaiusercontent.com") {
        return Some((
            "asset_cdn",
            "OpenAI 资源",
            "ChatGPT 静态资源、上传附件与生成内容分发",
            false,
        ));
    }
    if host_matches_suffix(&h, "chatgpt.com")
        || host_matches_suffix(&h, "chat.com")
        || host_matches_suffix(&h, "sora.com")
    {
        return Some((
            "web_chat",
            "ChatGPT 主站",
            "ChatGPT / Sora 网页端与桌面端主界面及对话会话",
            false,
        ));
    }
    if host_matches_suffix(&h, "openai.com") {
        return Some((
            "web_chat",
            "OpenAI 官方",
            "OpenAI 官方主站、文档与认证关联服务",
            false,
        ));
    }

    // 2. Gemini / Antigravity (AGY) 精准遥测与细分业务域
    if h == "businessaicode.googleapis.com"
        || (ai_platform == "gemini"
            && (h == "play.googleapis.com" || h == "csp.withgoogle.com"))
    {
        return Some((
            "telemetry",
            "AGY 遥测",
            "Antigravity 客户端遥测上报接口（已由进程规则精准拦截）",
            false,
        ));
    }
    if h == "generativelanguage.googleapis.com"
        || h == "cloudcode-pa.googleapis.com"
        || h == "daily-cloudcode-pa.googleapis.com"
        || h == "daily-cloudcode-pa.sandbox.googleapis.com"
        || h == "aicode.googleapis.com"
    {
        return Some((
            "core_api",
            "Gemini / AGY API",
            "Google Gemini 与 Antigravity 代码智能体核心模型接口",
            false,
        ));
    }
    if host_matches_suffix(&h, "antigravity.google") {
        return Some((
            "web_chat",
            "AGY 官方",
            "Google Antigravity 官方主站与账号同步服务",
            false,
        ));
    }
    if host_matches_suffix(&h, "gemini.google.com")
        || host_matches_suffix(&h, "aistudio.google.com")
        || host_matches_suffix(&h, "makersuite.google.com")
        || host_matches_suffix(&h, "alkalimakersuite-pa.clients6.google.com")
    {
        return Some((
            "web_chat",
            "Gemini / AI Studio",
            "Google Gemini 网页端与 AI Studio 交互会话",
            false,
        ));
    }
    if host_matches_suffix(&h, "ai.google.dev")
        || host_matches_suffix(&h, "ai.dev")
        || host_matches_suffix(&h, "deepmind.google")
        || host_matches_suffix(&h, "deepmind.com")
    {
        return Some((
            "web_chat",
            "Google AI 生态",
            "Google AI / DeepMind 开发者文档与平台服务",
            false,
        ));
    }

    None
}

/// 判断连接是否属于 Claude 平台（兼容未显式填写 `ai_platform` 的旧结构）
pub fn is_claude_platform(ai_platform: &str) -> bool {
    let p = ai_platform.trim();
    p.is_empty() || p.eq_ignore_ascii_case("claude")
}

/// P1-1 防误掐：仅对 Claude 平台连接执行后台自动掐流与活跃会话判定，
/// 严禁把 Antigravity / ChatGPT / Codex 误认作 Claude 进程击穿共享域护栏，亦不自动掐断非 Claude 过渡期流量。
pub fn select_auto_cut_severe_leak_targets(conns: &[super::ClaudeConn]) -> Vec<&super::ClaudeConn> {
    let has_active_claude_session = conns.iter().any(|c| {
        if !is_claude_platform(&c.ai_platform) {
            return false;
        }
        let host_only = super::extract_host_without_port(&c.host);
        let is_core_or_kyc = crate::mihomo::CLAUDE_CORE_DOMAINS
            .iter()
            .any(|&d| super::host_matches_suffix(&host_only, d))
            || super::host_matches_suffix(&host_only, "withpersona.com")
            || super::host_matches_suffix(&host_only, "persona.co");
        is_core_or_kyc || matches!(c.client_surface.as_str(), "desktop" | "cli" | "orca")
    });
    let mut targets = Vec::new();
    for c in conns {
        if !c.anomaly || !c.severe_leak || c.id.is_empty() || !is_claude_platform(&c.ai_platform) {
            continue;
        }
        let host_only = super::extract_host_without_port(&c.host);
        let is_shared_infra = crate::mihomo::CF_STRIPE_OPTIONAL_DOMAINS
            .iter()
            .any(|&d| super::host_matches_suffix(&host_only, d));
        let is_claude_client = matches!(c.client_surface.as_str(), "desktop" | "cli" | "orca");
        if is_shared_infra && !is_claude_client && !has_active_claude_session {
            continue;
        }
        targets.push(c);
    }
    targets
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::killswitch::parse_claude_connections_with_options;
    use std::collections::HashMap;

    #[test]
    fn collects_claude_gemini_gpt_and_excludes_plain_google_youtube_browser_traffic() {
        let raw = r#"{
          "connections": [
            {
              "id": "c-claude",
              "upload": 1024, "download": 4096,
              "start": "2026-12-16T10:00:00Z",
              "rule": "DomainSuffix",
              "chains": ["US-01", "Claude-Fixed"],
              "metadata": { "process": "Claude.exe", "host": "api.anthropic.com", "destinationPort": "443" }
            },
            {
              "id": "c-gemini",
              "upload": 512, "download": 2048,
              "start": "2026-12-16T10:00:01Z",
              "rule": "DomainSuffix",
              "chains": ["US-01", "Claude-Fixed"],
              "metadata": { "process": "Antigravity.exe", "host": "daily-cloudcode-pa.sandbox.googleapis.com", "destinationPort": "443" }
            },
            {
              "id": "c-gpt-web",
              "upload": 512, "download": 2048,
              "start": "2026-12-16T10:00:02Z",
              "rule": "DomainSuffix",
              "chains": ["US-01", "Claude-Fixed"],
              "metadata": { "process": "chrome.exe", "host": "chatgpt.com", "destinationPort": "443" }
            },
            {
              "id": "c-codex-leak",
              "upload": 256, "download": 1024,
              "start": "2026-12-16T10:00:03Z",
              "rule": "MATCH",
              "chains": ["Proxy-Other"],
              "metadata": { "process": "codex.exe", "host": "api.openai.com", "destinationPort": "443" }
            },
            {
              "id": "c-google-noise",
              "upload": 256, "download": 1024,
              "start": "2026-12-16T10:00:04Z",
              "rule": "DomainSuffix",
              "chains": ["US-01", "Claude-Fixed"],
              "metadata": { "process": "chrome.exe", "host": "www.google.com", "destinationPort": "443" }
            },
            {
              "id": "c-youtube-noise",
              "upload": 256, "download": 1024,
              "start": "2026-12-16T10:00:05Z",
              "rule": "DomainSuffix",
              "chains": ["US-01", "Claude-Fixed"],
              "metadata": { "process": "chrome.exe", "host": "www.youtube.com", "destinationPort": "443" }
            },
            {
              "id": "c-gstatic-noise",
              "upload": 256, "download": 1024,
              "start": "2026-12-16T10:00:06Z",
              "rule": "DomainSuffix",
              "chains": ["US-01", "Claude-Fixed"],
              "metadata": { "process": "chrome.exe", "host": "fonts.gstatic.com", "destinationPort": "443" }
            }
          ]
        }"#;
        let conns = parse_claude_connections_with_options(
            raw,
            &HashMap::new(),
            &HashMap::new(),
            &[],
            &[],
            true,
        );
        assert_eq!(conns.len(), 4, "应精准收录 4 条 AI 连接，过滤 3 条普通 Google/YouTube 噪音");

        let codex = conns.iter().find(|c| c.id == "c-codex-leak").unwrap();
        assert_eq!(codex.ai_platform, "gpt");
        assert!(codex.anomaly, "脱组未走 Claude-Fixed 的 Codex 连接必须标 anomaly=true");
        assert!(!codex.is_unlisted_domain);
        assert_eq!(codex.purpose_label, "OpenAI API");
        assert_eq!(codex.client_surface, "cli");
        assert_eq!(codex.client_surface_label, "Codex CLI");

        let gpt_web = conns.iter().find(|c| c.id == "c-gpt-web").unwrap();
        assert_eq!(gpt_web.ai_platform, "gpt");
        assert!(!gpt_web.anomaly);
        assert!(!gpt_web.is_unlisted_domain);
        assert_eq!(gpt_web.purpose_label, "ChatGPT 主站");
        assert_eq!(gpt_web.client_surface, "web");

        let gemini = conns.iter().find(|c| c.id == "c-gemini").unwrap();
        assert_eq!(gemini.ai_platform, "gemini");
        assert!(!gemini.anomaly);
        assert!(!gemini.is_unlisted_domain);
        assert_eq!(gemini.purpose_label, "Gemini / AGY API");
        assert_eq!(gemini.client_surface, "desktop");

        let claude = conns.iter().find(|c| c.id == "c-claude").unwrap();
        assert_eq!(claude.ai_platform, "claude");
        assert!(!claude.anomaly);
    }

    #[test]
    fn resolve_platform_prefers_domain_and_falls_back_to_process() {
        assert_eq!(resolve_conn_ai_platform("chatgpt.com", "chrome.exe"), "gpt");
        assert_eq!(resolve_conn_ai_platform("gemini.google.com", "chrome.exe"), "gemini");
        assert_eq!(resolve_conn_ai_platform("api.anthropic.com", "codex.exe"), "claude");
        assert_eq!(resolve_conn_ai_platform("custom-cdn.example.com", "codex.exe"), "gpt");
        assert_eq!(resolve_conn_ai_platform("custom-cdn.example.com", "agy.exe"), "gemini");
        assert_eq!(resolve_conn_ai_platform("custom-cdn.example.com", "Claude.exe"), "claude");
    }

    #[test]
    fn purpose_classifier_covers_known_gpt_and_gemini_domains_without_unlisted_flag() {
        for (host, platform, expect_cat) in [
            ("api.openai.com:443", "gpt", "core_api"),
            ("auth.openai.com:443", "gpt", "oauth"),
            ("cdn.oaistatic.com:443", "gpt", "asset_cdn"),
            ("sora.com:443", "gpt", "web_chat"),
            ("generativelanguage.googleapis.com:443", "gemini", "core_api"),
            ("antigravity.google:443", "gemini", "web_chat"),
            ("aistudio.google.com:443", "gemini", "web_chat"),
            ("play.googleapis.com:443", "gemini", "telemetry"),
        ] {
            let (cat, _, _, unlisted) = classify_multi_ai_domain_purpose(host, platform)
                .unwrap_or_else(|| panic!("应识别已知域名: {host}"));
            assert_eq!(cat, expect_cat, "host={host}");
            assert!(!unlisted, "已知域名不应被误标未收录: {host}");
        }
    }

    #[test]
    fn p1_1_auto_cut_never_kills_gpt_or_gemini_and_never_breaks_claude_idle_guard() {
        let mk = |id: &str, host: &str, proc_name: &str, surface: &str, plat: &str, severe: bool| {
            super::super::ClaudeConn {
                id: id.into(),
                anomaly: severe,
                process: proc_name.into(),
                host: host.into(),
                rule: "MATCH".into(),
                chain: if severe { "DIRECT".into() } else { "Claude-Fixed → US".into() },
                action: if severe { "风险连接".into() } else { "正常放行".into() },
                time: "12:00:00".into(),
                started_at_ms: Some(1_700_000_000_000),
                bytes_label: "1 KB".into(),
                total_bytes: 1024,
                domain_category: "core_api".into(),
                domain_kind: "core".into(),
                purpose_label: String::new(),
                purpose_detail: String::new(),
                is_unlisted_domain: false,
                client_surface: surface.into(),
                client_surface_label: String::new(),
                ended_at_ms: None,
                acked: false,
                severe_leak: severe,
                ai_platform: plat.into(),
            }
        };
        // 场景 1：仅 GPT/Gemini 活跃与泄漏 + 浏览器访问 stripe.com 走 DIRECT（Claude 空闲）
        // 必须一条都不自动掐断（绝不误掐 GPT/Gemini，也绝不因 Antigravity/codex 击穿共享域护栏误掐 stripe.com）
        let non_claude_only = vec![
            mk("g1", "chatgpt.com:443", "codex.exe", "cli", "gpt", true),
            mk("m1", "daily-cloudcode-pa.googleapis.com:443", "Antigravity.exe", "desktop", "gemini", true),
            mk("s1", "stripe.com:443", "chrome.exe", "web", "claude", true),
        ];
        assert!(
            select_auto_cut_severe_leak_targets(&non_claude_only).is_empty(),
            "Claude 空闲态下 GPT/Gemini 不得触发自动掐流，也不得激活共享域掐流"
        );

        // 场景 2：真实 Claude 泄漏 + GPT 泄漏并存 → 仅自动掐断 Claude 泄漏，不碰 GPT
        let mixed = vec![
            mk("g1", "chatgpt.com:443", "codex.exe", "cli", "gpt", true),
            mk("c1", "api.anthropic.com:443", "claude.exe", "cli", "claude", true),
            mk("s1", "stripe.com:443", "chrome.exe", "web", "claude", true),
        ];
        let ids: Vec<&str> = select_auto_cut_severe_leak_targets(&mixed)
            .into_iter()
            .map(|c| c.id.as_str())
            .collect();
        assert_eq!(ids, vec!["c1", "s1"]);
    }
}
