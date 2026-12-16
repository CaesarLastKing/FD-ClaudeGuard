//! ChatGPT / OpenAI / Codex Clash 分流规则、QUIC 禁流与 Fake-IP / Sniffer 防绕过清洗（独立子模块）。
//!
//! 职责边界：
//! - 作为 Rust 侧 GPT/Codex 规则常量与防绕过清洗的唯一真源，与 `clash-scripts/claude-verge-override.js` 保持 100% 同步；
//! - 规则顺位严格置于 Claude 第 1 优先级安全层与本机回环放行之后，绝不抢占 Claude 第一顺位。

use crate::mihomo::normalize_clash_rule_compact;

/// ChatGPT / OpenAI / Codex 的 QUIC (UDP 443) 禁流规则（强制回落 TCP/TLS 1.3，避免 UDP 双出口分裂）
pub const GPT_QUIC_REJECT_RULES: &[&str] = &[
    "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,openai.com)),REJECT",
    "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,chatgpt.com)),REJECT",
    "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,oaistatic.com)),REJECT",
    "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,oaiusercontent.com)),REJECT",
    "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,chat.com)),REJECT",
    "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,sora.com)),REJECT",
    "AND,((NETWORK,UDP),(DST-PORT,443),(PROCESS-NAME,ChatGPT.exe)),REJECT",
    "AND,((NETWORK,UDP),(DST-PORT,443),(PROCESS-NAME,chatgpt.exe)),REJECT",
    "AND,((NETWORK,UDP),(DST-PORT,443),(PROCESS-NAME,codex.exe)),REJECT",
    "AND,((NETWORK,UDP),(DST-PORT,443),(PROCESS-NAME,Codex.exe)),REJECT",
];

/// ChatGPT / OpenAI / Codex 核心域名（锁入 `Claude-Fixed` 固定出口组）
pub const GPT_CORE_DOMAINS: &[&str] = &[
    "openai.com",
    "chatgpt.com",
    "oaistatic.com",
    "oaiusercontent.com",
    "chat.com",
    "sora.com",
];

/// ChatGPT / Codex 桌面端与 CLI 进程名（置于本机回环放行之后，锁入 `Claude-Fixed`）
pub const GPT_PROCESS_NAMES: &[&str] = &[
    "ChatGPT.exe",
    "chatgpt.exe",
    "codex.exe",
    "Codex.exe",
];

/// Fake-IP filter 与 Sniffer `skip-domain` 中需强制清洗的 ChatGPT/OpenAI 关键字
pub const GPT_BYPASS_FILTER_NEEDLES: &[&str] = &[
    "openai",
    "chatgpt",
    "oaistatic",
    "oaiusercontent",
    "sora.com",
];

/// 将 GPT/Codex 的 QUIC 禁流、核心域与进程兜底规则按顺序追加到分流规则列表
pub(crate) fn append_gpt_fixed_rules(push_unique: &mut impl FnMut(String)) {
    for &rule in GPT_QUIC_REJECT_RULES {
        push_unique(rule.to_string());
    }
    for &domain in GPT_CORE_DOMAINS {
        push_unique(format!("DOMAIN-SUFFIX,{domain},Claude-Fixed"));
    }
    for &proc_name in GPT_PROCESS_NAMES {
        push_unique(format!("PROCESS-NAME,{proc_name},Claude-Fixed"));
    }
}

/// 判断已归一化且剥离 `,reject` / `,rejectdrop` 后缀的紧凑规则体是否属于 GPT/Codex QUIC 禁流规则（供撤回精准剥离复用）
pub(crate) fn is_gpt_quic_reject_rule_compact(compact_base: &str) -> bool {
    GPT_QUIC_REJECT_RULES.iter().any(|&r| {
        let target = normalize_clash_rule_compact(r);
        target
            .strip_suffix(",rejectdrop")
            .or_else(|| target.strip_suffix(",reject"))
            == Some(compact_base)
    })
}

/// 判断小写后的 `fake-ip-filter` / `sniffer.skip-domain` 条目是否命中 GPT/OpenAI 防绕过清洗关键字
pub(crate) fn matches_gpt_bypass_needle(low: &str) -> bool {
    let trimmed = low.trim();
    GPT_BYPASS_FILTER_NEEDLES.iter().any(|needle| trimmed.contains(needle))
        || trimmed == "chat.com"
        || trimmed.ends_with(".chat.com")
}

/// 通配符前缀集合（`fake-ip-filter` 与 `sniffer.skip-domain` 共享）
fn is_common_wildcard_bypass(low: &str) -> bool {
    matches!(
        low,
        "*" | "+"
            | "+.*"
            | "*.*"
            | "+.com"
            | "*.com"
            | "+.ai"
            | "*.ai"
            | "+.net"
            | "*.net"
            | "+.org"
            | "*.org"
            | "+.de"
            | "*.de"
            | "+.gg"
            | "*.gg"
            | "+.co"
            | "*.co"
            | "+.io"
            | "*.io"
            | "+.goog"
            | "*.goog"
            | "+.google.com"
            | "*.google.com"
            | "+.googleapis.com"
            | "*.googleapis.com"
            | "+.googleapis.cn"
            | "*.googleapis.cn"
            | "+.gstatic.com"
            | "*.gstatic.com"
            | "+.gstatic.cn"
            | "*.gstatic.cn"
            | "+.l.google.com"
            | "*.l.google.com"
            | "+.apple.com"
            | "*.apple.com"
    )
}

/// 敏感业务关键字（`fake-ip-filter` 与 `sniffer.skip-domain` 共享）
fn matches_common_sensitive_bypass(low: &str) -> bool {
    matches_gpt_bypass_needle(low)
        || low.contains("claude")
        || low.contains("anthropic")
        || low.contains("clau.de")
        || low.contains("withpersona")
        || low.contains("persona.co")
        || low.contains("hcaptcha")
        || low.contains("stripe")
        || low.contains("cloudflare")
        || low.contains("link.com")
        || low.contains("b-cdn.net")
        || low.contains("ip-api")
        || low.contains("ipapi")
        || low.contains("ipinfo")
        || low.contains("accounts.google.com")
        || low.contains("oauth2.googleapis.com")
        || low.contains("appleid.apple.com")
        || low.contains("mtalk.google.com")
        || low.contains("dl.google.com")
        || low.contains("lens.l.google.com")
        || low.contains("services.googleapis.cn")
        || low.contains("antigravity.google")
}

/// 唯一原语：判定 `dns.fake-ip-filter` 条目是否会令 Claude/KYC/支付/OAuth/GPT/Google/AGY/STUN/探针域绕过 Fake-IP
pub(crate) fn is_unsafe_fake_ip_bypass_entry(raw: &str) -> bool {
    let low = raw.trim().to_ascii_lowercase();
    let is_wildcard_bypass = is_common_wildcard_bypass(&low)
        || matches!(
            low.as_str(),
            "geosite:google"
                | "geosite:youtube"
                | "geosite:apple"
                | "geosite:category-ai-!cn"
                | "geosite:openai"
        )
        || low.starts_with("geosite:geolocation-!cn")
        || low.starts_with("rule-set:")
        || low.contains("stun.");
    let is_sensitive_domain = matches_common_sensitive_bypass(&low)
        || low.contains("dl.l.google.com")
        || low.contains("gstatic.com")
        || low.contains("gstatic.cn")
        || low.contains("youtube.com")
        || low.contains("googlevideo.com");
    is_wildcard_bypass || is_sensitive_domain
}

/// 唯一原语：判定 `sniffer.skip-domain` 条目是否会令关键域名跳过 Mihomo TLS 嗅探（与 JS 覆写脚本 1:1 同步）
pub(crate) fn is_unsafe_sniffer_skip_entry(raw: &str) -> bool {
    let low = raw.trim().to_ascii_lowercase();
    is_common_wildcard_bypass(&low)
        || low.starts_with("geosite:")
        || low.starts_with("rule-set:")
        || matches_common_sensitive_bypass(&low)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gpt_rules_include_quic_domains_and_processes_in_order() {
        let mut rules = Vec::new();
        append_gpt_fixed_rules(&mut |r| rules.push(r));
        assert_eq!(
            rules.len(),
            GPT_QUIC_REJECT_RULES.len() + GPT_CORE_DOMAINS.len() + GPT_PROCESS_NAMES.len()
        );
        // QUIC REJECT 必须在对应的 DOMAIN-SUFFIX / PROCESS-NAME 规则之前
        let quic_idx = rules
            .iter()
            .position(|r| r == "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,chatgpt.com)),REJECT")
            .unwrap();
        let dom_idx = rules
            .iter()
            .position(|r| r == "DOMAIN-SUFFIX,chatgpt.com,Claude-Fixed")
            .unwrap();
        let proc_idx = rules
            .iter()
            .position(|r| r == "PROCESS-NAME,codex.exe,Claude-Fixed")
            .unwrap();
        assert!(quic_idx < dom_idx && dom_idx < proc_idx);
    }

    #[test]
    fn gpt_quic_compact_matcher_recognizes_all_gpt_quic_rules_only() {
        for &r in GPT_QUIC_REJECT_RULES {
            let compact = normalize_clash_rule_compact(r);
            let base = compact.strip_suffix(",reject").unwrap();
            assert!(is_gpt_quic_reject_rule_compact(base), "应匹配: {r}");
        }
        assert!(!is_gpt_quic_reject_rule_compact(
            "and,((network,udp),(dstport,443),(domainsuffix,example.com))"
        ));
    }

    #[test]
    fn fake_ip_and_sniffer_filters_scrub_openai_chatgpt_and_sora() {
        for entry in [
            "+.openai.com",
            "*.chatgpt.com",
            "cdn.oaistatic.com",
            "files.oaiusercontent.com",
            "sora.com",
            "chat.com",
            "+.chat.com",
            "geosite:openai",
        ] {
            assert!(
                is_unsafe_fake_ip_bypass_entry(entry),
                "fake-ip-filter 应清洗 {entry}"
            );
            assert!(
                is_unsafe_sniffer_skip_entry(entry),
                "sniffer.skip-domain 应清洗 {entry}"
            );
        }
        assert!(!is_unsafe_fake_ip_bypass_entry("*.lan"));
        assert!(!is_unsafe_fake_ip_bypass_entry("wechat.com"));
        assert!(!is_unsafe_sniffer_skip_entry("Mijia Cloud"));
        assert!(!is_unsafe_sniffer_skip_entry("wechat.com"));
    }

    #[test]
    fn rollback_strips_all_gpt_quic_domain_and_process_rules_cleanly() {
        let mut doc: serde_yaml::Value = serde_yaml::from_str(
            "proxies:\n  - name: US-01\n    type: ss\nproxy-groups:\n  - name: PROXY\n    type: select\n    proxies: [US-01]\nrules:\n  - DOMAIN-SUFFIX,example.com,PROXY\n  - MATCH,PROXY\n",
        )
        .unwrap();
        crate::preflight::inject_claude_fixed_into_yaml_value_with_options(&mut doc, true).unwrap();
        let injected_rules: Vec<String> = doc["rules"]
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str().map(String::from))
            .collect();
        assert!(injected_rules.iter().any(|r| r.contains("chatgpt.com,Claude-Fixed")));
        assert!(injected_rules.iter().any(|r| r.contains("PROCESS-NAME,codex.exe,Claude-Fixed")));
        assert!(injected_rules.iter().any(|r| r.contains("(DOMAIN-SUFFIX,openai.com)),REJECT")));

        let injected_yaml = serde_yaml::to_string(&doc).unwrap();
        let (stripped_yaml, changed) =
            crate::rollback::strip_claude_from_clash_yaml_with_baseline(&injected_yaml, None)
                .unwrap();
        assert!(changed);
        let stripped_doc: serde_yaml::Value = serde_yaml::from_str(&stripped_yaml).unwrap();
        let remaining: Vec<String> = stripped_doc["rules"]
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str().map(String::from))
            .collect();
        assert!(
            !remaining.iter().any(|r| {
                r.contains("Claude-Fixed")
                    || r.contains("openai.com")
                    || r.contains("chatgpt.com")
                    || r.contains("codex.exe")
                    || r.contains("ChatGPT.exe")
            }),
            "撤回后不得残留任何 GPT/Codex 规则: {remaining:?}"
        );
        assert!(remaining.iter().any(|r| r == "DOMAIN-SUFFIX,example.com,PROXY"));
    }
}
