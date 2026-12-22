//! Clash / Mihomo 运行态 QUIC (UDP 443) 禁流规则审计纯函数（自 node_health_policy.rs 迁出以守住 1000 行红线）。

use regex::RegexBuilder;
use serde_json::Value;

use super::{
    is_reject_proxy, match_domain_wildcard, normalize_clash_rule_compact, normalize_rule_type,
    opaque_ruleset_may_hijack_domain, AGY_PROCESS_NAMES, REQUIRED_CLAUDE_PROCESSES,
};

/// 运行态必须禁用 QUIC (UDP 443) 的全部 AGY / Google 核心域（与 `preflight::agy_quic_rules::AGY_QUIC_REJECT_RULES` 1:1 对齐）
pub(crate) const AGY_QUIC_CORE_DOMAINS: &[&str] = &[
    "cloudcode-pa.googleapis.com",
    "daily-cloudcode-pa.googleapis.com",
    "daily-cloudcode-pa.sandbox.googleapis.com",
    "aicode.googleapis.com",
    "generativelanguage.googleapis.com",
    "gemini.google.com",
    "aistudio.google.com",
];

/// 解析 `AND` 规则顶层括号子条件列表（兼容逗号与 `&&` 分隔，括号失衡或含裸文本返回 `None`）
pub(crate) fn extract_and_top_level_clauses(payload: &str) -> Option<Vec<String>> {
    let mut s = payload.trim();
    if s.is_empty() {
        return None;
    }
    loop {
        let b = s.as_bytes();
        if b.len() >= 2 && b[0] == b'(' && b[b.len() - 1] == b')' {
            let (mut depth, mut wraps_all) = (0usize, true);
            for (i, &ch) in b.iter().enumerate() {
                if ch == b'(' {
                    depth += 1;
                } else if ch == b')' {
                    depth = depth.checked_sub(1)?;
                    if depth == 0 && i + 1 < b.len() {
                        wraps_all = false;
                        break;
                    }
                }
            }
            if depth != 0 {
                return None;
            }
            if wraps_all {
                s = s[1..s.len() - 1].trim();
                continue;
            }
        }
        break;
    }
    let (mut clauses, mut depth, mut start) = (Vec::new(), 0usize, 0usize);
    for (idx, ch) in s.char_indices() {
        match ch {
            '(' => {
                if depth == 0 {
                    start = idx;
                }
                depth += 1;
            }
            ')' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    clauses.push(s[start..=idx].to_string());
                }
            }
            c if depth == 0 && !c.is_ascii_whitespace() && c != ',' && c != '&' => return None,
            _ => {}
        }
    }
    if depth == 0 && !clauses.is_empty() {
        Some(clauses)
    } else {
        None
    }
}

/// 拆分 `AND` 顶层子句 `(TYPE, ARG)` 为 `(紧凑小写类型, 参数)`；
/// 对 `domainregex` 保留 `raw_arg` 原始大小写（防 `\S`/`\D`/`\W` 元字符语义反转），其余非正则类型归一化为小写。
pub(crate) fn split_and_clause_type_arg(clause: &str) -> Option<(String, String)> {
    let inner = clause.trim().strip_prefix('(')?.strip_suffix(')')?.trim();
    let (raw_type, raw_arg) = inner.split_once(',')?;
    let rtype = normalize_clash_rule_compact(raw_type);
    let arg = if rtype == "domainregex" {
        raw_arg.trim().to_string()
    } else {
        raw_arg.trim().to_ascii_lowercase()
    };
    Some((rtype, arg))
}

/// 纯函数：判断 `DST-PORT` 子句参数是否明确排除了 443 端口。
/// 支持单端口（`80`/`53`）、逗号/斜杠列表（`80/8080`、`53,80`）与区间（`1000-2000`）；
/// 仅当所有解析项都明确有效且全部不含 `443` 时返回 `true`，任何空项或无法解析项保守 Fail-Closed 返回 `false`。
pub(crate) fn dst_port_clause_excludes_443(arg: &str) -> bool {
    let trimmed = arg.trim();
    if trimmed.is_empty() {
        return false;
    }
    let mut parsed_count = 0usize;
    for raw_item in trimmed.split([',', '/']) {
        let item = raw_item.trim();
        if item.is_empty() {
            return false;
        }
        if let Some((start_s, end_s)) = item.split_once('-') {
            let start = match start_s.trim().parse::<u16>() {
                Ok(v) if v >= 1 => v,
                _ => return false,
            };
            let end = match end_s.trim().parse::<u16>() {
                Ok(v) if v >= start => v,
                _ => return false,
            };
            if (start..=end).contains(&443) {
                return false;
            }
        } else {
            let port = match item.parse::<u16>() {
                Ok(v) if v >= 1 => v,
                _ => return false,
            };
            if port == 443 {
                return false;
            }
        }
        parsed_count += 1;
    }
    parsed_count > 0
}

/// 规范化 Clash / Mihomo 域名参数值：仅去首尾空白、去尾点并转 ASCII 小写，严格保留连字符 `-`（防连字符碰撞假绿）
pub(crate) fn normalize_clash_domain_value(s: &str) -> String {
    s.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// 校验 `AND` 规则是否精确只包含 `NETWORK,UDP`、`DST-PORT,443` 与目标域 3 项顶层子条件（排除附带进程等局部缩小范围假绿，域名比较严格保留连字符 `-`）
pub(crate) fn is_exact_domain_quic_reject_and(payload: &str, domain: &str) -> bool {
    let Some(clauses) = extract_and_top_level_clauses(payload) else {
        return false;
    };
    if clauses.len() != 3 {
        return false;
    }
    let expected_domain = normalize_clash_domain_value(domain);
    if expected_domain.is_empty() {
        return false;
    }
    let (mut has_udp, mut has_443, mut has_dom) = (false, false, false);
    for cl in &clauses {
        let Some((rtype, arg)) = split_and_clause_type_arg(cl) else {
            return false;
        };
        if rtype == "network" && arg == "udp" {
            has_udp = true;
        } else if rtype == "dstport" && arg == "443" {
            has_443 = true;
        } else if matches!(rtype.as_str(), "domainsuffix" | "domain")
            && normalize_clash_domain_value(&arg) == expected_domain
        {
            has_dom = true;
        }
    }
    has_udp && has_443 && has_dom
}

/// 判断进程名是否命中 AGY 客户端进程或 `gemini.exe`
pub(crate) fn is_agy_or_gemini_process(proc_name: &str) -> bool {
    let target = normalize_clash_rule_compact(proc_name);
    target == "gemini.exe"
        || AGY_PROCESS_NAMES
            .iter()
            .any(|p| normalize_clash_rule_compact(p) == target)
}

/// 判断目标域是否属于 Claude 核心域（决定进程截胡审计匹配 Claude 进程还是 AGY/Gemini 进程）
fn is_claude_core_quic_domain(domain_low: &str) -> bool {
    let d = domain_low.trim().trim_end_matches('.').to_ascii_lowercase();
    ["anthropic.com", "claude.ai", "withpersona.com"]
        .iter()
        .any(|&base| d == base || d.ends_with(&format!(".{base}")))
}

/// 判断进程名是否可能截胡目标域的 QUIC 流量（Claude 域匹配 Claude 进程，其余域匹配 AGY/Gemini 进程）
fn is_relevant_process_for_domain(proc_name: &str, domain_low: &str) -> bool {
    if is_claude_core_quic_domain(domain_low) {
        let target = normalize_clash_rule_compact(proc_name);
        REQUIRED_CLAUDE_PROCESSES
            .iter()
            .any(|p| normalize_clash_rule_compact(p) == target)
    } else {
        is_agy_or_gemini_process(proc_name)
    }
}

/// 精确词段判断 `GEOSITE` 是否可能截胡 AGY/Google/Claude 域（剥离 `@attr` 后缀，补检 `tld-!cn` 等非中国全量集合，防 `contains("ai")` 误伤 `baidu`/`airlines`）
pub(crate) fn geosite_may_hijack_quic_domain(payload_low: &str) -> bool {
    let base = payload_low.split('@').next().unwrap_or(payload_low).trim();
    base.contains("google")
        || base.contains("geolocation-!cn")
        || base.contains("tld-!cn")
        || base.contains("tld_!cn")
        || base.contains("tld-not-cn")
        || base.ends_with("-!cn")
        || base.ends_with("_!cn")
        || base.ends_with("-not-cn")
        || base.contains("gemini")
        || base.contains("anthropic")
        || base.contains("claude")
        || base.contains("withpersona")
        || base.contains("category-ai")
        || base.contains("ai-chat")
        || base.contains("ai_chat")
        || matches!(
            base,
            "!cn" | "not-cn" | "non-cn" | "proxy" | "gfw" | "global" | "overseas" | "foreign" | "greatfire"
        )
        || base
            .split(|c: char| !c.is_ascii_alphanumeric())
            .any(|seg| seg == "ai")
}

/// 已知安全无 AI 重叠的前置 `RULE-SET` 补充白名单（降低合法订阅 `apple`/`microsoft`/`steam`/`domestic`/`direct` 规则集误报）
fn is_extra_safe_non_ai_ruleset(payload_low: &str, domain_low: &str) -> bool {
    let p = payload_low.trim().to_ascii_lowercase();
    if p == "apple" {
        return !domain_low.contains("apple");
    }
    matches!(p.as_str(), "microsoft" | "steam" | "domestic" | "direct")
}

/// 导出 `RULE-SET` 不透明规则集是否可能劫持指定域名（供 `preflight::agy_quic_rules` 同源复用）
pub(crate) fn ruleset_may_hijack_quic_domain(payload_low: &str, domain_low: &str) -> bool {
    if is_extra_safe_non_ai_ruleset(payload_low, domain_low) {
        return false;
    }
    opaque_ruleset_may_hijack_domain("ruleset", payload_low, domain_low)
}

/// 判断 `GEOIP` 国家/地区码是否可能劫持海外核心域 QUIC（明确放过 `LAN` / `CN` / `PRIVATE` 防误杀）
pub(crate) fn geoip_may_hijack_overseas_quic(payload_low: &str) -> bool {
    let code = payload_low
        .split(',')
        .next()
        .unwrap_or(payload_low)
        .trim()
        .to_ascii_lowercase();
    !matches!(code.as_str(), "lan" | "cn" | "private")
}

/// 判断 `IP-CIDR` / `IP-CIDR6` 是否为全网段兜底规则（`0.0.0.0/0`、`::/0` 或任意合法 `/0` 前缀）
pub(crate) fn ip_cidr_is_catch_all(payload_low: &str) -> bool {
    let cidr = payload_low
        .split(',')
        .next()
        .unwrap_or(payload_low)
        .trim();
    if cidr == "0.0.0.0/0" || cidr == "::/0" {
        return true;
    }
    cidr.strip_suffix("/0").is_some_and(|ip| {
        !ip.is_empty() && ip.chars().all(|c| c.is_ascii_hexdigit() || c == '.' || c == ':')
    })
}

/// 判断 `IP-CIDR` / `IP-CIDR6` 是否明确限定在私网/回环/链路本地段（供 `AND` 规则防误杀局域网直连规则）
pub(crate) fn ip_cidr_is_private_or_loopback(payload_low: &str) -> bool {
    let cidr = payload_low
        .split(',')
        .next()
        .unwrap_or(payload_low)
        .trim()
        .to_ascii_lowercase();
    if ip_cidr_is_catch_all(&cidr) {
        return false;
    }
    let (ip, prefix) = match cidr.split_once('/') {
        Some((a, b)) => match b.trim().parse::<u8>() {
            Ok(p) => (a.trim(), Some(p)),
            Err(_) => return false,
        },
        None => (cidr.as_str(), None),
    };
    if let Ok(v4) = ip.parse::<std::net::Ipv4Addr>() {
        let [o0, o1, _, _] = v4.octets();
        let p = prefix.unwrap_or(32);
        return (o0 == 127 && p >= 8)
            || (o0 == 10 && p >= 8)
            || (o0 == 192 && o1 == 168 && p >= 16)
            || (o0 == 172 && (16..=31).contains(&o1) && p >= 12)
            || (o0 == 169 && o1 == 254 && p >= 16)
            || (o0 == 100 && (64..=127).contains(&o1) && p >= 10);
    }
    if let Ok(v6) = ip.parse::<std::net::Ipv6Addr>() {
        let p = prefix.unwrap_or(128);
        let seg0 = v6.segments()[0];
        return (v6.is_loopback() && p == 128)
            || ((seg0 & 0xfe00) == 0xfc00 && p >= 7)
            || ((seg0 & 0xffc0) == 0xfe80 && p >= 10);
    }
    false
}

/// 匹配 `AND` 规则中的单条域名/规则集子句（返回 `Some(true)` 命中、`Some(false)` 明确排除、`None` 非域名子句）
fn match_and_domain_clause(rtype: &str, arg: &str, domain_clean: &str) -> Option<bool> {
    match rtype {
        "domainsuffix" => {
            let suf = arg.trim_end_matches('.');
            Some(!suf.is_empty() && (domain_clean == suf || domain_clean.ends_with(&format!(".{suf}"))))
        }
        "domain" => {
            let dom = arg.trim_end_matches('.');
            Some(!dom.is_empty() && domain_clean == dom)
        }
        "domainkeyword" => Some(!arg.is_empty() && domain_clean.contains(arg)),
        "domainwildcard" => Some(match_domain_wildcard(arg.trim_end_matches('.'), domain_clean)),
        "domainregex" => Some(
            !arg.is_empty()
                && match RegexBuilder::new(arg)
                    .case_insensitive(true)
                    .size_limit(1 << 20)
                    .build()
                {
                    Ok(re) => re.is_match(domain_clean),
                    Err(_) => true,
                },
        ),
        "geosite" => Some(geosite_may_hijack_quic_domain(arg)),
        "ruleset" => Some(ruleset_may_hijack_quic_domain(arg, domain_clean)),
        "domainset" => Some(true),
        _ => None,
    }
}

/// 判断前置 `AND` 放行规则是否可能吃掉指定域名的 UDP 443 QUIC 流量（默认 Fail-Closed 单一引擎，兼容原始大小写与可选 `AND,` 前缀）
pub(crate) fn and_allow_rule_may_hijack_domain_quic(
    payload: &str,
    domain_low: &str,
    _domain_c: &str,
) -> bool {
    let trimmed_raw = payload.trim();
    let trimmed = if trimmed_raw.len() >= 4 && trimmed_raw[..4].eq_ignore_ascii_case("and,") {
        trimmed_raw[4..].trim()
    } else {
        trimmed_raw
    };
    if trimmed.is_empty() {
        return false;
    }
    let domain_clean = domain_low.trim().trim_end_matches('.').to_ascii_lowercase();
    let Some(clauses) = extract_and_top_level_clauses(trimmed) else {
        return true;
    };
    if clauses.iter().any(|cl| normalize_clash_rule_compact(cl) == "(network,tcp)") {
        return false;
    }

    let (mut domain_excluded, mut non_rel_proc_excluded) = (false, false);

    for cl in &clauses {
        let c = normalize_clash_rule_compact(cl);
        // 嵌套 OR/NOT/AND 子句保守留待外层判定（若无其他明确排除子句则 Fail-Closed 返回 true）
        if c.starts_with("(or,") || c.starts_with("(not,") || c.starts_with("(and,") {
            continue;
        }
        let Some((rtype, arg)) = split_and_clause_type_arg(cl) else {
            continue;
        };
        if rtype == "network" && arg == "tcp" {
            return false;
        }
        if rtype == "dstport" {
            if dst_port_clause_excludes_443(&arg) {
                return false;
            }
            continue;
        }
        if let Some(matched) = match_and_domain_clause(&rtype, &arg, &domain_clean) {
            if !matched {
                domain_excluded = true;
            }
            continue;
        }
        match rtype.as_str() {
            "processname" | "process" => {
                if !is_relevant_process_for_domain(&arg, &domain_clean) {
                    non_rel_proc_excluded = true;
                }
            }
            // 正则/路径进程子句无法静态排除目标客户端，保守视作可能命中相关进程
            "processnameregex" | "processpath" | "processpathregex" => {}
            "geoip" if !geoip_may_hijack_overseas_quic(&arg) => {
                domain_excluded = true;
            }
            "ipcidr" | "ipcidr6" if ip_cidr_is_private_or_loopback(&arg) => {
                domain_excluded = true;
            }
            // 其余未明确排除 UDP 443 / 域名 / 进程的子句（如 (NETWORK,UDP)、(SRC-PORT,...) 等）一律 Fail-Closed
            _ => {}
        }
    }

    !(domain_excluded || non_rel_proc_excluded)
}

/// 统一校验运行态规则中指定域名是否已有精确 3 条件 `UDP 443 REJECT` 规则且排在首个放行该域名的规则之前（Fail-Closed 模型）
pub(crate) fn has_ordered_domain_quic_reject(rules: &[Value], domain: &str) -> bool {
    let domain_low = normalize_clash_domain_value(domain);
    let quic_idx = rules.iter().position(|r| {
        let rtype = normalize_rule_type(r.get("type").and_then(|v| v.as_str()).unwrap_or(""));
        let proxy = r.get("proxy").and_then(|v| v.as_str()).unwrap_or("").trim();
        let payload = r.get("payload").and_then(|v| v.as_str()).unwrap_or("");
        rtype == "and"
            && is_reject_proxy(proxy)
            && is_exact_domain_quic_reject_and(payload, &domain_low)
    });
    let first_allow_idx = rules.iter().position(|r| {
        let rtype = normalize_rule_type(r.get("type").and_then(|v| v.as_str()).unwrap_or(""));
        let proxy = r.get("proxy").and_then(|v| v.as_str()).unwrap_or("").trim();
        let payload_raw = r.get("payload").and_then(|v| v.as_str()).unwrap_or("").trim();
        let payload_low = payload_raw.trim_end_matches('.').to_ascii_lowercase();
        if is_reject_proxy(proxy) || proxy.is_empty() || rtype.is_empty() {
            return false;
        }
        match rtype.as_str() {
            "domain" => !payload_low.is_empty() && domain_low == payload_low,
            "domainsuffix" => {
                !payload_low.is_empty()
                    && (domain_low == payload_low || domain_low.ends_with(&format!(".{payload_low}")))
            }
            "domainkeyword" => !payload_low.is_empty() && domain_low.contains(&payload_low),
            "domainwildcard" => match_domain_wildcard(&payload_low, &domain_low),
            "domainregex" => {
                !payload_raw.is_empty()
                    && RegexBuilder::new(payload_raw)
                        .case_insensitive(true)
                        .size_limit(1 << 20)
                        .build()
                        .map(|re| re.is_match(&domain_low))
                        .unwrap_or(true)
            }
            "ruleset" => ruleset_may_hijack_quic_domain(&payload_low, &domain_low),
            "geosite" => geosite_may_hijack_quic_domain(&payload_low),
            "process" | "processname" => is_relevant_process_for_domain(&payload_low, &domain_low),
            "network" => payload_low != "tcp",
            "dstport" => !dst_port_clause_excludes_443(&payload_low),
            "and" => and_allow_rule_may_hijack_domain_quic(payload_raw, &domain_low, &domain_low),
            "geoip" => geoip_may_hijack_overseas_quic(&payload_low),
            "ipcidr" | "ipcidr6" => ip_cidr_is_catch_all(&payload_low),
            "or" | "not" | "processnameregex" | "processpath" | "processpathregex" | "domainset"
            | "match" => true,
            // 默认 Fail-Closed：其余未知/宽泛规则类型保守视为可能劫持 UDP 443
            _ => true,
        }
    });
    matches!((quic_idx, first_allow_idx), (Some(qi), Some(ai)) if qi < ai)
        || matches!((quic_idx, first_allow_idx), (Some(_), None))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rt_p1_6_nested_and_clause_is_fail_closed_and_geosite_catches_tld_not_cn() {
        let dom = "cloudcode-pa.googleapis.com";
        let dom_c = normalize_clash_rule_compact(dom);

        // 1) 嵌套 (AND,...) 子句必须 Fail-Closed 视为可能劫持
        let nested_and_with_udp = "((AND,((DOMAIN-SUFFIX,cloudcode-pa.googleapis.com),(NETWORK,UDP))),(NETWORK,UDP))";
        assert!(
            and_allow_rule_may_hijack_domain_quic(nested_and_with_udp, dom, &dom_c),
            "嵌套 (AND,...) 子句不得逃逸 QUIC 劫持检测"
        );
        let nested_and_opaque = "((AND,((GEOSITE,tld-!cn),(DST-PORT,443))))";
        assert!(
            and_allow_rule_may_hijack_domain_quic(nested_and_opaque, dom, &dom_c),
            "单嵌套 (AND,...) 规则必须 Fail-Closed 视为可能劫持"
        );
        // 明确限定 TCP 的嵌套规则仍不劫持 UDP QUIC
        let nested_and_tcp = "((NETWORK,TCP),(AND,((DOMAIN-SUFFIX,cloudcode-pa.googleapis.com))))";
        assert!(!and_allow_rule_may_hijack_domain_quic(nested_and_tcp, dom, &dom_c));

        // 2) geosite_may_hijack_quic_domain 必须检出 tld-!cn 及同类非中国全量集合，且不误伤 cn/baidu/airlines
        for hijacker in [
            "tld-!cn",
            "tld-!cn@!cn",
            "tld_!cn",
            "tld-not-cn",
            "geolocation-!cn",
            "!cn",
            "not-cn",
            "anthropic",
            "claude",
        ] {
            assert!(
                geosite_may_hijack_quic_domain(hijacker),
                "geosite={hijacker:?} 必须被判定为可能劫持 QUIC"
            );
        }
        for safe in ["cn", "private", "baidu", "airlines", "tld-cn", "geolocation-cn", "apple"] {
            assert!(
                !geosite_may_hijack_quic_domain(safe),
                "无关 geosite={safe:?} 不得误报劫持"
            );
        }
    }

    #[test]
    fn rt_p1_4_claude_quic_audit_rejects_loose_and_invalid_regex_fail_closed() {
        let valid_claude_quic = serde_json::json!({
            "type": "AND",
            "payload": "((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,claude.ai))",
            "proxy": "REJECT"
        });
        // 松散 4 条件局部 AND（含 PROCESS-NAME）不得骗过 Claude QUIC 审计
        let loose_scoped = vec![serde_json::json!({
            "type": "AND",
            "payload": "((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,claude.ai),(PROCESS-NAME,curl.exe))",
            "proxy": "REJECT"
        })];
        assert!(!has_ordered_domain_quic_reject(&loose_scoped, "claude.ai"));

        // 前置非法 DOMAIN-REGEX 必须 Fail-Closed 视为可能劫持
        let bad_regex_first = vec![
            serde_json::json!({"type": "DomainRegex", "payload": "[unclosed(", "proxy": "PROXY"}),
            valid_claude_quic.clone(),
        ];
        assert!(!has_ordered_domain_quic_reject(&bad_regex_first, "claude.ai"));

        // 前置 Claude.exe 进程放行规则会吃掉 claude.ai UDP 443，必须检出缺口
        let claude_proc_first = vec![
            serde_json::json!({"type": "ProcessName", "payload": "Claude.exe", "proxy": "Claude-Fixed"}),
            valid_claude_quic.clone(),
        ];
        assert!(!has_ordered_domain_quic_reject(&claude_proc_first, "claude.ai"));

        // 前置 tld-!cn 放行规则会截胡 QUIC，必须检出
        let tld_not_cn_first = vec![
            serde_json::json!({"type": "Geosite", "payload": "tld-!cn", "proxy": "PROXY"}),
            valid_claude_quic.clone(),
        ];
        assert!(!has_ordered_domain_quic_reject(&tld_not_cn_first, "claude.ai"));

        // 正确前置 QUIC 禁流规则在放行前应通过
        let ordered_ok = vec![
            valid_claude_quic,
            serde_json::json!({"type": "DomainSuffix", "payload": "claude.ai", "proxy": "Claude-Fixed"}),
            serde_json::json!({"type": "ProcessName", "payload": "Claude.exe", "proxy": "Claude-Fixed"}),
        ];
        assert!(has_ordered_domain_quic_reject(&ordered_ok, "claude.ai"));
    }

    #[test]
    fn ordered_domain_quic_reject_eliminates_false_greens_and_false_reds() {
        let dom = "cloudcode-pa.googleapis.com";
        let valid_quic = serde_json::json!({
            "type": "AND",
            "payload": "((Network,UDP) && (DstPort,443) && (DomainSuffix,cloudcode-pa.googleapis.com))",
            "proxy": "REJECT"
        });
        let scoped_quic = vec![serde_json::json!({
            "type": "AND",
            "payload": "((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,cloudcode-pa.googleapis.com),(PROCESS-NAME,curl.exe))",
            "proxy": "REJECT"
        })];
        assert!(!has_ordered_domain_quic_reject(&scoped_quic, dom));
        assert!(has_ordered_domain_quic_reject(std::slice::from_ref(&valid_quic), dom));

        for proc_hijacker in [
            serde_json::json!({"type": "ProcessName", "payload": "Antigravity.exe", "proxy": "Claude-Fixed"}),
            serde_json::json!({"type": "Process", "payload": "gemini.exe", "proxy": "Claude-Fixed"}),
            serde_json::json!({"type": "AND", "payload": "((NETWORK,UDP),(PROCESS-NAME,Antigravity.exe))", "proxy": "Claude-Fixed"}),
        ] {
            assert!(!has_ordered_domain_quic_reject(&[proc_hijacker, valid_quic.clone()], dom));
        }
        let tcp_only_and = vec![
            serde_json::json!({"type": "AND", "payload": "((NETWORK,TCP),(DOMAIN-SUFFIX,cloudcode-pa.googleapis.com))", "proxy": "Claude-Fixed"}),
            valid_quic.clone(),
        ];
        assert!(has_ordered_domain_quic_reject(&tcp_only_and, dom));

        let benign_prefix = vec![
            serde_json::json!({"type": "RuleSet", "payload": "private", "proxy": "DIRECT"}),
            serde_json::json!({"type": "RuleSet", "payload": "cn", "proxy": "DIRECT"}),
            serde_json::json!({"type": "Geosite", "payload": "baidu", "proxy": "DIRECT"}),
            serde_json::json!({"type": "Geosite", "payload": "airlines", "proxy": "DIRECT"}),
            serde_json::json!({"type": "DomainRegex", "payload": r"^example\.org$", "proxy": "DIRECT"}),
            valid_quic.clone(),
        ];
        assert!(has_ordered_domain_quic_reject(&benign_prefix, dom));
        for hijacker in [
            serde_json::json!({"type": "RuleSet", "payload": "proxy", "proxy": "PROXY"}),
            serde_json::json!({"type": "Geosite", "payload": "category-ai-!cn", "proxy": "PROXY"}),
            serde_json::json!({"type": "Geosite", "payload": "gemini", "proxy": "PROXY"}),
            serde_json::json!({"type": "DomainRegex", "payload": r"googleapis\.com$", "proxy": "PROXY"}),
            serde_json::json!({"type": "DomainRegex", "payload": r"[invalid(", "proxy": "PROXY"}),
        ] {
            assert!(
                !has_ordered_domain_quic_reject(&[hijacker.clone(), valid_quic.clone()], dom),
                "前置截胡规则必须检出: {hijacker}"
            );
        }
    }

    #[test]
    fn r2_p1_8_fail_closed_catches_broad_and_bypass_rules_without_lan_false_positives() {
        let dom = "cloudcode-pa.googleapis.com";
        let valid_quic = serde_json::json!({
            "type": "AND",
            "payload": "((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,cloudcode-pa.googleapis.com))",
            "proxy": "REJECT"
        });

        // 1) 必须 Fail-Closed 拦下的全部对抗 PoC
        for hijacker in [
            serde_json::json!({"type": "OR", "payload": "((DOMAIN-SUFFIX,cloudcode-pa.googleapis.com),(DOMAIN-SUFFIX,example.com))", "proxy": "PROXY"}),
            serde_json::json!({"type": "NOT", "payload": "((NETWORK,TCP))", "proxy": "PROXY"}),
            serde_json::json!({"type": "Network", "payload": "UDP", "proxy": "PROXY"}),
            serde_json::json!({"type": "DstPort", "payload": "443", "proxy": "PROXY"}),
            serde_json::json!({"type": "DstPort", "payload": "80-443", "proxy": "PROXY"}),
            serde_json::json!({"type": "ProcessNameRegex", "payload": ".*agy.*", "proxy": "PROXY"}),
            serde_json::json!({"type": "ProcessPath", "payload": r"C:\Apps\agy.exe", "proxy": "PROXY"}),
            serde_json::json!({"type": "ProcessPathRegex", "payload": r".*\\Antigravity\\.*", "proxy": "PROXY"}),
            serde_json::json!({"type": "DomainSet", "payload": "custom-ai", "proxy": "PROXY"}),
            serde_json::json!({"type": "GeoIP", "payload": "US", "proxy": "PROXY"}),
            serde_json::json!({"type": "IPCIDR", "payload": "0.0.0.0/0", "proxy": "PROXY"}),
            serde_json::json!({"type": "IPCIDR6", "payload": "::/0,no-resolve", "proxy": "PROXY"}),
            serde_json::json!({"type": "AND", "payload": "((NETWORK,UDP),(RULE-SET,proxy))", "proxy": "PROXY"}),
            serde_json::json!({"type": "AND", "payload": "((NETWORK,UDP),(GEOIP,US))", "proxy": "PROXY"}),
            serde_json::json!({"type": "AND", "payload": "((NETWORK,UDP),(SRC-PORT,1024-65535))", "proxy": "PROXY"}),
            serde_json::json!({"type": "AND", "payload": "((NETWORK,UDP),(PROCESS-NAME-REGEX,.*agy.*))", "proxy": "PROXY"}),
            serde_json::json!({"type": "AND", "payload": "((NETWORK,UDP),(PROCESS-PATH,C:\\agy.exe))", "proxy": "PROXY"}),
            serde_json::json!({"type": "AND", "payload": "((NETWORK,UDP),(PROCESS-PATH-REGEX,.*agy.*))", "proxy": "PROXY"}),
            serde_json::json!({"type": "AND", "payload": "((NETWORK,UDP),(IP-CIDR,0.0.0.0/0))", "proxy": "PROXY"}),
        ] {
            assert!(
                !has_ordered_domain_quic_reject(&[hijacker.clone(), valid_quic.clone()], dom),
                "R2-P1-8 Fail-Closed 必须拦截前置绕过规则: {hijacker}"
            );
        }

        // 2) 正常用户订阅常见局域网/国内/非 443/纯 TCP 前置规则绝不得误报
        let benign_lan_and_cn = vec![
            serde_json::json!({"type": "IPCIDR", "payload": "127.0.0.0/8,no-resolve", "proxy": "DIRECT"}),
            serde_json::json!({"type": "IPCIDR", "payload": "192.168.0.0/16,no-resolve", "proxy": "DIRECT"}),
            serde_json::json!({"type": "IPCIDR", "payload": "10.0.0.0/8,no-resolve", "proxy": "DIRECT"}),
            serde_json::json!({"type": "IPCIDR", "payload": "172.16.0.0/12,no-resolve", "proxy": "DIRECT"}),
            serde_json::json!({"type": "IPCIDR", "payload": "160.79.104.0/23,no-resolve", "proxy": "Claude-Fixed"}),
            serde_json::json!({"type": "IPCIDR6", "payload": "::1/128,no-resolve", "proxy": "DIRECT"}),
            serde_json::json!({"type": "GeoIP", "payload": "LAN", "proxy": "DIRECT"}),
            serde_json::json!({"type": "GeoIP", "payload": "CN", "proxy": "DIRECT"}),
            serde_json::json!({"type": "GeoIP", "payload": "PRIVATE", "proxy": "DIRECT"}),
            serde_json::json!({"type": "Network", "payload": "TCP", "proxy": "PROXY"}),
            serde_json::json!({"type": "DstPort", "payload": "80/8080", "proxy": "PROXY"}),
            serde_json::json!({"type": "AND", "payload": "((NETWORK,UDP),(DST-PORT,3478))", "proxy": "Claude-Fixed"}),
            serde_json::json!({"type": "AND", "payload": "((NETWORK,UDP),(RULE-SET,private))", "proxy": "DIRECT"}),
            serde_json::json!({"type": "AND", "payload": "((NETWORK,UDP),(GEOIP,LAN))", "proxy": "DIRECT"}),
            serde_json::json!({"type": "AND", "payload": "((NETWORK,UDP),(GEOIP,CN))", "proxy": "DIRECT"}),
            serde_json::json!({"type": "AND", "payload": "((NETWORK,UDP),(IP-CIDR,192.168.0.0/16))", "proxy": "DIRECT"}),
            valid_quic,
        ];
        assert!(
            has_ordered_domain_quic_reject(&benign_lan_and_cn, dom),
            "正常局域网/国内/纯 TCP/非 443 前置规则绝不得触发 QUIC 误报"
        );
    }

    #[test]
    fn p1_c1_hyphen_domain_collision_does_not_pass_quic_audit() {
        let target = "cloudcode-pa.googleapis.com";
        let spoofed_payload =
            "((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,cloud-code-pa.googleapis.com))";
        assert!(
            !is_exact_domain_quic_reject_and(spoofed_payload, target),
            "连字符位置不同的域名绝不得命中精确 QUIC 规则匹配"
        );
        let spoofed_rules = vec![serde_json::json!({
            "type": "AND",
            "payload": spoofed_payload,
            "proxy": "REJECT"
        })];
        assert!(
            !has_ordered_domain_quic_reject(&spoofed_rules, target),
            "cloud-code-pa.googleapis.com 的 QUIC REJECT 必须被判定未覆盖 cloudcode-pa.googleapis.com"
        );
        assert!(
            is_exact_domain_quic_reject_and(
                "((Network,UDP),(DstPort,443),(DomainSuffix, CLOUDCODE-PA.GOOGLEAPIS.COM. ))",
                target
            ),
            "大小写、空白、尾点及键名连字符变体仍应精确命中目标域"
        );
    }

    #[test]
    fn p2_safe_non_ai_rulesets_do_not_trigger_quic_false_positive() {
        let dom = "cloudcode-pa.googleapis.com";
        let valid_quic = serde_json::json!({
            "type": "AND",
            "payload": "((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,cloudcode-pa.googleapis.com))",
            "proxy": "REJECT"
        });
        let safe_rulesets = vec![
            serde_json::json!({"type": "RuleSet", "payload": "apple", "proxy": "DIRECT"}),
            serde_json::json!({"type": "RuleSet", "payload": "microsoft", "proxy": "DIRECT"}),
            serde_json::json!({"type": "RuleSet", "payload": "steam", "proxy": "DIRECT"}),
            serde_json::json!({"type": "RuleSet", "payload": "domestic", "proxy": "DIRECT"}),
            serde_json::json!({"type": "RuleSet", "payload": "direct", "proxy": "DIRECT"}),
            serde_json::json!({"type": "AND", "payload": "((NETWORK,UDP),(RULE-SET,microsoft))", "proxy": "DIRECT"}),
            valid_quic,
        ];
        assert!(
            has_ordered_domain_quic_reject(&safe_rulesets, dom),
            "apple/microsoft/steam/domestic/direct 已知无 AI 重叠规则集不应触发 QUIC 误报"
        );
        // 若目标域本身为 apple 域，则 apple 规则集仍须 Fail-Closed 拦截
        assert!(ruleset_may_hijack_quic_domain("apple", "appleid.apple.com"));
        assert!(ruleset_may_hijack_quic_domain("proxy", dom));
    }
}
