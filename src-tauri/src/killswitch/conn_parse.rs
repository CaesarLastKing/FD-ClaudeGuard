use super::{
    classify_claude_domain_purpose, extract_host_without_port,
    format_bytes, format_resolved_connection_process, host_matches_suffix, is_loopback_host,
    parse_rfc3339_start_ms, ClaudeConn,
};
use crate::mihomo::is_blocked_node_name;
use serde_json::Value;
use std::collections::HashMap;

struct ConnMetaView<'a> {
    raw_process: &'a str,
    raw_process_path: &'a str,
    resolved_proc: Option<&'a str>,
    process_display: String,
    host_raw: &'a str,
    host: String,
    host_only: String,
}

fn extract_conn_meta_view<'a>(
    meta: &'a Value,
    tcp_port_procs: &'a HashMap<u16, String>,
    udp_port_procs: &'a HashMap<u16, String>,
) -> Option<ConnMetaView<'a>> {
    let raw_process = meta.get("process").and_then(|v| v.as_str()).unwrap_or("");
    let raw_process_path = meta
        .get("processPath")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let network = meta.get("network").and_then(|v| v.as_str()).unwrap_or("tcp");
    let src_port = meta.get("sourcePort").and_then(|v| {
        v.as_str()
            .and_then(|s| s.parse::<u16>().ok())
            .or_else(|| v.as_u64().and_then(|n| u16::try_from(n).ok()))
    });
    let resolved_proc = if raw_process.trim().is_empty() {
        src_port
            .and_then(|p| {
                if network.eq_ignore_ascii_case("udp") {
                    udp_port_procs.get(&p).or_else(|| tcp_port_procs.get(&p))
                } else {
                    tcp_port_procs.get(&p).or_else(|| udp_port_procs.get(&p))
                }
            })
            .map(String::as_str)
    } else {
        None
    };
    let process_display = format_resolved_connection_process(raw_process, resolved_proc)?;

    let host_raw = meta
        .get("host")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .or_else(|| meta.get("destinationIP").and_then(|v| v.as_str()))
        .unwrap_or("unknown");
    let port = meta
        .get("destinationPort")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let host = if port.is_empty() {
        host_raw.to_string()
    } else {
        format!("{host_raw}:{port}")
    };
    let host_only = extract_host_without_port(host_raw);
    if is_loopback_host(&host_only) {
        return None;
    }

    Some(ConnMetaView {
        raw_process,
        raw_process_path,
        resolved_proc,
        process_display,
        host_raw,
        host,
        host_only,
    })
}

fn is_audited_claude_connection(
    view: &ConnMetaView<'_>,
    via_claude_fixed: bool,
    custom_claude_domains: &[String],
    lock_cf_and_stripe: bool,
) -> bool {
    let effective_proc = view.resolved_proc.unwrap_or(view.raw_process);
    let lower_proc = effective_proc.to_lowercase();
    let host_only = view.host_only.as_str();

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

    is_claude_proc
        || is_claude_exclusive_domain
        || is_kyc_domain
        || is_custom_claude_domain
        || is_cf_or_stripe_audited
}

fn build_claude_conn_from_item(
    item: &Value,
    view: ConnMetaView<'_>,
    chains: Vec<String>,
    via_claude_fixed: bool,
    custom_claude_domains: &[String],
    custom_reject_domains: &[String],
    claude_hosts: crate::process::ClaudeProcHostBreakdown,
) -> ClaudeConn {
    let id = item
        .get("id")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let rule = item
        .get("rule")
        .and_then(|v| v.as_str())
        .unwrap_or("MATCH")
        .to_string();
    let chain_str = chains.join(" → ");

    let is_rejected = chains
        .iter()
        .any(|c| c.eq_ignore_ascii_case("REJECT") || c.eq_ignore_ascii_case("REJECT-DROP"));
    let blocked_chain = chains
        .iter()
        .any(|c| is_blocked_node_name(c) || c.eq_ignore_ascii_case("DIRECT"));
    let escaped_claude_group = !is_rejected && !via_claude_fixed;
    let severe_leak = !is_rejected && blocked_chain;
    let anomaly = severe_leak || escaped_claude_group;

    let host_only = view.host_only.as_str();
    let (mut domain_category, mut purpose_label, mut purpose_detail, mut is_unlisted_domain) =
        classify_claude_domain_purpose(view.host_raw, is_rejected, via_claude_fixed);
    if is_unlisted_domain {
        if custom_reject_domains
            .iter()
            .any(|d| host_matches_suffix(host_only, d))
        {
            domain_category = "telemetry";
            purpose_label = "自定义拦截";
            purpose_detail = "已由你从新域雷达加入 REJECT 拦截清单";
            is_unlisted_domain = false;
        } else if custom_claude_domains
            .iter()
            .any(|d| host_matches_suffix(host_only, d))
        {
            domain_category = "web_chat";
            purpose_label = "已收编业务";
            purpose_detail = "已由你从新域雷达锁入 Claude-Fixed 专用组";
            is_unlisted_domain = false;
        }
    }
    let (client_surface, client_surface_label) =
        crate::process::classify_connection_client_surface_with_hosts(
            view.raw_process,
            view.resolved_proc,
            view.raw_process_path,
            claude_hosts,
        );
    let domain_kind = if is_unlisted_domain
        || matches!(domain_category, "telemetry" | "unknown_new" | "local_ip")
    {
        "aux"
    } else {
        "core"
    };

    let upload = item.get("upload").and_then(|v| v.as_u64()).unwrap_or(0);
    let download = item.get("download").and_then(|v| v.as_u64()).unwrap_or(0);
    let total_bytes = upload.saturating_add(download);
    let bytes_label = format_bytes(total_bytes);
    let start_raw = item.get("start").and_then(|v| v.as_str()).unwrap_or("");
    let time = start_raw.get(11..19).unwrap_or("--:--:--").to_string();
    let started_at_ms = parse_rfc3339_start_ms(start_raw);

    ClaudeConn {
        id,
        anomaly,
        process: view.process_display,
        host: view.host,
        rule,
        chain: if chain_str.is_empty() {
            "DIRECT".into()
        } else {
            chain_str
        },
        action: if anomaly {
            "风险连接（建议立即掐断）".into()
        } else if is_rejected {
            "已拦截（防回传）".into()
        } else if is_unlisted_domain {
            "进程兜底放行".into()
        } else {
            "正常放行".into()
        },
        time,
        started_at_ms,
        bytes_label,
        total_bytes,
        domain_category: domain_category.into(),
        domain_kind: domain_kind.into(),
        purpose_label: purpose_label.into(),
        purpose_detail: purpose_detail.into(),
        is_unlisted_domain,
        client_surface: client_surface.into(),
        client_surface_label: client_surface_label.into(),
        ended_at_ms: None,
        acked: false,
        severe_leak,
    }
}

/// 全参数 Mihomo 连接解析器（纯函数确定性版本，供离线单测与默认入口调用）
pub fn parse_claude_connections_value_with_options(
    val: &Value,
    tcp_port_procs: &HashMap<u16, String>,
    udp_port_procs: &HashMap<u16, String>,
    custom_claude_domains: &[String],
    custom_reject_domains: &[String],
    lock_cf_and_stripe: bool,
) -> Vec<ClaudeConn> {
    parse_claude_connections_value_with_orca(
        val,
        tcp_port_procs,
        udp_port_procs,
        custom_claude_domains,
        custom_reject_domains,
        lock_cf_and_stripe,
        false,
    )
}

/// 生产实时路径连接解析器（兼容旧布尔入参）
pub fn parse_claude_connections_value_with_orca(
    val: &Value,
    tcp_port_procs: &HashMap<u16, String>,
    udp_port_procs: &HashMap<u16, String>,
    custom_claude_domains: &[String],
    custom_reject_domains: &[String],
    lock_cf_and_stripe: bool,
    orca_hosted_cli_active: bool,
) -> Vec<ClaudeConn> {
    let claude_hosts = if orca_hosted_cli_active {
        crate::process::ClaudeProcHostBreakdown {
            total: 1,
            orca_cli: 1,
            desktop: 0,
            standalone_cli: 0,
        }
    } else {
        crate::process::ClaudeProcHostBreakdown::default()
    };
    parse_claude_connections_value_with_hosts(
        val,
        tcp_port_procs,
        udp_port_procs,
        custom_claude_domains,
        custom_reject_domains,
        lock_cf_and_stripe,
        claude_hosts,
    )
}

/// 生产实时路径高精度连接解析器：接收完整 `ClaudeProcHostBreakdown`，防止多端并发串标
pub fn parse_claude_connections_value_with_hosts(
    val: &Value,
    tcp_port_procs: &HashMap<u16, String>,
    udp_port_procs: &HashMap<u16, String>,
    custom_claude_domains: &[String],
    custom_reject_domains: &[String],
    lock_cf_and_stripe: bool,
    claude_hosts: crate::process::ClaudeProcHostBreakdown,
) -> Vec<ClaudeConn> {
    let Some(arr) = val.get("connections").and_then(|c| c.as_array()) else {
        return Vec::new();
    };

    let mut out = Vec::new();
    for item in arr {
        let meta = item.get("metadata").unwrap_or(&Value::Null);
        let Some(view) = extract_conn_meta_view(meta, tcp_port_procs, udp_port_procs) else {
            continue;
        };
        let chains: Vec<String> = item
            .get("chains")
            .and_then(|c| c.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(|s| s.to_string()))
                    .rev()
                    .collect()
            })
            .unwrap_or_default();
        let via_claude_fixed = chains.iter().any(|c| c == "Claude-Fixed");

        if !is_audited_claude_connection(
            &view,
            via_claude_fixed,
            custom_claude_domains,
            lock_cf_and_stripe,
        ) {
            continue;
        }
        out.push(build_claude_conn_from_item(
            item,
            view,
            chains,
            via_claude_fixed,
            custom_claude_domains,
            custom_reject_domains,
            claude_hosts,
        ));
    }

    out.sort_by_key(|a| std::cmp::Reverse(a.anomaly));
    out
}

/// 惰性扫描预判：检查 `/connections` 中是否存在需要宿主拆解消歧的 `claude.exe`/`claude` 连接，纯浏览器场景零 Win32 扫描开销
pub fn mihomo_connections_value_need_claude_host_scan(
    val: &Value,
    tcp_port_procs: &HashMap<u16, String>,
    udp_port_procs: &HashMap<u16, String>,
) -> bool {
    let Some(arr) = val.get("connections").and_then(|c| c.as_array()) else {
        return false;
    };
    arr.iter().any(|item| {
        let meta = item.get("metadata").unwrap_or(&Value::Null);
        let Some(view) = extract_conn_meta_view(meta, tcp_port_procs, udp_port_procs) else {
            return false;
        };
        let eff = view.resolved_proc.unwrap_or(view.raw_process).trim();
        eff.eq_ignore_ascii_case("claude.exe") || eff.eq_ignore_ascii_case("claude")
    })
}

/// 全参数 Mihomo 连接解析器：覆盖桌面端（含 `cowork-svc.exe`）、CLI 与网页端，并在开启 `lock_cf_and_stripe` 时捕获逃逸的 CF/hCaptcha/Stripe 连接
pub fn parse_claude_connections_with_options(
    raw_json: &str,
    tcp_port_procs: &HashMap<u16, String>,
    udp_port_procs: &HashMap<u16, String>,
    custom_claude_domains: &[String],
    custom_reject_domains: &[String],
    lock_cf_and_stripe: bool,
) -> Vec<ClaudeConn> {
    let Ok(val) = serde_json::from_str::<Value>(raw_json) else {
        return Vec::new();
    };
    parse_claude_connections_value_with_options(
        &val,
        tcp_port_procs,
        udp_port_procs,
        custom_claude_domains,
        custom_reject_domains,
        lock_cf_and_stripe,
    )
}

/// PERF-01b 纯函数（基于已解析 Value）：判断当前 `/connections` JSON 是否存在缺失 `metadata.process` 但具有 `sourcePort` 的连接。
/// 当 Mihomo 已开启 `find-process-mode: strict`（99%+ 常态），全部连接均已携带进程名，直接跳过重型 Win32 全机进程快照与 4 张内核 TCP/UDP Socket 表拷贝。
pub fn mihomo_connections_value_need_local_port_lookup(val: &Value) -> bool {
    let Some(arr) = val.get("connections").and_then(|c| c.as_array()) else {
        return false;
    };
    arr.iter().any(|item| {
        let meta = item.get("metadata").unwrap_or(&Value::Null);
        let proc_empty = meta
            .get("process")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().is_empty())
            .unwrap_or(true);
        let has_src_port = meta
            .get("sourcePort")
            .and_then(|v| {
                v.as_str()
                    .filter(|s| !s.trim().is_empty())
                    .map(|_| ())
                    .or_else(|| v.as_u64().map(|_| ()))
            })
            .is_some();
        proc_empty && has_src_port
    })
}

/// PERF-01b 纯函数：判断当前 `/connections` JSON 是否存在缺失 `metadata.process` 但具有 `sourcePort` 的连接。
pub fn mihomo_connections_need_local_port_lookup(raw_json: &str) -> bool {
    let Ok(val) = serde_json::from_str::<Value>(raw_json) else {
        return false;
    };
    mihomo_connections_value_need_local_port_lookup(&val)
}
