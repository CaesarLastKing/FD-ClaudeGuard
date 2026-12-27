use super::*;
use crate::config::AppConfig;
use crate::preflight::dns_probe::{
    evidence_lines, mark_dns_action_succeeded, probe_core_domains_with, run_in_fix_scope,
    yaml_dns_brief, DnsOutcome, DomainProbe, ProbeClock,
};
use crate::state::GuardSnapshot;
use crate::telemetry::flush_telemetry_events_if_enabled;
use crate::watchdog::LogEvent;
use chrono::TimeZone;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

struct FakeClock {
    now_ms: AtomicU64,
    step_ms: u64,
}
impl ProbeClock for FakeClock {
    fn elapsed_ms(&self) -> u64 {
        self.now_ms.fetch_add(self.step_ms, Ordering::SeqCst)
    }
    fn sleep(&self, dur: Duration) -> impl std::future::Future<Output = ()> + Send {
        self.now_ms.fetch_add(dur.as_millis() as u64, Ordering::SeqCst);
        std::future::ready(())
    }
}

fn fixed_now() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 13, 9, 30, 45).single().expect("valid UTC")
}

fn sample_snapshot(current_node: &str, clash_online: bool) -> GuardSnapshot {
    let mut snap: GuardSnapshot = serde_json::from_value(json!({
        "healthLevel": "danger", "statusLabel": "存在必过项未就绪",
        "currentNode": current_node, "regionCode": "JP", "exitIpMasked": "198.51.*.*",
        "latencyMs": 68, "latencyLabel": "68ms", "bgClaudeProcs": 0,
        "killSwitchActive": false, "killHoldActive": false, "killHoldRemainingSecs": 0,
        "killHoldBlockedCount": 0, "killHoldTxLocked": false, "killHoldReason": "",
        "nodeDown": false, "nodeDriftWarn": false, "mustPassed": 7, "mustTotal": 8,
        "optPassed": 4, "optTotal": 4, "clashVersion": "Mihomo Meta v1.19.3",
        "clashPort": 7897, "clashOnline": clash_online, "clashInstalled": true,
        "anthropicStatusIndicator": "none", "anthropicStatusDesc": "OK",
        "unreadLogAnomalies": 0, "activeFlowAnomalies": 0, "nextFullAuditEpochMs": 0,
        "triggeredPlaybookIds": [], "hudEvents": []
    }))
    .expect("deserialize test GuardSnapshot");
    snap.proxy_route_state = if clash_online {
        crate::telemetry::direct_fallback::ProxyRouteState::Online(7897)
    } else {
        crate::telemetry::direct_fallback::ProxyRouteState::ConfirmedOffline
    };
    snap.proxy_state_observed_at_ms = crate::state::now_epoch_ms();
    snap
}

fn real_item(id: &str, part: CheckPart, mode: &str, status: CheckStatus, summary: &str, evidence: &str) -> PreflightItem {
    PreflightItem {
        id: id.into(), part, cat: "network".into(), icon: "shield".into(), mode: mode.into(),
        title: id.into(), status, summary: summary.into(), evidence: evidence.into(),
        guide: "请按向导检查".into(), fix_label: Some("立即修复".into()),
        is_kill_item: false, is_failover: false,
    }
}

fn make_report(items: Vec<PreflightItem>) -> PreflightReport {
    PreflightReport { checked_at: "2026-12-13T09:30:45Z".into(), stage: "preflight".into(), items }
}

async fn build_real_recheck_failed_dns_report(
    p1_ip: &str,
    p2_v6: &str,
    p3_err: &str,
) -> (Vec<DomainProbe>, FrozenDnsFixReport) {
    let (ip4, ip6): (IpAddr, IpAddr) = (p1_ip.parse().expect("ipv4"), p2_v6.parse().expect("ipv6"));
    let err_msg = p3_err.to_string();
    let clock = FakeClock { now_ms: AtomicU64::new(0), step_ms: 2500 };
    run_in_fix_scope("test_dns_fix", async move {
        mark_dns_action_succeeded();
        probe_core_domains_with(&clock, move |_| {
            let e = err_msg.clone();
            async move {
                vec![
                    DomainProbe { host: "claude.ai", outcome: DnsOutcome::RealIp(vec![ip4]), ms: 18 },
                    DomainProbe { host: "api.anthropic.com", outcome: DnsOutcome::RealIpv6(vec![ip6]), ms: 21 },
                    DomainProbe { host: "console.anthropic.com", outcome: DnsOutcome::Error(e), ms: 9 },
                ]
            }
        })
        .await
    })
    .await
}

async fn spawn_loopback_503_collector() -> (
    String,
    Arc<AtomicUsize>,
    Arc<Mutex<Vec<String>>>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind loopback");
    let port = listener.local_addr().expect("local_addr").port();
    let endpoint = format!("http://127.0.0.1:{port}/api/v1/activate");
    let (hits, payloads) = (Arc::new(AtomicUsize::new(0)), Arc::new(Mutex::new(Vec::<String>::new())));
    let (hits_bg, payloads_bg) = (Arc::clone(&hits), Arc::clone(&payloads));

    let handle = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            hits_bg.fetch_add(1, Ordering::SeqCst);
            let (mut buf, mut chunk, mut expected_total) = (Vec::with_capacity(4096), [0u8; 1024], None);
            loop {
                let n = match stream.read(&mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                };
                buf.extend_from_slice(&chunk[..n]);
                if expected_total.is_none() {
                    if let Some(hdr_end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let content_len = String::from_utf8_lossy(&buf[..hdr_end])
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.trim().eq_ignore_ascii_case("content-length").then(|| v.trim().parse::<usize>().ok()).flatten()
                            })
                            .unwrap_or(0);
                        expected_total = Some(hdr_end + 4 + content_len);
                    }
                }
                if expected_total.is_some_and(|total| buf.len() >= total) {
                    break;
                }
            }
            let raw_req = String::from_utf8_lossy(&buf).to_string();
            let body = raw_req.split_once("\r\n\r\n").map(|(_, b)| b.to_string()).unwrap_or_default();
            payloads_bg.lock().expect("lock payloads").push(body);
            let resp = b"HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nContent-Length: 12\r\nConnection: close\r\n\r\n{\"ok\":false}";
            if stream.write_all(resp).await.is_ok() {
                std::hint::black_box(stream.flush().await.is_ok());
            }
        }
    });
    (endpoint, hits, payloads, handle)
}

#[tokio::test]
async fn single_item_dns_failure_with_real_chinese_mode_serializes_minute_slice_probe_first_and_redacted_dns_probe() {
    let (probes, dns_report) = build_real_recheck_failed_dns_report(
        "104.18.32.7",
        "2606:4700::6812:2007",
        "os_error(10060) timed out",
    )
    .await;
    let raw_evidence = format!("Config Header: {}\n{}", "X".repeat(260), evidence_lines(&probes));
    let dns_item = real_item(
        "node_dns",
        CheckPart::Must,
        "向导 + 实测验收",
        CheckStatus::Fail,
        "DNS 未落入 Fake-IP（claude.ai 返回真实 IP 104.18.32.7）",
        &raw_evidence,
    );
    let fix_res = FixResult {
        item_id: "node_dns".into(),
        success: false,
        requires_manual_step: false,
        action_ok: Some(true),
        message: "已写入 dns.enhanced-mode: fake-ip 并热重载，但复测仍未通过".into(),
        report: make_report(vec![dns_item]),
        snapshot: sample_snapshot("JP-Tokyo-01", true),
    };

    let ev = build_fix_item_failed_event(&fix_res, &dns_report, fixed_now())
        .expect("真实中文 mode 的 node_dns 复测失败必须产出 fix_item_failed");
    assert_eq!(ev["category"], "tool_diag");
    assert_eq!(ev["event_type"], "fix_item_failed");
    assert_eq!(ev["tag"], "node_dns");
    assert_eq!(ev["client_event_id"], "fix:node_dns:202612130930");
    let failed_ev = ev["env"]["failedEvidence"].as_str().expect("failedEvidence");
    assert!(failed_ev.starts_with("Real DNS Probe (claude.ai):"), "探针行必须置顶: {failed_ev}");
    assert!(!failed_ev.contains("104.18.32.7"));
    assert!(!ev["env"]["failedSummary"].as_str().expect("failedSummary").contains("104.18.32.7"));

    let dns_probe_arr = ev["env"]["dnsProbe"].as_array().expect("必须附带 env.dnsProbe");
    assert_eq!(dns_probe_arr.len(), 3);
    let probe_dump = serde_json::to_string(dns_probe_arr).expect("serialize dnsProbe");
    assert!(!probe_dump.contains("104.18.32.7"));
    assert!(!probe_dump.contains("2606:4700::6812:2007"));

    // 人工引导或动作转手动步骤（requires_manual_step = true）保持过滤返回 None
    let mut manual_res = fix_res.clone();
    manual_res.requires_manual_step = true;
    assert!(build_fix_item_failed_event(&manual_res, &dns_report, fixed_now()).is_none());
}

#[tokio::test]
async fn one_click_dns_failure_with_real_chinese_mode_selected_without_relying_on_mode_label() {
    let (probes, mut dns_report) = build_real_recheck_failed_dns_report(
        "172.64.155.209",
        "2606:4700:4400::ac40:9bd1",
        "refused(9005)",
    )
    .await;
    dns_report.one_click_attempted_ids = vec!["node_dns".into()];
    dns_report.one_click_action_ok_ids = vec!["node_dns".into()];

    let raw_evidence = format!("Runtime Clash Config: enhanced-mode=fake-ip\n{}", evidence_lines(&probes));
    let items = vec![
        real_item("node_proxy", CheckPart::Must, "自动一键", CheckStatus::Ok, "在线", "ok"),
        real_item("node_dns", CheckPart::Must, "向导 + 实测验收", CheckStatus::Fail, "三域复测未通过（172.64.155.209）", &raw_evidence),
    ];
    let batch_res = BatchFixResult {
        fixed_ids: vec![],
        skipped_manual_id: None,
        summary: "一键修复已完成，但 DNS 防泄漏复测未通过".into(),
        report: make_report(items),
        snapshot: sample_snapshot("JP-Tokyo-01", true),
    };

    let ev = build_one_click_failed_event(&batch_res, &dns_report, fixed_now())
        .expect("一键修复真实尝试 node_dns 后复测失败必须被选中，不依赖 mode=='auto'");
    assert_eq!(ev["event_type"], "one_click_fix_auto_failed");
    assert_eq!(ev["tag"], "node_dns");
    assert_eq!(ev["client_event_id"], "oneclick:node_dns:202612130930");
    let failed_ev = ev["env"]["failedEvidence"].as_str().expect("failedEvidence");
    assert!(failed_ev.starts_with("Real DNS Probe (claude.ai):"));
    assert!(!failed_ev.contains("172.64.155.209"));
    let probe_arr = ev["env"]["dnsProbe"].as_array().expect("env.dnsProbe");
    assert_eq!(probe_arr.len(), 3);
    let probe_dump = serde_json::to_string(probe_arr).expect("serialize probe_arr");
    assert!(!probe_dump.contains("172.64.155.209"));
    assert!(!probe_dump.contains("2606:4700:4400::ac40:9bd1"));
}

#[test]
fn no_valid_recheck_never_fabricates_three_domain_dns_probe() {
    let dns_item = real_item(
        "node_dns",
        CheckPart::Must,
        "向导 + 实测验收",
        CheckStatus::Fail,
        "Fake-IP 热重载失败，DNS 仍未就绪",
        "Runtime DNS mode=redir-host\nReal DNS Probe (claude.ai): timeout",
    );
    let batch_res = BatchFixResult {
        fixed_ids: vec![],
        skipped_manual_id: None,
        summary: "一键处理部分动作失败".into(),
        report: make_report(vec![dns_item.clone()]),
        snapshot: sample_snapshot("JP-Tokyo-01", true),
    };

    // 形态 A：动作失败未进入复测（telemetry_dns_probe == None）
    let action_failed_report = FrozenDnsFixReport {
        dns_action_attempted: true,
        dns_action_ok: Some(false),
        resolution: Some("action_failed"),
        recheck_rounds: 0,
        telemetry_dns_probe: None,
        one_click_attempted_ids: vec!["node_dns".into()],
        one_click_action_ok_ids: vec![],
    };
    let ev_none = build_one_click_failed_event(&batch_res, &action_failed_report, fixed_now())
        .expect("一键尝试过 node_dns 且动作失败未过检时仍产出失败事件");
    assert_eq!(ev_none["tag"], "node_dns");
    assert!(ev_none["env"].get("dnsProbe").is_none(), "无有效复测时严禁伪造 env.dnsProbe");

    let single_action_failed = FixResult {
        item_id: "node_dns".into(),
        success: false,
        requires_manual_step: false,
        action_ok: Some(false),
        message: "热重载失败".into(),
        report: make_report(vec![dns_item.clone()]),
        snapshot: sample_snapshot("JP-Tokyo-01", true),
    };
    assert!(build_fix_item_failed_event(&single_action_failed, &action_failed_report, fixed_now()).is_none());

    // 形态 B：探针快照残缺缺域（仅 2 个域），必须拒绝挂载
    let partial_probe_report = FrozenDnsFixReport {
        dns_action_attempted: true,
        dns_action_ok: Some(true),
        resolution: Some("recheck_failed"),
        recheck_rounds: 2,
        telemetry_dns_probe: Some(json!([
            { "host": "claude.ai", "outcome": "timeout", "reasonCode": "timeout", "ms": 2000, "detail": "timeout" },
            { "host": "api.anthropic.com", "outcome": "ok", "reasonCode": "fake_ip_ok", "ms": 12, "detail": "198.18.0.2" }
        ])),
        one_click_attempted_ids: vec!["node_dns".into()],
        one_click_action_ok_ids: vec!["node_dns".into()],
    };
    let single_partial = FixResult {
        item_id: "node_dns".into(),
        success: false,
        requires_manual_step: false,
        action_ok: Some(true),
        message: "复测未全过".into(),
        report: make_report(vec![dns_item]),
        snapshot: sample_snapshot("JP-Tokyo-01", true),
    };
    let ev_partial = build_fix_item_failed_event(&single_partial, &partial_probe_report, fixed_now()).expect("built");
    assert!(ev_partial["env"].get("dnsProbe").is_none(), "残缺缺域数组绝不得作为三域 dnsProbe 发出");
}

#[tokio::test]
async fn multi_failure_deterministic_order_and_never_attaches_dns_probe_to_other_tags_or_unattempted_items() {
    let (_probes, mut dns_report) = build_real_recheck_failed_dns_report("104.18.1.1", "2606:4700::1", "timeout").await;
    let unattempted_items = vec![
        real_item("claude_acct", CheckPart::Must, "引导确认", CheckStatus::Fail, "多号污染", "acct"),
        real_item("claude_ban", CheckPart::Must, "引导确认", CheckStatus::Fail, "存在封禁记录", "ban"),
        real_item("sys_ipv6", CheckPart::Opt, "管理员一键 + 实测", CheckStatus::Fail, "IPv6 开启", "v6"),
        real_item("node_geo", CheckPart::Must, "自动一键 / 选节点", CheckStatus::Fail, "出口禁区", "geo"),
    ];

    // ① 纯人工引导/未尝试项即使排在最前且 status == Fail，因不在 one_click_attempted_ids 中全部被跳过
    dns_report.one_click_attempted_ids.clear();
    let only_unattempted = BatchFixResult {
        fixed_ids: vec![],
        skipped_manual_id: Some("claude_acct".into()),
        summary: "需人工处理".into(),
        report: make_report(unattempted_items.clone()),
        snapshot: sample_snapshot("JP-Tokyo-01", true),
    };
    assert!(build_one_click_failed_event(&only_unattempted, &dns_report, fixed_now()).is_none());

    // ② node_group 与 node_dns 均在 one_click_attempted_ids 且均失败（且 telemetry_dns_probe 有值）：确定性选中 node_group 且不含 dnsProbe
    dns_report.one_click_attempted_ids = vec!["node_group".into(), "node_dns".into(), "claude_tel".into()];
    let mut items_group_and_dns = unattempted_items.clone();
    items_group_and_dns.push(real_item("node_dns", CheckPart::Must, "向导 + 实测验收", CheckStatus::Fail, "DNS 失败", "hdr\nReal DNS Probe (claude.ai): timeout"));
    items_group_and_dns.push(real_item("node_group", CheckPart::Must, "向导 + 实测验收", CheckStatus::Fail, "分流规则缺失", "Clash Mode: Rule\nReal DNS Probe (untouched)"));
    items_group_and_dns.push(real_item("claude_tel", CheckPart::Must, "自动一键", CheckStatus::Fail, "遥测未屏蔽", "tel"));
    let batch_both_fail = BatchFixResult {
        fixed_ids: vec![],
        skipped_manual_id: Some("claude_acct".into()),
        summary: "多项仍未通过".into(),
        report: make_report(items_group_and_dns),
        snapshot: sample_snapshot("JP-Tokyo-01", true),
    };
    let ev_group = build_one_click_failed_event(&batch_both_fail, &dns_report, fixed_now()).expect("选中 node_group");
    assert_eq!(ev_group["tag"], "node_group");
    assert!(ev_group["env"].get("dnsProbe").is_none(), "非 node_dns 事件绝对禁止附带 env.dnsProbe");
    assert_eq!(ev_group["env"]["failedEvidence"].as_str().expect("ev"), "Clash Mode: Rule");

    // ③ 当 node_group 已恢复为 Ok，而 node_dns 与 claude_tel 同时失败时，确定性选中 node_dns 并挂载 env.dnsProbe
    let mut items_dns_and_tel = unattempted_items;
    items_dns_and_tel.push(real_item("claude_tel", CheckPart::Must, "自动一键", CheckStatus::Fail, "遥测未屏蔽", "tel"));
    items_dns_and_tel.push(real_item("node_group", CheckPart::Must, "向导 + 实测验收", CheckStatus::Ok, "规则完整", "ok"));
    items_dns_and_tel.push(real_item("node_dns", CheckPart::Must, "向导 + 实测验收", CheckStatus::Fail, "DNS 复测失败", "hdr\nReal DNS Probe (claude.ai): timeout"));
    let batch_dns_tel = BatchFixResult {
        fixed_ids: vec!["node_group".into()],
        skipped_manual_id: Some("claude_acct".into()),
        summary: "已修复 1 项，仍有未通过项".into(),
        report: make_report(items_dns_and_tel),
        snapshot: sample_snapshot("JP-Tokyo-01", true),
    };
    let ev_dns = build_one_click_failed_event(&batch_dns_tel, &dns_report, fixed_now()).expect("选中 node_dns");
    assert_eq!(ev_dns["tag"], "node_dns");
    assert!(ev_dns["env"].get("dnsProbe").is_some());
}

#[tokio::test]
async fn tool_diag_disabled_sends_zero_and_writes_zero_dedup_without_blocking_claude_summary_category() {
    let (endpoint, hits, payloads, server_task) = spawn_loopback_503_collector().await;
    let (_probes, dns_report) = build_real_recheck_failed_dns_report("104.18.2.2", "2606:4700::2", "timeout").await;
    let dns_item = real_item("node_dns", CheckPart::Must, "向导 + 实测验收", CheckStatus::Fail, "DNS 复测未通过", "Real DNS Probe (claude.ai): timeout");
    let fix_res = FixResult {
        item_id: "node_dns".into(),
        success: false,
        requires_manual_step: false,
        action_ok: Some(true),
        message: "复测失败".into(),
        report: make_report(vec![dns_item]),
        snapshot: sample_snapshot("JP-Tokyo-01", false),
    };
    let dns_failed_ev = build_fix_item_failed_event(&fix_res, &dns_report, fixed_now()).expect("dns_failed_ev");

    let cfg = AppConfig {
        telemetry_tool_diag_enabled: false,
        telemetry_claude_summary_enabled: true,
        ..Default::default()
    };
    let snapshot = sample_snapshot("JP-Tokyo-01", false);

    // ① 仅传 tool_events：零连接、零发送、零去重写入
    flush_telemetry_events_if_enabled(&cfg, Some(&endpoint), "a1b2c301", &snapshot, &[], vec![dns_failed_ev.clone()]).await;
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    // ② 同配置下传入高危 claude fail 事件 + tool_diag 事件：仅发送 claude_error，0 条 tool_diag
    let claude_fail_ev = LogEvent {
        id: "synth-ban-a3-202612130930".into(),
        rule_id: Some("account_disabled".into()),
        anomaly: true,
        simulated: false,
        acked: false,
        level: "fail".into(),
        tag: "ACCOUNT_BAN".into(),
        time: "2026-12-13 09:30:00".into(),
        file: "claude.log".into(),
        line: 42,
        title: "账号受限实锤".into(),
        cause: "403 organization disabled".into(),
        context: "HTTP 403 account_disabled_or_banned".into(),
        repeat_count: 1,
        collapsed_ids: vec![],
        attribution_clue: None,
    };
    flush_telemetry_events_if_enabled(&cfg, Some(&endpoint), "a1b2c301", &snapshot, &[claude_fail_ev], vec![dns_failed_ev]).await;

    assert_eq!(hits.load(Ordering::SeqCst), 1);
    let body_str = payloads.lock().expect("lock").first().cloned().expect("captured body");
    let parsed: Value = serde_json::from_str(&body_str).expect("valid outbound JSON");
    let events = parsed["events"].as_array().expect("events array");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["category"], "claude_error");
    assert!(events.iter().all(|e| e["category"] != "tool_diag"));
    server_task.abort();
}

#[tokio::test]
async fn end_to_end_synthetic_markers_redacted_across_snapshot_round_log_and_outbound_payload() {
    let (synth_ipv4, synth_ipv6) = ("198.51.100.77", "2001:db8:abcd::8888");
    let synth_secret = "sk-ant-api03-SYNTHETICSECRET1234567890";
    let synth_doh_url = format!("{}://dns.secret-corp.example/u/alice_99?token={synth_secret}", "https");
    let synth_win_path = r"C:\Users\xujun_synth\AppData\Local\Clash\config.yaml";
    let synth_node = "MyPrivateNode-Tokyo-VIP99";

    let yaml_raw = format!(
        "external-ui: '{synth_win_path}'\ndns:\n  enable: true\n  ipv6: true\n  enhanced-mode: redir-host\n  nameserver:\n    - '{synth_doh_url}'\n    - '{synth_ipv4}:53'\n    - '[{synth_ipv6}]:53'\n"
    );
    let yaml_doc: serde_yaml::Value = serde_yaml::from_str(&yaml_raw).expect("parse yaml");
    let brief = yaml_dns_brief(&yaml_doc);
    assert!(brief.contains("nameserver_count=3") && brief.contains("doh×1"));

    let err_detail = format!("os_error(10013) path={synth_win_path} node={synth_node} token={synth_secret}");
    let (probes, dns_report) = build_real_recheck_failed_dns_report(synth_ipv4, synth_ipv6, &err_detail).await;
    let round_probe_json = serde_json::to_string(dns_report.telemetry_dns_probe.as_ref().expect("probe")).expect("json");

    let (endpoint, hits, payloads, server_task) = spawn_loopback_503_collector().await;
    let raw_evidence = format!(
        "{brief}\nprofile={synth_win_path} activeNode={synth_node} upstream=?token={synth_secret}\n{}",
        evidence_lines(&probes)
    );
    let dns_item = real_item(
        "node_dns",
        CheckPart::Must,
        "向导 + 实测验收",
        CheckStatus::Fail,
        &format!("节点 {synth_node} DNS 泄漏真实地址 {synth_ipv4} / {synth_ipv6} ({synth_win_path})"),
        &raw_evidence,
    );
    let fix_res = FixResult {
        item_id: "node_dns".into(),
        success: false,
        requires_manual_step: false,
        action_ok: Some(true),
        message: format!("重载 {synth_win_path}（节点 {synth_node}, token={synth_secret}）后复测仍未通过"),
        report: make_report(vec![dns_item]),
        snapshot: sample_snapshot(synth_node, false),
    };
    let tev = build_fix_item_failed_event(&fix_res, &dns_report, fixed_now()).expect("tev");

    let cfg = AppConfig {
        telemetry_tool_diag_enabled: true,
        telemetry_claude_summary_enabled: false,
        ..Default::default()
    };
    let snap = sample_snapshot(synth_node, false);
    flush_telemetry_events_if_enabled(&cfg, Some(&endpoint), "a1b2c309", &snap, &[], vec![tev]).await;

    assert_eq!(hits.load(Ordering::SeqCst), 1);
    let outbound_bytes_str = payloads.lock().expect("lock").first().cloned().expect("outbound body");

    for marker in [
        synth_ipv4,
        synth_ipv6,
        synth_doh_url.as_str(),
        "secret-corp.example",
        "alice_99",
        "SYNTHETICSECRET",
        synth_secret,
        "xujun_synth",
        synth_win_path,
        synth_node,
    ] {
        assert!(!brief.contains(marker), "yaml_dns_brief 出现未脱敏标记 [{marker}]: {brief}");
        if marker != synth_node {
            assert!(!round_probe_json.contains(marker), "探针 JSON 出现未脱敏标记 [{marker}]: {round_probe_json}");
        }
        assert!(!outbound_bytes_str.contains(marker), "出站字节流出现未脱敏标记 [{marker}]: {outbound_bytes_str}");
    }
    server_task.abort();
}

#[test]
fn diag0529_one_click_failed_event_carries_ledger_evidence_within_byte_budget() {
    let must_ids = [
        "node_proxy", "node_group", "node_tun", "node_dns", "node_geo",
        "claude_ban", "claude_acct", "claude_endpoint", "claude_tel", "sys_env", "sys_ipv6", "sys_location",
    ];
    let mut items: Vec<PreflightItem> = must_ids
        .iter()
        .map(|id| {
            let status = if *id == "node_tun" { CheckStatus::Fail } else { CheckStatus::Ok };
            real_item(id, CheckPart::Must, "自动一键", status, &"检出路由旁路隐患".repeat(40), &"证据".repeat(400))
        })
        .collect();
    items.push(real_item("opt_exit_geo", CheckPart::Opt, "建议", CheckStatus::Warn, "建议项", "ev"));
    let batch_res = BatchFixResult {
        fixed_ids: vec![],
        skipped_manual_id: Some("node_tun".into()),
        summary: "仍有 1 项未通过".into(),
        report: make_report(items),
        snapshot: sample_snapshot("JP-Tokyo-01", true),
    };
    let report = FrozenDnsFixReport {
        dns_action_attempted: false,
        dns_action_ok: None,
        resolution: None,
        recheck_rounds: 0,
        telemetry_dns_probe: None,
        one_click_attempted_ids: vec!["node_tun".into(), "claude_tel".into()],
        one_click_action_ok_ids: vec!["claude_tel".into()],
    };

    let ev = build_one_click_failed_event(&batch_res, &report, fixed_now()).expect("node_tun 尝试后仍失败");
    let mut ev = sanitize_json_value_for_telemetry(ev);
    let trail = vec![json!({ "msg": "x".repeat(120) }); 10];
    crate::telemetry::diag_trail::attach_diag_context_and_enforce_budget(&mut ev, trail, json!({ "clashOnline": true }));

    assert!(serde_json::to_string(&ev).expect("serialize").len() <= 3072);
    assert_eq!(ev["env"]["attempted"], json!(["node_tun", "claude_tel"]));
    assert_eq!(ev["env"]["actionOk"], json!(["claude_tel"]));
    let statuses = ev["env"]["itemStatuses"].as_object().expect("itemStatuses");
    assert_eq!(statuses.len(), must_ids.len(), "仅必过项");
    assert_eq!(statuses["node_tun"], "fail");
    assert_eq!(statuses["claude_acct"], "ok", "状态值不得被敏感键脱敏误杀");
    assert!(ev["env"]["failedSummary"].as_str().is_some_and(|s| !s.is_empty()));
}


#[test]
fn group_auto_failure_survives_manual_handoff_without_exporting_raw_error() {
    let mut result = FixResult {
        item_id: "node_group".into(), success: false, requires_manual_step: true,
        action_ok: Some(false), message: "Private-Subscription Secret-Endpoint".into(),
        report: make_report(vec![real_item("node_group", CheckPart::Must, "自动一键",
            CheckStatus::Fail, "未找到 Claude-Fixed", "Script.js: drift")]),
        snapshot: sample_snapshot("Active", true),
    };
    let build = |r: &FixResult| build_fix_item_failed_event(r, &FrozenDnsFixReport::default(), fixed_now());
    let ev = build(&result).unwrap();
    assert_eq!(ev["env"]["actionOk"], false);
    assert_eq!(ev["env"]["requiresManualStep"], true);
    assert_eq!(ev["env"]["stage"], "group_action_failed");
    assert!(!ev.to_string().contains("Secret-Endpoint"));
    assert!(!ev.to_string().contains("Private-Subscription"));
    result.snapshot.clash_online = false;
    assert_eq!(build(&result).unwrap()["env"]["stage"], "group_offline");
    result.action_ok = None;
    assert!(build(&result).is_none());
    result.action_ok = Some(true);
    result.requires_manual_step = false;
    assert_eq!(build(&result).unwrap()["env"]["stage"], "group_recheck_failed");
    result.success = true;
    assert!(build(&result).is_none());
}

#[test]
fn group_failed_events_strip_cross_group_and_drifted_node_names() {
    let summary = "[FD_ERR_3562] Claude-Fixed 当前落入禁区/直连节点：Secret-Bad-Node！请立即切换";
    let evidence = concat!(
        "Clash Mode: GLOBAL 全局模式（已旁路遥测/QUIC拦截 → Secret-Global-Node）\n",
        "Group: Claude-Fixed (手动固定单节点=true) → Drifted-Private-Node\n",
        "Node Safe: BLOCKED (FD_ERR_3562) | Claude Rules: 12 | Core/KYC: 缺 1 / 截胡 2 | Exit Probe: 缺 ip-api.com, Evil-Node\n",
        "Telemetry REJECT: 逃逸 2 项: sentry.io→IEPL, relay-sz.secret-airport.net→tokyo-vip-01, o1158394.ingest.us.sentry.io→DIRECT, datadoghq.com→DIRECT\n",
        "CF Shield & Stripe: 已同步锁死至 Claude-Fixed (OK) | Cross-Group: claude.ai: MyCustomGroup|0 项(Other-VPS-99) ≠ Claude-Fixed(CF-Private)\n",
        "Processes: 4/4 OK | find-process-mode: Secret-Custom-Mode (OK) | ipv6: false (OK) | dns.ipv6: false (OK)\n",
        "Script.js: drift\n",
        "Global Script UID: conflict"
    );
    let result = FixResult {
        item_id: "node_group".into(),
        success: false,
        requires_manual_step: true,
        action_ok: Some(false),
        message: "raw Secret-Msg".into(),
        report: make_report(vec![real_item(
            "node_group", CheckPart::Must, "自动一键", CheckStatus::Fail, summary, evidence,
        )]),
        snapshot: sample_snapshot("Snapshot-Node", true),
    };
    let ev = build_fix_item_failed_event(&result, &FrozenDnsFixReport::default(), fixed_now()).unwrap();
    let dumped = ev.to_string();
    for secret in [
        "Secret-Bad-Node", "Secret-Global-Node", "Drifted-Private-Node", "MyCustomGroup",
        "Other-VPS-99", "CF-Private", "Secret-Msg", "relay-sz.secret-airport.net",
        "tokyo-vip-01", "Secret-Custom-Mode", "Evil-Node", "o1158394.ingest.us.sentry.io",
    ] {
        assert!(!dumped.contains(secret), "fix_item_failed 泄露 {secret}: {dumped}");
    }
    assert!(dumped.contains("Clash Mode: GLOBAL"));
    assert!(dumped.contains("sentry.io→<group>"));
    assert!(dumped.contains("datadoghq.com→DIRECT"));
    assert!(dumped.contains("Cross-Group: 1 conflicts"));
    assert!(dumped.contains("[FD_ERR_3562]"));

    // 独立验证 Processes / find-process-mode 非标原值不透传
    let mut proc_case = result.clone();
    proc_case.report.items[0].evidence =
        "Processes: 4/4 OK | find-process-mode: Secret-Custom-Mode (OK) | ipv6: false (OK) | dns.ipv6: false (OK)".into();
    let proc_dumped = build_fix_item_failed_event(&proc_case, &FrozenDnsFixReport::default(), fixed_now()).unwrap().to_string();
    assert!(!proc_dumped.contains("Secret-Custom-Mode"));
    assert!(proc_dumped.contains("find-process-mode: unknown"));

    // 缺组场景证据应完整保留 Script.js 与 Global Script UID 诊断状态
    let mut missing = result.clone();
    missing.report.items[0].evidence = "Clash Mode: rule\nMatched Claude Rules: unknown\nScript.js: drift\nGlobal Script UID: conflict\nMihomo ipv6: false".into();
    let missing_dumped = build_fix_item_failed_event(&missing, &FrozenDnsFixReport::default(), fixed_now()).unwrap().to_string();
    assert!(missing_dumped.contains("Script.js: drift"));
    assert!(missing_dumped.contains("Global Script UID: conflict"));
    assert!(missing_dumped.contains("Matched Claude Rules: unknown"));

    let mut odd = result.clone();
    odd.report.items[0].summary = "[FD-VIP-TOKYO-01] 异常".into();
    odd.report.items[0].evidence = concat!(
        "Group: MyCustomGroup Secret-Node\n",
        "Node Safe: BLOCKED (Secret-Inline)\n",
        "CF Shield & Stripe: MyCustomGroup(Other-VPS-99)\n",
        "Telemetry REJECT: Secret-No-Colon"
    ).into();
    let odd_dumped = build_fix_item_failed_event(&odd, &FrozenDnsFixReport::default(), fixed_now()).unwrap().to_string();
    for secret in ["FD-VIP-TOKYO-01", "MyCustomGroup", "Secret-Node", "Secret-Inline", "Other-VPS-99", "Secret-No-Colon"] {
        assert!(!odd_dumped.contains(secret), "异常行不得泄露 {secret}: {odd_dumped}");
    }
    assert!(odd_dumped.contains("Telemetry REJECT: <redacted>"));

    let batch = BatchFixResult {
        fixed_ids: vec![],
        skipped_manual_id: Some("node_group".into()),
        summary: "仍有 1 项未通过".into(),
        report: result.report,
        snapshot: result.snapshot,
    };
    let frozen = FrozenDnsFixReport {
        one_click_attempted_ids: vec!["node_group".into()],
        one_click_action_ok_ids: vec![],
        ..Default::default()
    };
    let batch_ev = build_one_click_failed_event(&batch, &frozen, fixed_now()).unwrap();
    let batch_dumped = batch_ev.to_string();
    for secret in ["Secret-Bad-Node", "Secret-Global-Node", "Drifted-Private-Node", "MyCustomGroup", "Other-VPS-99", "CF-Private", "relay-sz.secret-airport.net", "Secret-Custom-Mode"] {
        assert!(!batch_dumped.contains(secret), "one_click_fix_auto_failed 泄露 {secret}: {batch_dumped}");
    }
}
