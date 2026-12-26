use super::*;
use crate::preflight::dns_probe::{
    begin_dns_fix_action, mark_dns_action_failed, mark_dns_action_succeeded,
    probe_core_domains_with, run_in_fix_scope, DnsOutcome, DomainProbe, ProbeClock, CORE_DOMAINS,
};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicU64, Ordering};

struct TestClock { ms: AtomicU64 }
impl TestClock {
    fn new() -> Self { Self { ms: AtomicU64::new(0) } }
    fn advance(&self, delta: u64) { self.ms.fetch_add(delta, Ordering::Relaxed); }
}
impl ProbeClock for TestClock {
    fn elapsed_ms(&self) -> u64 { self.ms.load(Ordering::Relaxed) }
    fn sleep(&self, dur: Duration) -> impl std::future::Future<Output = ()> + Send {
        self.advance(dur.as_millis() as u64);
        std::future::ready(())
    }
}

fn make_item(id: &str, status: CheckStatus) -> PreflightItem {
    PreflightItem {
        id: id.to_string(), part: CheckPart::Must, cat: "node".into(), icon: "shield".into(),
        mode: "auto".into(), title: id.to_string(), status, summary: String::new(),
        evidence: String::new(), guide: String::new(), fix_label: None,
        is_kill_item: false, is_failover: false,
    }
}

fn fake_ip_ok_three() -> Vec<DomainProbe> {
    CORE_DOMAINS.iter().enumerate().map(|(idx, &host)| DomainProbe {
        host, outcome: DnsOutcome::Ok(vec![IpAddr::V4(Ipv4Addr::new(198, 18, 0, (idx as u8) + 10))]), ms: 12,
    }).collect()
}

fn real_ip_fail_three() -> Vec<DomainProbe> {
    CORE_DOMAINS.iter().map(|&host| DomainProbe {
        host, outcome: DnsOutcome::RealIp(vec![IpAddr::V4(Ipv4Addr::new(104, 18, 32, 47))]), ms: 15,
    }).collect()
}

#[test]
fn ledger_separates_attempted_action_ok_and_fixed_ids_even_if_recheck_turns_green() {
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let ((attempted, action_ok, fixed), frozen) = rt.block_on(run_in_fix_scope("one_click_fix_all", async {
        let mut ledger = OneClickAttemptLedger::new();
        // ① 动作成功 + 复测 Ok -> 入 attempted, action_ok, fixedIds
        ledger.record("node_dns", true);
        // ② 动作成功 + 复测 Fail -> 入 attempted, action_ok，不入 fixedIds
        ledger.record("sys_env", true);
        // ③ 动作失败（含先记 true 后覆盖降级为 false）+ 复测碰巧变绿 Ok -> 入 attempted，绝不入 action_ok / fixedIds
        ledger.record("node_group", true);
        ledger.record("node_group", false);
        ledger.record("node_tun", false);
        // ④ 动作失败 + 复测 Fail -> 入 attempted，不入 action_ok / fixedIds
        ledger.record("claude_tel", false);
        // ⑤ 未尝试项 (node_geo Fail) 与纯人工引导项 (claude_ban / claude_acct) -> 不调用 record

        let after_items = vec![
            make_item("node_dns", CheckStatus::Ok),
            make_item("sys_env", CheckStatus::Fail),
            make_item("node_group", CheckStatus::Ok), // 复测碰巧变绿
            make_item("node_tun", CheckStatus::Ok),   // 复测碰巧变绿
            make_item("claude_tel", CheckStatus::Fail),
            make_item("node_geo", CheckStatus::Ok),   // 未尝试但变绿
            make_item("claude_ban", CheckStatus::Ok), // 人工项变绿
            make_item("claude_acct", CheckStatus::Fail),
        ];
        let fixed = ledger.compute_fixed_ids(&after_items);
        (ledger.attempted_ids().to_vec(), ledger.action_ok_ids().to_vec(), fixed)
    }));

    assert_eq!(attempted, vec!["node_dns", "sys_env", "node_group", "node_tun", "claude_tel"]);
    assert_eq!(action_ok, vec!["node_dns", "sys_env"]);
    assert_eq!(fixed, vec!["node_dns"]);
    assert_eq!(frozen.one_click_attempted_ids, attempted);
    assert_eq!(frozen.one_click_action_ok_ids, action_ok);
}

#[test]
fn dns_reload_failure_message_honestly_distinguishes_rollback_ok_and_rollback_failed() {
    let msg_rb_ok = format_dns_reload_failure("HTTP 500 invalid dns", Ok(()));
    assert_eq!(msg_rb_ok, "Fake-IP DNS 热重载失败（已自动回滚磁盘 clash-verge.yaml 原文件）：HTTP 500 invalid dns");

    let msg_rb_err = format_dns_reload_failure("HTTP 500 invalid dns", Err("拒绝访问 (os error 5)"));
    assert!(!msg_rb_err.contains("已自动回滚"), "回滚失败时严禁谎称已自动回滚: {msg_rb_err}");
    assert_eq!(msg_rb_err, "Fake-IP DNS 热重载失败（且回滚磁盘 clash-verge.yaml 失败: 拒绝访问 (os error 5)）：HTTP 500 invalid dns");
}

#[test]
fn dns_apply_ok_message_honestly_reports_flushdns_failure() {
    let msg_ok = format_dns_apply_ok_message(Ok(()));
    assert_eq!(msg_ok, "已写入 dns.enhanced-mode: fake-ip 至 Clash 配置与全局脚本、热重载内核并刷新本地 DNS 缓存，正在复测 claude.ai 解析。");

    let msg_flush_err = format_dns_apply_ok_message(Err("exit=1"));
    assert!(!msg_flush_err.contains("并刷新本地 DNS 缓存"), "flushdns 失败时严禁谎称已刷新缓存: {msg_flush_err}");
    assert_eq!(msg_flush_err, "已写入 dns.enhanced-mode: fake-ip 至 Clash 配置与全局脚本并热重载内核（本地 DNS 缓存刷新失败: exit=1），正在复测 claude.ai 解析。");
}

#[test]
fn non_dns_flow_does_not_arm_window_and_failed_dns_action_never_arms_window() {
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    rt.block_on(async {
        // ① 非 DNS 修复流（如 node_tun 路由硬化 track_as_dns_fix = false）：不置位窗口，复测仅跑 1 轮 single，无 telemetry_dns_probe
        let mut non_dns_rounds = 0u32;
        let (observed_timeout, non_dns_rep) = run_in_fix_scope("fix_item", async {
            let (clock, mut seen_timeout) = (TestClock::new(), 0u64);
            probe_core_domains_with(&clock, |timeout_ms| {
                non_dns_rounds += 1;
                seen_timeout = timeout_ms;
                clock.advance(50);
                std::future::ready(real_ip_fail_three())
            }).await;
            seen_timeout
        }).await;
        assert_eq!((non_dns_rounds, observed_timeout), (1, 3000));
        assert!(!non_dns_rep.dns_action_attempted && non_dns_rep.telemetry_dns_probe.is_none());
        assert_eq!((non_dns_rep.dns_action_ok, non_dns_rep.resolution, non_dns_rep.recheck_rounds), (None, None, 0));

        // ② DNS 动作开始后失败（如热重载失败 mark_dns_action_failed）：即使紧接着复测三域全绿，也只跑 1 轮 single、保持 action_failed 且绝不计入 fixedIds
        let mut failed_dns_rounds = 0u32;
        let (fixed_after_fail, failed_dns_rep) = run_in_fix_scope("one_click_fix_all", async {
            let mut ledger = OneClickAttemptLedger::new();
            let (_, nested_rep) = run_in_fix_scope("nested_fix_item", async {}).await;
            assert!(!nested_rep.dns_action_attempted);
            ledger.record("node_tun", true);

            begin_dns_fix_action();
            mark_dns_action_failed(&format_dns_reload_failure("reload pipe broken", Ok(())));
            ledger.record("node_dns", false);

            let clock = TestClock::new();
            probe_core_domains_with(&clock, |_| {
                failed_dns_rounds += 1;
                clock.advance(20);
                std::future::ready(fake_ip_ok_three())
            }).await;

            ledger.compute_fixed_ids(&[make_item("node_tun", CheckStatus::Ok), make_item("node_dns", CheckStatus::Ok)])
        }).await;
        assert_eq!(failed_dns_rounds, 1, "DNS 动作失败严禁置位重试窗口");
        assert!(failed_dns_rep.dns_action_attempted && failed_dns_rep.telemetry_dns_probe.is_none());
        assert_eq!((failed_dns_rep.dns_action_ok, failed_dns_rep.resolution, failed_dns_rep.recheck_rounds), (Some(false), Some("action_failed"), 0));
        assert_eq!(fixed_after_fail, vec!["node_tun"]);

        // ③ 对照正向锚点：DNS 动作真正成功后置位窗口，首轮失败会进入重试并在次轮三域全绿后产出 recovered
        let mut ok_dns_rounds = 0u32;
        let (fixed_after_ok, ok_dns_rep) = run_in_fix_scope("one_click_fix_all", async {
            let mut ledger = OneClickAttemptLedger::new();
            begin_dns_fix_action();
            mark_dns_action_succeeded();
            ledger.record("node_dns", true);

            let clock = TestClock::new();
            probe_core_domains_with(&clock, |_| {
                ok_dns_rounds += 1;
                clock.advance(40);
                std::future::ready(if ok_dns_rounds == 1 { real_ip_fail_three() } else { fake_ip_ok_three() })
            }).await;
            ledger.compute_fixed_ids(&[make_item("node_dns", CheckStatus::Ok)])
        }).await;
        assert_eq!((ok_dns_rounds, ok_dns_rep.recheck_rounds), (2, 2));
        assert_eq!((ok_dns_rep.dns_action_ok, ok_dns_rep.resolution), (Some(true), Some("recovered")));
        assert!(ok_dns_rep.telemetry_dns_probe.is_some());
        assert_eq!(fixed_after_ok, vec!["node_dns"]);
    });
}

#[test]
fn a2_p01_finalize_fix_item_preserves_action_ok_false_when_recheck_passes() {
    let mut rep = crate::state::build_m1_preflight_report();
    if let Some(item) = rep.items.iter_mut().find(|i| i.id == "node_dns") {
        item.status = CheckStatus::Ok;
    }
    let mut snap = crate::state::build_initial_snapshot(&AppConfig::default());
    snap.clash_online = true;
    let bundle = PreflightBundle {
        report: rep,
        snapshot: snap,
        detected_landing_sig: None,
        detected_org_id: None,
        rule_audit: Default::default(),
        timings: Default::default(),
    };
    let res = finalize_fix_item(
        "node_dns",
        std::time::Instant::now(),
        "自动写入 Fake-IP DNS 失败（HTTP 500），但当前实测已符合预期。".into(),
        true,
        Some(false),
        bundle,
    );
    assert!(res.success, "复测已通过时保持 success == item_ok == true");
    assert!(!res.requires_manual_step, "item_ok 为 true 时不走人工指引分支");
    assert_eq!(res.action_ok, Some(false), "action_ok=Some(false) 必须原样透传给前端避免假归功");
}

#[test]
fn file_snapshot_restores_script_and_profiles_yaml_atomically() {
    let base = std::env::temp_dir().join(format!(
        "fdtools_script_snap_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    fs::create_dir_all(&base).unwrap();

    // 1) 原文件存在（profiles.yaml）+ 原文件不存在（Script.js）-> 联动回滚应精准还原并删除新建文件
    let profiles_path = base.join("profiles.yaml");
    atomic_write_text(&profiles_path, "current: p1\nitems: []\n").unwrap();
    let script_path = base.join("NewScript.js");
    let script_snap =
        FileSnapshot::capture(script_path.clone(), "Script.js", "rollback_script_js").unwrap();
    let profiles_snap =
        FileSnapshot::capture(profiles_path.clone(), "profiles.yaml", "rollback_profiles_yaml").unwrap();
    assert!(!script_snap.existed && profiles_snap.existed);

    atomic_write_text(&script_path, "newly generated script").unwrap();
    atomic_write_text(&profiles_path, "current: p1\nchain: [Script]\n").unwrap();
    rollback_override_snapshots(&script_snap, &profiles_snap).unwrap();
    assert!(!script_path.exists(), "原不存在的 Script.js 回滚后必须被删除");
    assert_eq!(
        fs::read_to_string(&profiles_path).unwrap(),
        "current: p1\nitems: []\n"
    );

    // 2) 文案诚实反馈成功与失败
    assert!(append_override_rollback_note("热重载失败".into(), Ok(()))
        .contains("已同步回滚 Script.js 与 profiles.yaml"));
    let fail_note = append_override_rollback_note("热重载失败".into(), Err("权限拒绝"));
    assert!(!fail_note.contains("已同步回滚 Script.js 与 profiles.yaml"));
    assert!(fail_note.contains("回滚 Script.js/profiles.yaml 失败: 权限拒绝"));

    if let Err(e) = fs::remove_dir_all(&base) {
        eprintln!("清理临时测试目录失败: {e}");
    }
}

#[test]
fn tun_route_hardening_triggers_only_when_live_online_and_not_verified_clean() {
    let risk: Result<Vec<String>, String> = Ok(vec!["tun.route-exclude-address 存在公网网段旁路排除".into()]);
    let clean: Result<Vec<String>, String> = Ok(Vec::new());
    let unknown: Result<Vec<String>, String> = Err("timeout".into());
    assert!(tun_needs_route_hardening(true, true, &risk));
    assert!(tun_needs_route_hardening(true, true, &unknown));
    assert!(!tun_needs_route_hardening(true, true, &clean));
    assert!(!tun_needs_route_hardening(false, true, &risk));
    assert!(!tun_needs_route_hardening(true, false, &risk));

    // 豁免开启时审计不再报公网排除项，因此不触发清洗重载
    let cfg_json = serde_json::json!({ "tun": { "strict-route": true, "route-exclude-address": ["203.0.113.7/32"] } });
    let strict = Ok(crate::mihomo::audit_tun_config_bypass_risks(&cfg_json, false));
    let exempt = Ok(crate::mihomo::audit_tun_config_bypass_risks(&cfg_json, true));
    assert!(tun_needs_route_hardening(true, true, &strict));
    assert!(!tun_needs_route_hardening(true, true, &exempt));
}

#[test]
fn one_click_tun_step_reuses_dns_result_and_skips_nested_duplicate() {
    let risk: Result<Vec<String>, String> = Ok(vec!["risk".into()]);
    let clean: Result<Vec<String>, String> = Ok(Vec::new());
    let mut ledger = OneClickAttemptLedger::new();
    // 合并重启先记过 node_tun 不影响：仍需硬化
    ledger.record("node_tun", true);
    assert_eq!(decide_tun_step(&ledger, true, true, &risk), TunStep::Harden);
    assert_eq!(decide_tun_step(&ledger, true, true, &clean), TunStep::Skip);
    assert_eq!(decide_tun_step(&ledger, false, false, &risk), TunStep::Skip);

    for dns_ok in [true, false] {
        let mut after_dns = ledger.clone();
        after_dns.record("node_dns", dns_ok);
        // DNS 成功后实时审计通常已干净，失败时仍有风险：两种都复用，不二次重载
        assert_eq!(decide_tun_step(&after_dns, true, true, &clean), TunStep::ReuseDns(dns_ok));
        assert_eq!(decide_tun_step(&after_dns, true, true, &risk), TunStep::ReuseDns(dns_ok));
    }

    ledger.mark_tun_hardening_tried();
    assert_eq!(decide_tun_step(&ledger, true, true, &risk), TunStep::Skip);
}

#[test]
fn group_failure_rechecks_and_emits_only_when_still_broken() {
    for (action, status, should_report) in [
        (Err("写盘失败".to_owned()), CheckStatus::Fail, true),
        (Ok(("热重载失败".to_owned(), true)), CheckStatus::Fail, true),
        (Ok(("已提交".to_owned(), false)), CheckStatus::Fail, true),
        (Err("动作失败".to_owned()), CheckStatus::Ok, false),
    ] {
        let (message, manual, action_ok) = group_outcome(action);
        let mut report = crate::state::build_m1_preflight_report();
        let item = report.items.iter_mut().find(|i| i.id == "node_group").unwrap();
        item.status = status;
        let bundle = PreflightBundle {
            report, snapshot: crate::state::build_initial_snapshot(&AppConfig::default()),
            detected_landing_sig: None, detected_org_id: None,
            rule_audit: Default::default(), timings: Default::default(),
        };
        let result = finalize_fix_item("node_group", std::time::Instant::now(),
            message, manual, action_ok, bundle);
        assert_eq!(result.action_ok, Some(!manual));
        let event = crate::fix_telemetry::build_fix_item_failed_event(
            &result, &Default::default(), chrono::Utc::now());
        assert_eq!(event.is_some(), should_report);
    }
}
