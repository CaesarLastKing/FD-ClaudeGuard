use super::*;

fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr { IpAddr::V4(Ipv4Addr::new(a, b, c, d)) }
fn probe(host: &'static str, outcome: DnsOutcome, ms: u64) -> DomainProbe { DomainProbe { host, outcome, ms } }

struct FakeClock { now_ms: AtomicU64, sleep_jitter_ms: AtomicU64 }
impl FakeClock {
    fn new() -> Self { Self { now_ms: AtomicU64::new(0), sleep_jitter_ms: AtomicU64::new(0) } }
    fn advance(&self, delta_ms: u64) { self.now_ms.fetch_add(delta_ms, Ordering::SeqCst); }
    fn set_next_sleep_jitter(&self, extra_ms: u64) { self.sleep_jitter_ms.store(extra_ms, Ordering::SeqCst); }
}
impl ProbeClock for FakeClock {
    fn elapsed_ms(&self) -> u64 { self.now_ms.load(Ordering::SeqCst) }
    fn sleep(&self, dur: Duration) -> impl Future<Output = ()> + Send {
        self.advance(dur.as_millis() as u64 + self.sleep_jitter_ms.swap(0, Ordering::SeqCst));
        std::future::ready(())
    }
}

fn all_ok_three(last_octet: u8) -> Vec<DomainProbe> {
    CORE_DOMAINS.iter().enumerate().map(|(i, &h)| probe(h, DnsOutcome::Ok(vec![v4(198, 18, 0, last_octet + i as u8)]), 12)).collect()
}
fn all_timeout_three(ms: u64) -> Vec<DomainProbe> {
    CORE_DOMAINS.iter().map(|&h| probe(h, DnsOutcome::Timeout, ms)).collect()
}
fn block_on<F: Future>(fut: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(fut)
}
async fn observe_single_or_retry(resp: Vec<DomainProbe>) -> Vec<u64> {
    let (clock, mut timeouts) = (FakeClock::new(), Vec::new());
    probe_core_domains_with(&clock, |t| { timeouts.push(t); std::future::ready(resp.clone()) }).await;
    timeouts
}

#[test]
fn classify_ips_covers_all_outcomes() {
    assert!(matches!(classify_ips(&[v4(198, 18, 0, 5)]), DnsOutcome::Ok(_)));
    assert!(matches!(classify_ips(&[v4(198, 19, 255, 1)]), DnsOutcome::Ok(_)));
    assert!(matches!(classify_ips(&[v4(104, 18, 1, 1)]), DnsOutcome::RealIp(_)));
    assert!(matches!(classify_ips(&[v4(198, 20, 0, 1)]), DnsOutcome::RealIp(_)));
    let v6 = IpAddr::V6("2606:4700::1".parse::<Ipv6Addr>().unwrap());
    assert!(matches!(classify_ips(&[v4(198, 18, 0, 5), v6]), DnsOutcome::RealIpv6(_)));
    assert!(matches!(classify_ips(&[v4(198, 18, 0, 5), IpAddr::V6(Ipv6Addr::LOCALHOST)]), DnsOutcome::Ok(_)));
    assert_eq!(classify_ips(&[]), DnsOutcome::Error("empty_answer".into()));
}

#[test]
fn classify_raw_and_win_status_keep_timeout_distinct() {
    assert_eq!(classify_raw(RawLookup::TimedOut), DnsOutcome::Timeout);
    assert_eq!(raw_from_win_status(1460), RawLookup::TimedOut);
    match classify_raw(raw_from_win_status(9003)) {
        DnsOutcome::Error(t) => assert!(t.contains("name_error") && t.contains("9003")),
        other => panic!("unexpected {other:?}"),
    }
    assert!(matches!(classify_raw(RawLookup::Failed("x".into())), DnsOutcome::Error(_)));
}

#[test]
fn merge_prefers_fresh_a_and_gai_v6_and_falls_back() {
    let v6 = IpAddr::V6("2606:4700::1".parse::<Ipv6Addr>().unwrap());
    let (fake, real) = (v4(198, 18, 0, 9), v4(1, 2, 3, 4));
    assert_eq!(merge_fresh_and_gai(RawLookup::Ips(vec![fake]), RawLookup::Ips(vec![real, v6])), RawLookup::Ips(vec![fake, v6]));
    assert_eq!(merge_fresh_and_gai(RawLookup::TimedOut, RawLookup::Ips(vec![fake])), RawLookup::Ips(vec![fake]));
    assert_eq!(merge_fresh_and_gai(RawLookup::Ips(vec![fake]), RawLookup::TimedOut), RawLookup::Ips(vec![fake]));
    assert_eq!(merge_fresh_and_gai(RawLookup::TimedOut, RawLookup::Failed("e".into())), RawLookup::TimedOut);
}

#[test]
fn retry_decision_semantics() {
    assert_eq!(retry_decision(true, 7500, 1000, 8000), RetryDecision::Pass);
    assert_eq!(retry_decision(false, 2000, 1000, 8000), RetryDecision::Retry);
    assert_eq!(retry_decision(false, 6999, 1000, 8000), RetryDecision::Retry);
    assert_eq!(retry_decision(false, 7000, 1000, 8000), RetryDecision::Exhausted);
    assert_eq!(retry_decision(false, u64::MAX, 1000, 8000), RetryDecision::Exhausted);
}

#[test]
fn summary_and_evidence_distinguish_reasons() {
    let probes = vec![
        probe("claude.ai", DnsOutcome::Timeout, 3001),
        probe("api.anthropic.com", DnsOutcome::RealIp(vec![v4(1, 2, 3, 4)]), 20),
        probe("console.anthropic.com", DnsOutcome::Ok(vec![v4(198, 18, 0, 3)]), 15),
    ];
    assert!(!all_passed(&probes));
    let failed = failed_hosts_text(&probes);
    assert!(failed.contains("claude.ai -> 解析超时(3001ms)") && failed.contains("返回真实 IP 1.2.3.4") && !failed.contains("解析失败"));
    let cat = reason_category_text(&probes);
    assert!(cat.contains("超时×1") && cat.contains("返回真实 IP×1"));
    let ev = evidence_lines(&probes);
    assert!(ev.contains("[NOT MATCHED] outcome=timeout ms=3001") && ev.contains("[Fake-IP OK] outcome=ok ms=15"));
    assert_eq!(probes[2].first_fake_v4(), Some(Ipv4Addr::new(198, 18, 0, 3)));
    assert!(!all_passed(&[probe("claude.ai", DnsOutcome::Ok(vec![v4(198, 18, 0, 1)]), 1)]) && !all_passed(&[]));
}

#[test]
fn probe_lines_first_reorders_evidence() {
    let ev = "Mihomo dns.enhanced-mode: fake-ip\nReal DNS Probe (a): x\nReal DNS Probe (b): y\nFake-IP: no";
    let out = probe_lines_first(ev);
    assert!(out.starts_with("Real DNS Probe (a)") && out.ends_with("Fake-IP: no") && out.lines().count() == 4);
}

#[test]
fn yaml_dns_brief_extracts_fields() {
    let doc: serde_yaml::Value = serde_yaml::from_str(
        "dns:\n  enable: true\n  enhanced-mode: fake-ip\n  nameserver: [https://1.1.1.1/dns-query, https://8.8.8.8/dns-query, 223.5.5.5, 119.29.29.29]\n",
    ).unwrap();
    let b = yaml_dns_brief(&doc);
    assert_eq!(b, "yaml dns.enable=true enhanced-mode=fake-ip ipv6=unset nameserver_count=4 types=[doh×2, ipv4×2]");
    assert!(!b.contains("1.1.1.1") && !b.contains("223.5.5.5"));
    let empty = yaml_dns_brief(&serde_yaml::Value::Null);
    assert!(empty.contains("enhanced-mode=unset") && empty.contains("nameserver_count=0 types=[]"));
}

#[test]
fn all_passed_requires_all_three_distinct_core_domains() {
    let ok = all_ok_three(10);
    assert!(all_passed(&ok) && all_passed(&[ok[2].clone(), ok[0].clone(), ok[1].clone()]));
    assert!(!all_passed(&ok[..2]) && !all_passed(&[ok[0].clone(), ok[0].clone(), ok[0].clone()]));
    assert!(!all_passed(&[ok[0].clone(), ok[1].clone(), probe("example.com", DnsOutcome::Ok(vec![v4(198, 18, 0, 9)]), 5)]));
    let v6 = IpAddr::V6("2606:4700::1".parse::<Ipv6Addr>().unwrap());
    for bad in [DnsOutcome::Timeout, DnsOutcome::Error("empty_answer".into()), DnsOutcome::RealIp(vec![v4(104, 18, 1, 1)]), DnsOutcome::RealIpv6(vec![v4(198, 18, 0, 5), v6])] {
        assert!(!all_passed(&[ok[0].clone(), ok[1].clone(), probe(CORE_DOMAINS[2], bad, 20)]));
    }
}

#[test]
fn reason_codes_cover_timeout_system_errors_empty_answer_and_real_ips_with_redaction() {
    let v6 = IpAddr::V6("2606:4700:4700::1111".parse::<Ipv6Addr>().unwrap());
    for (out, code) in [
        (DnsOutcome::Ok(vec![v4(198, 18, 0, 2)]), "ok"), (DnsOutcome::Timeout, "timeout"),
        (classify_ips(&[]), "empty_answer"), (classify_raw(raw_from_win_status(9002)), "server_failure"),
        (classify_raw(raw_from_win_status(9003)), "name_error"), (classify_raw(raw_from_win_status(9005)), "refused"),
        (classify_raw(raw_from_win_status(9501)), "no_records"), (classify_raw(raw_from_win_status(9999)), "dns_error"),
        (DnsOutcome::Error("os_error(11001:Uncategorized) host".into()), "os_error"),
        (DnsOutcome::Error("join_error(cancelled)".into()), "join_error"),
        (DnsOutcome::RealIp(vec![v4(203, 0, 113, 42)]), "real_ip"), (DnsOutcome::RealIpv6(vec![v4(198, 18, 0, 8), v6]), "real_ipv6"),
    ] { assert_eq!(out.reason_code(), code); }
    let (_, report) = block_on(run_in_fix_scope("fix_item", async {
        begin_dns_fix_action();
        mark_dns_action_succeeded();
        let clock = FakeClock::new();
        probe_core_domains_with(&clock, |_| {
            clock.advance(7500);
            std::future::ready(vec![
                probe(CORE_DOMAINS[0], DnsOutcome::Ok(vec![v4(198, 18, 0, 7)]), 10),
                probe(CORE_DOMAINS[1], DnsOutcome::RealIp(vec![v4(203, 0, 113, 42)]), 25),
                probe(CORE_DOMAINS[2], DnsOutcome::RealIpv6(vec![v4(198, 18, 0, 8), v6]), 30),
            ])
        }).await
    }));
    assert_eq!(report.resolution, Some("recheck_failed"));
    let tel = report.telemetry_dns_probe.expect("three distinct core domains must produce telemetry");
    let s = serde_json::to_string(&tel).unwrap();
    assert!(!s.contains("203.0.113.42") && !s.contains("2606:4700") && !s.contains("attemptId") && !s.contains("dnsfix-") && s.contains("198.18.0.7"));
    let arr = tel.as_array().unwrap();
    assert_eq!((&arr[0]["reasonCode"], &arr[1]["reasonCode"], &arr[2]["reasonCode"]), (&json!("ok"), &json!("real_ip"), &json!("real_ipv6")));
}

#[test]
fn ordinary_patrol_interleaved_never_steals_window_or_overwrites_fix_evidence() {
    block_on(async {
        let ((pre_rounds, post_rounds), report) = run_in_fix_scope("one_click_fix_all", async {
            assert_eq!(observe_single_or_retry(all_timeout_three(3000)).await, vec![SINGLE_TIMEOUT_MS]);
            begin_dns_fix_action();
            mark_dns_action_succeeded();
            let patrol_fail = vec![
                probe(CORE_DOMAINS[0], DnsOutcome::RealIp(vec![v4(198, 51, 100, 9)]), 15),
                probe(CORE_DOMAINS[1], DnsOutcome::Timeout, 3000),
                probe(CORE_DOMAINS[2], DnsOutcome::Timeout, 3000),
            ];
            let patrol_before = tokio::spawn(observe_single_or_retry(patrol_fail)).await.unwrap();
            let (cf, mut rf) = (FakeClock::new(), Vec::new());
            probe_core_domains_with(&cf, |t| {
                rf.push(t);
                cf.advance(500);
                std::future::ready(if rf.len() == 1 { all_timeout_three(500) } else { all_ok_three(30) })
            }).await;
            assert_eq!(rf, vec![RETRY_TIMEOUT_MS, RETRY_TIMEOUT_MS]);
            assert_eq!(observe_single_or_retry(all_timeout_three(3000)).await, vec![SINGLE_TIMEOUT_MS]);
            let patrol_after = tokio::spawn(observe_single_or_retry(all_timeout_three(3000))).await.unwrap();
            (patrol_before, patrol_after)
        }).await;
        assert_eq!((pre_rounds, post_rounds), (vec![SINGLE_TIMEOUT_MS], vec![SINGLE_TIMEOUT_MS]));
        assert_eq!((report.resolution, report.recheck_rounds), (Some("recovered"), 2));
        let tel_str = serde_json::to_string(&report.telemetry_dns_probe.unwrap()).unwrap();
        assert!(tel_str.contains("198.18.0.30") && !tel_str.contains("timeout"));
    });
}

#[test]
fn two_independent_sessions_and_nested_scopes_isolate_evidence_and_cancelled_task_leaves_no_stale_window() {
    block_on(async {
        // ① 两个独立并发会话交错执行，证据互不串扰
        let ((_, rep_a), (_, rep_b)) = tokio::join!(
            run_in_fix_scope("fix_item", async {
                mark_dns_action_succeeded();
                tokio::task::yield_now().await;
                let clock = FakeClock::new();
                probe_core_domains_with(&clock, |t| { clock.advance(2000); std::future::ready(all_timeout_three(t)) }).await
            }),
            run_in_fix_scope("one_click_fix_all", async {
                mark_dns_action_succeeded();
                let (clock, mut n) = (FakeClock::new(), 0usize);
                probe_core_domains_with(&clock, |_| {
                    n += 1;
                    clock.advance(400);
                    std::future::ready(if n == 1 { all_timeout_three(400) } else { all_ok_three(50) })
                }).await
            })
        );
        assert_eq!((rep_a.resolution, &rep_a.telemetry_dns_probe.unwrap()[0]["reasonCode"]), (Some("recheck_failed"), &json!("timeout")));
        assert_eq!((rep_b.resolution, rep_b.recheck_rounds, &rep_b.telemetry_dns_probe.unwrap()[0]["reasonCode"]), (Some("recovered"), 2, &json!("ok")));

        // ② 同一任务嵌套子作用域 + 动作失败无有效复测时绝不用上一轮结果或普通巡检兜底
        let (_, outer_failed_rep) = run_in_fix_scope("one_click_fix_all", async {
            record_one_click_attempt("node_tun", true);
            let (_, nested_rep) = run_in_fix_scope("fix_item", async {
                mark_dns_action_succeeded();
                observe_single_or_retry(all_ok_three(60)).await;
            }).await;
            assert_eq!(nested_rep.resolution, Some("recovered"));
            mark_dns_action_succeeded();
            observe_single_or_retry(all_ok_three(70)).await;
            record_one_click_attempt("node_dns", false);
            begin_dns_fix_action();
            mark_dns_action_failed("hot_reload_http_500");
            observe_single_or_retry(all_ok_three(80)).await;
        }).await;
        assert!(outer_failed_rep.dns_action_attempted);
        assert_eq!((outer_failed_rep.dns_action_ok, outer_failed_rep.resolution, outer_failed_rep.telemetry_dns_probe), (Some(false), Some("action_failed"), None));
        assert_eq!((outer_failed_rep.one_click_attempted_ids, outer_failed_rep.one_click_action_ok_ids), (vec!["node_tun".to_string(), "node_dns".to_string()], vec!["node_tun".to_string()]));

        let (_, partial_rep) = run_in_fix_scope("fix_item", async {
            mark_dns_action_succeeded();
            let c = FakeClock::new();
            probe_core_domains_with(&c, |_| { c.advance(7600); std::future::ready(vec![probe(CORE_DOMAINS[0], DnsOutcome::Ok(vec![v4(198, 18, 0, 2)]), 5)]) }).await;
        }).await;
        assert_eq!(partial_rep.telemetry_dns_probe, None);

        // ③ 修复任务在 arm 后取消 / drop，后续普通巡检与新会话绝无残留窗口
        let (armed_tx, armed_rx) = tokio::sync::oneshot::channel();
        let cancelled = tokio::spawn(run_in_fix_scope("fix_item", async move {
            arm_post_fix_window();
            let _ = armed_tx.send(()); // swallow-ok: 测试内同步栅栏通知对端已置位
            std::future::pending::<()>().await;
        }));
        armed_rx.await.unwrap();
        cancelled.abort();
        let _ = cancelled.await; // swallow-ok: 预期 JoinError::Cancelled
        assert_eq!(observe_single_or_retry(all_timeout_three(3000)).await, vec![SINGLE_TIMEOUT_MS]);

        // ④ 8 秒预算严格约束末轮单域超时（含退避唤醒延迟）
        let (_, budget_rep) = run_in_fix_scope("fix_item", async {
            mark_dns_action_succeeded();
            let (clock, mut observed_timeouts) = (FakeClock::new(), Vec::new());
            probe_core_domains_with(&clock, |timeout_ms| {
                observed_timeouts.push(timeout_ms);
                clock.advance(timeout_ms);
                if observed_timeouts.len() == 2 {
                    clock.set_next_sleep_jitter(650);
                }
                std::future::ready(all_timeout_three(timeout_ms))
            }).await;
            assert_eq!(observed_timeouts, vec![2000, 2000, 1350]);
            assert!(clock.elapsed_ms() <= RETRY_BUDGET_MS);
        }).await;
        assert_eq!((budget_rep.resolution, budget_rep.recheck_rounds), (Some("recheck_failed"), 3));
    });
}

#[test]
fn lifecycle_state_machine_keeps_pending_on_stop_or_heartbeat_and_never_overwrites_known_failure() {
    use DnsFixLifecycleEvent::*;
    for (ev, expected) in [
        (&[][..], "not_attempted"),
        (&[Pending], "pending_verification"),
        (&[Pending, Heartbeat], "pending_verification"),
        (&[Pending, ProcessStop], "pending_verification"),
        (&[Pending, ActionFailed, Heartbeat, ProcessStop], "action_failed"),
        (&[ActionFailed, Recovered { all_three_passed: true }], "action_failed"),
        (&[Pending, RecheckFailed, ProcessStop, Heartbeat], "recheck_failed"),
        (&[Pending, Recovered { all_three_passed: false }, ProcessStop], "recheck_failed"),
        (&[Pending, Recovered { all_three_passed: true }, Heartbeat, ProcessStop], "recovered"),
    ] {
        assert_eq!(classify_dns_fix_lifecycle(ev), expected);
    }
}

#[test]
fn yaml_dns_brief_retains_only_types_and_counts_without_leaking_private_doh_paths_or_credentials() {
    let doh_https = format!("{}://dns.corp.example/user-alice/secret-path?token=sk-ant-123&uid=bob", "https");
    let yaml_src = format!(
        "dns:\n  enable: true\n  enhanced-mode: fake-ip\n  ipv6: false\n  nameserver:\n    - \"{doh_https}\"\n    - \"h3://doh.private.internal/custom-uuid-999#PROXY\"\n    - \"tls://user:pass@1.2.3.4:853\"\n    - \"quic://secret-host.example:853\"\n    - \"dhcp://eth0\"\n    - \"system\"\n    - \"203.0.113.53\"\n    - \"[2001:db8::53]:53\"\n"
    );
    let doc: serde_yaml::Value = serde_yaml::from_str(&yaml_src).unwrap();
    let brief = yaml_dns_brief(&doc);
    assert_eq!(brief, "yaml dns.enable=true enhanced-mode=fake-ip ipv6=false nameserver_count=8 types=[doh×2, dot×1, doq×1, dhcp×1, system×1, ipv4×1, ipv6×1]");
    for secret in ["dns.corp.example", "user-alice", "secret-path", "sk-ant-123", "uid=bob", "custom-uuid-999", "user:pass", "1.2.3.4", "secret-host", "eth0", "203.0.113.53", "2001:db8"] {
        assert!(!brief.contains(secret), "leaked sensitive token `{secret}` in `{brief}`");
    }
}

#[test]
fn single_mode_rechecks_once_only_on_partial_fake_ip_transient_jitter() {
    let v6 = IpAddr::V6("2606:4700::1".parse::<Ipv6Addr>().unwrap());
    let partial_real_ip = vec![
        probe(CORE_DOMAINS[0], DnsOutcome::Ok(vec![v4(198, 18, 0, 201)]), 47),
        probe(CORE_DOMAINS[1], DnsOutcome::RealIp(vec![v4(160, 79, 104, 10)]), 57),
        probe(CORE_DOMAINS[2], DnsOutcome::Ok(vec![v4(198, 18, 0, 200)]), 24),
    ];
    let all_real_ip = vec![
        probe(CORE_DOMAINS[0], DnsOutcome::RealIp(vec![v4(160, 79, 104, 10)]), 18),
        probe(CORE_DOMAINS[1], DnsOutcome::RealIp(vec![v4(160, 79, 104, 11)]), 13),
        probe(CORE_DOMAINS[2], DnsOutcome::RealIp(vec![v4(160, 79, 104, 12)]), 8),
    ];
    let partial_ipv6_leak = vec![
        probe(CORE_DOMAINS[0], DnsOutcome::Ok(vec![v4(198, 18, 0, 201)]), 12),
        probe(CORE_DOMAINS[1], DnsOutcome::RealIpv6(vec![v4(198, 18, 0, 202), v6]), 15),
        probe(CORE_DOMAINS[2], DnsOutcome::Ok(vec![v4(198, 18, 0, 200)]), 11),
    ];
    let partial_timeout = vec![
        probe(CORE_DOMAINS[0], DnsOutcome::Ok(vec![v4(198, 18, 0, 201)]), 12),
        probe(CORE_DOMAINS[1], DnsOutcome::Timeout, 3000),
        probe(CORE_DOMAINS[2], DnsOutcome::Ok(vec![v4(198, 18, 0, 200)]), 11),
    ];

    assert!(should_recheck_single_transient_jitter(&partial_real_ip));
    assert!(!should_recheck_single_transient_jitter(&all_real_ip));
    assert!(!should_recheck_single_transient_jitter(&partial_ipv6_leak));
    assert!(!should_recheck_single_transient_jitter(&partial_timeout));
    assert!(!should_recheck_single_transient_jitter(&all_ok_three(10)));

    block_on(async {
        // ① 单域瞬态抖动 → 250ms 后复核一次恢复全绿，且不污染修复遥测作用域
        let (clock_recover, mut seen_timeouts) = (FakeClock::new(), Vec::new());
        let recovered = probe_core_domains_with(&clock_recover, |t| {
            seen_timeouts.push(t);
            std::future::ready(if seen_timeouts.len() == 1 {
                partial_real_ip.clone()
            } else {
                all_ok_three(200)
            })
        })
        .await;
        assert_eq!(seen_timeouts, vec![SINGLE_TIMEOUT_MS, SINGLE_TRANSIENT_RECHECK_TIMEOUT_MS]);
        assert_eq!(clock_recover.elapsed_ms(), SINGLE_TRANSIENT_RECHECK_DELAY_MS);
        assert!(all_passed(&recovered));

        // ② 持续单域泄漏 → 最多只复核 1 次，严格 Fail-Closed 返回失败，绝不放行
        let (clock_persist, mut persist_rounds) = (FakeClock::new(), 0usize);
        let still_failed = probe_core_domains_with(&clock_persist, |_| {
            persist_rounds += 1;
            std::future::ready(partial_real_ip.clone())
        })
        .await;
        assert_eq!(persist_rounds, 2);
        assert!(!all_passed(&still_failed));

        // ③ 三域全返真实 IP（TUN 未生效）或含 RealIpv6 / Timeout → 0 次复核，立即返回首轮失败
        for non_transient in [all_real_ip, partial_ipv6_leak, partial_timeout] {
            assert_eq!(observe_single_or_retry(non_transient).await, vec![SINGLE_TIMEOUT_MS]);
        }
    });
}
