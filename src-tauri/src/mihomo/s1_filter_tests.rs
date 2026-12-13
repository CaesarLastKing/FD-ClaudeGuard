use super::*;

#[test]
fn tun01_and_drift01_blocks_custom_ruleset_hijack_public_tun_bypass_and_hk_drift() {
    // 1) 自定义名 RULE-SET（如 CustomDirect / HK_Fast）排在 Claude-Fixed 前必须被 Fail-Closed 拦截
    let rules = vec![
        serde_json::json!({ "type": "RuleSet", "payload": "CustomDirect", "proxy": "DIRECT" }),
        serde_json::json!({ "type": "DomainSuffix", "payload": "claude.ai", "proxy": "Claude-Fixed" }),
    ];
    assert_eq!(
        resolve_first_matching_rule_proxy(&rules, "claude.ai").as_deref(),
        Some("DIRECT"),
        "未知自定义名 RULE-SET 前置必须被视为可截胡 claude.ai"
    );
    // 纯局域网/国内 IP 集前置不误报
    let safe_rules = vec![
        serde_json::json!({ "type": "RuleSet", "payload": "lancidr", "proxy": "DIRECT" }),
        serde_json::json!({ "type": "DomainSuffix", "payload": "claude.ai", "proxy": "Claude-Fixed" }),
    ];
    assert_eq!(
        resolve_first_matching_rule_proxy(&safe_rules, "claude.ai").as_deref(),
        Some("Claude-Fixed")
    );

    // 2) TUN 公网 route-exclude-address 与 strict-route:false 旁路检测
    let bad_tun = serde_json::json!({
        "tun": {
            "enable": true,
            "strict-route": false,
            "route-exclude-address": ["192.168.0.0/16", "104.16.0.0/12"]
        }
    });
    let risks = audit_tun_config_bypass_risks(&bad_tun, false);
    assert_eq!(risks.len(), 2);
    assert!(audit_tun_config_bypass_risks(&bad_tun, true).is_empty());

    let good_tun = serde_json::json!({
        "tun": {
            "enable": true,
            "strict-route": true,
            "route-exclude-address": ["192.168.0.0/16", "10.0.0.0/8", "fc00::/7"]
        }
    });
    assert!(audit_tun_config_bypass_risks(&good_tun, false).is_empty());

    // Zone-A P1-2：宽掩码旁路（10.0.0.0/0, 192.168.0.0/1, fc00::/0, ::1/0）必须全部被拒绝！
    assert!(!is_safe_private_or_reserved_cidr("10.0.0.0/0"));
    assert!(!is_safe_private_or_reserved_cidr("192.168.0.0/1"));
    assert!(!is_safe_private_or_reserved_cidr("fc00::/0"));
    assert!(!is_safe_private_or_reserved_cidr("::1/0"));
    assert!(is_safe_private_or_reserved_cidr("10.0.0.0/8"));
    assert!(is_safe_private_or_reserved_cidr("::1/128"));

    // 3) 禁区漂移绝不可被 is_cross_country_glitch 当作瞬时毛刺吞掉
    let hist = vec![(1_700_000_000, "US:1.2.*.*".to_string())];
    assert!(
        !is_cross_country_glitch("🇺🇸 美国01", "HK", &hist),
        "美国节点后台漂移到香港禁区绝不可当作瞬时毛刺忽略"
    );
    assert!(
        is_cross_country_glitch("🇺🇸 美国01", "SG", &hist),
        "合法异国单次首跳允许作毛刺候选（连续 2 次由上层升级为真漂移）"
    );
}

#[test]
fn fix06_s1_blocked_exclude_filter_blocks_uppercase_by_cu_mo_and_allows_safe_words() {
    let re = blocked_exclude_filter_regex();

    // 正例：大写禁区二字码（BY 白俄罗斯、CU 古巴、MO 澳门）及常见命名变体必须 100% 命中过滤
    for blocked_name in [
        "BY-01",
        "🇧🇾 BY Minsk",
        "[BY] Belarus",
        "CU-Havana-01",
        "[CU] Cuba",
        "MO-01",
        "🇲🇴 MO Macau",
        "HK_MO_BGP",
        "香港 01",
        "Russia-MSK",
    ] {
        assert!(
            re.is_match(blocked_name),
            "禁区节点 `{blocked_name}` 必须被 BLOCKED_EXCLUDE_FILTER 拦截"
        );
    }

    // 反例：英文介词 by、常见英文单词、联通海缆 CU9929/CU4837/CUVIP、美国密苏里州 US-MO / St-Mo 绝不可误伤
    for safe_name in [
        "🇺🇸 Powered by US-01",
        "Standby-Tokyo-02",
        "Bypass-SG-01",
        "🇺🇸 美国 CU9929 精品",
        "🇯🇵 日本 CU4837",
        "🇺🇸 LA CU-9929",
        "🇺🇸 SJC CU_VIP",
        "🇺🇸 US-MO Kansas",
        "🇺🇸 US_MO_01",
        "Cosmo-Seattle-01",
        "Demo-Node-01",
    ] {
        assert!(
            !re.is_match(safe_name),
            "合法节点 `{safe_name}` 绝不可被 BLOCKED_EXCLUDE_FILTER 误拦截"
        );
    }
}

#[tokio::test]
#[ignore = "Gate 2 真机节点纯净度 v3 全量实测与预检双栈预警验收（要求 Claude 0 进程，自动恢复原锁定节点）"]
async fn live_v0437_node_purity_benchmark_and_preflight_dual_stack_warn() {
    assert!(
        crate::process::list_claude_processes_fresh().is_empty(),
        "安全门禁：真机切换节点评测必须在 Claude 0 进程时运行"
    );
    let ep = discover_endpoint()
        .await
        .expect("Clash Verge Mihomo 必须在线");
    let rep0 = build_node_report_with_options(false).await;
    assert!(rep0.connected, "NodeReport 应已连接");
    let group_name = rep0.group_name.clone();
    let orig_node = rep0.current_node.clone();
    let mixed_port = fetch_configs(&ep)
        .await
        .ok()
        .map(|c| c.mixed_port)
        .filter(|&p| p > 0)
        .unwrap_or(7890);

    let pf = crate::preflight::run_all_preflight_checks(
        &crate::config::AppConfig::default(),
        0,
    )
    .await;
    let item_geo = pf.report.items.iter().find(|i| i.id == "node_geo").unwrap();
    let item_opt = pf
        .report
        .items
        .iter()
        .find(|i| i.id == "opt_exit_geo")
        .unwrap();
    println!(
        "[PREFLIGHT-LIVE] orig_node={} | status_label={} | node_drift_warn={}\n  node_geo => {:?}: {}\n  opt_exit_geo => {:?}: {}",
        orig_node,
        pf.snapshot.status_label,
        pf.snapshot.node_drift_warn,
        item_geo.status,
        item_geo.summary,
        item_opt.status,
        item_opt.summary
    );

    let candidate_names: Vec<String> = rep0.nodes.iter().map(|n| n.name.clone()).collect();
    for (idx, name) in candidate_names.iter().enumerate() {
        if !crate::process::list_claude_processes_fresh().is_empty() {
            let _ = select_proxy_in_group(&ep, &group_name, &orig_node).await;
            panic!("检测到中途启动了 Claude，已立即恢复原节点并中止评测");
        }
        if select_proxy_in_group(&ep, &group_name, name).await.is_ok() {
            tokio::time::sleep(Duration::from_millis(300)).await;
            let rec = probe_single_node_deep_via_proxy(name, mixed_port).await;
            println!(
                "  [{}/{}] {} => cc={} ip={} risk={} claude={} multi_pool={}({} ips) v6_split={}({}) rtt={:?}",
                idx + 1,
                candidate_names.len(),
                name,
                rec.country_code,
                rec.masked_ip,
                rec.risk_level,
                rec.claude_status,
                rec.multi_ip_pool,
                rec.multi_ip_sample_count,
                rec.ipv6_leak_risk,
                rec.ipv6_leak_detail,
                rec.claude_delay_ms
            );
        }
    }
    select_proxy_in_group(&ep, &group_name, &orig_node)
        .await
        .expect("必须 100% 恢复用户原锁定节点");

    let final_rep = build_node_report_with_options(false).await;
    assert_eq!(final_rep.current_node, orig_node);
}
