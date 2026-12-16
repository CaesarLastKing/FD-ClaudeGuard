use super::*;

#[test]
fn script_v5_upgrades_to_v6_with_tun_harden_and_custom_neutralize_roundtrips() {
    let full_v7 = render_full_override_script_with_custom_and_geosite(true, &[], &[], false);
    let simulated_v5 = replace_marker_block(
        &full_v7.replace("FD-CLAUDE-GUARD-SCHEMA: v7", "FD-CLAUDE-GUARD-SCHEMA: v5"),
        SCRIPT_TUN_HARDEN_BEGIN,
        SCRIPT_TUN_HARDEN_END,
        "// legacy v5 without tun harden",
    )
    .unwrap()
    .replace(SCRIPT_TUN_HARDEN_BEGIN, "")
    .replace(SCRIPT_TUN_HARDEN_END, "");
    assert!(detect_script_js_drift(Some(&simulated_v5), true).is_some());
    let (upgraded, mode) = merge_clash_override_script(Some(&simulated_v5), true);
    assert_eq!(mode, ScriptMergeMode::FallbackReplaced);
    assert!(upgraded.contains("FD-CLAUDE-GUARD-SCHEMA: v7"));
    assert!(upgraded.contains("isSafePrivateOrReservedCidr"));

    let custom_script = format!("{full_v7}\nconst USER_CUSTOM_CORP_RULE = \"10.88.0.0/16\";\n");
    assert!(is_custom_user_override_script(&custom_script));
    let dir = tempfile::tempdir().unwrap();
    let sp = dir.path().join("Script.js");
    crate::config::atomic_write_text_safe(&sp, &custom_script, "test").unwrap();
    let _ = crate::rollback::safe_rollback_script_js_file(&sp, None).unwrap();
    let neutralized = fs::read_to_string(&sp).unwrap();
    assert!(neutralized.starts_with("// [FD-CLAUDE-GUARD-NEUTRALIZED]"));
    assert!(neutralized.contains("USER_CUSTOM_CORP_RULE"));

    let (remerged, rmode) = merge_clash_override_script(Some(&neutralized), true);
    assert_eq!(rmode, ScriptMergeMode::MarkerUpdated);
    assert!(!remerged.starts_with("// [FD-CLAUDE-GUARD-NEUTRALIZED]"));
    assert!(remerged.contains("USER_CUSTOM_CORP_RULE"));
    assert!(remerged.contains("isSafePrivateOrReservedCidr"));
    assert!(remerged.contains("config[\"proxy-groups\"].unshift(claudeGroup)"));
}

#[test]
fn parse_netsh_teredo_active_ignores_client_header_rows_and_detects_real_active() {
    let disabled_out = "\
Teredo Parameters
---------------------------------------------
Type                    : disabled
Server Name             : win1910.ipv6.microsoft.com.
Client Refresh Interval : 30 seconds
Client Port             : unspecified
State                   : offline
Error                   : none
";
    assert!(!parse_netsh_teredo_active(disabled_out));

    let disabled_weird_state = "\
Type                    : disabled
Client Refresh Interval : 30 seconds
State                   : probe
";
    assert!(!parse_netsh_teredo_active(disabled_weird_state));

    let offline_client = "\
Type                    : natawareclient
Client Refresh Interval : 30 seconds
State                   : offline
";
    assert!(!parse_netsh_teredo_active(offline_client));

    let active_qualified = "\
Type                    : enterpriseclient
Client Refresh Interval : 30 seconds
State                   : qualified
";
    assert!(parse_netsh_teredo_active(active_qualified));

    let zh_disabled = "类型 : 禁用\n状态 : 脱机\n";
    assert!(!parse_netsh_teredo_active(zh_disabled));
    let zh_active = "类型 : 客户端\n状态 : 已限定\n";
    assert!(parse_netsh_teredo_active(zh_active));

    assert_eq!(parse_ps_teredo_active("Disabled", ""), Some(false));
    assert_eq!(parse_ps_teredo_active("Disabled", "offline"), Some(false));
    assert_eq!(parse_ps_teredo_active("Client", "qualified"), Some(true));
    assert_eq!(
        parse_ps_teredo_active("EnterpriseClient", "probe"),
        Some(true)
    );
    assert_eq!(parse_ps_teredo_active("Client", "offline"), Some(false));
    assert_eq!(parse_ps_teredo_active("Default", "dormant"), Some(false));
    assert_eq!(parse_ps_teredo_active("Default", ""), None);
    assert_eq!(parse_ps_teredo_active("", ""), None);
}

#[cfg(windows)]
#[test]
fn parse_netsh_teredo_active_decodes_real_cp936_gbk_bytes_without_fail_open() {
    fn build_gbk_teredo_sample(type_val: &str, state_val: &str) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(b"Teredo ");
        buf.extend_from_slice(&[0xB2, 0xCE, 0xCA, 0xFD]);
        buf.extend_from_slice(b"\r\n---------------------------------------------\r\n");
        buf.extend_from_slice(&[0xC0, 0xE0, 0xD0, 0xCD]);
        buf.extend_from_slice(format!("                    : {type_val}\r\n").as_bytes());
        buf.extend_from_slice(&[
            0xBF, 0xCD, 0xBB, 0xA7, 0xB6, 0xCB, 0xCB, 0xA2, 0xD0, 0xC2, 0xBC, 0xE4, 0xB8, 0xF4,
        ]);
        buf.extend_from_slice(b"          : 30 seconds\r\n");
        buf.extend_from_slice(&[0xD7, 0xB4, 0xCC, 0xAC]);
        buf.extend_from_slice(format!("                    : {state_val}\r\n").as_bytes());
        buf
    }

    let gbk_disabled = build_gbk_teredo_sample("disabled", "offline");
    let decoded_disabled =
        crate::startup_audit::decode_windows_bytes_with_code_page(&gbk_disabled, 936);
    assert!(decoded_disabled.contains("类型"));
    assert!(decoded_disabled.contains("状态"));
    assert!(!parse_netsh_teredo_active(&decoded_disabled));

    let gbk_active = build_gbk_teredo_sample("client", "qualified");
    assert!(
        !parse_netsh_teredo_active(&String::from_utf8_lossy(&gbk_active)),
        "证伪：直接 from_utf8_lossy 解码 GBK 字节必然丢失“类型/状态”键导致漏报"
    );
    let decoded_active =
        crate::startup_audit::decode_windows_bytes_with_code_page(&gbk_active, 936);
    assert!(decoded_active.contains("类型"));
    assert!(decoded_active.contains("状态"));
    assert!(parse_netsh_teredo_active(&decoded_active));

    let gbk_offline = build_gbk_teredo_sample("client", "offline");
    let decoded_offline =
        crate::startup_audit::decode_windows_bytes_with_code_page(&gbk_offline, 936);
    assert!(!parse_netsh_teredo_active(&decoded_offline));

    let oem_cp = unsafe { windows_sys::Win32::Globalization::GetOEMCP() };
    if oem_cp == 936 {
        assert!(!parse_netsh_teredo_active_bytes(&gbk_disabled));
        assert!(parse_netsh_teredo_active_bytes(&gbk_active));
        assert!(!parse_netsh_teredo_active_bytes(&gbk_offline));
    }
}

#[test]
fn post_fix_recheck_failure_message_appends_real_reason_and_ipv6_probe_hint() {
    let base_msg = "已禁用 Windows 物理网卡 ms_tcpip6 绑定与 Teredo/6to4/ISATAP 隧道，并写入 DisabledComponents=0x21。";
    let ipv6_probe_fail = PreflightItem {
        id: "sys_ipv6".into(),
        part: CheckPart::Must,
        cat: "2. Windows 系统环境（改系统）".into(),
        icon: "ipv6".into(),
        mode: "管理员一键 + 实测".into(),
        title: "Windows 网卡 IPv6 禁用".into(),
        status: CheckStatus::Fail,
        summary: "[FD_ERR_4649] 严重：真实外网 IPv6 探针可直连出网，存在真实本地 IP 泄漏风险！".into(),
        evidence: String::new(),
        guide: String::new(),
        fix_label: None,
        is_kill_item: true,
        is_failover: false,
    };
    let out = format_post_fix_recheck_failure_message("sys_ipv6", base_msg, Some(&ipv6_probe_fail));
    assert!(out.contains("但复测仍未通过：[FD_ERR_4649]"));
    assert!(out.contains("ipv6: false"));
    assert!(out.contains("Tailscale"));

    let mut generic_fail = ipv6_probe_fail.clone();
    generic_fail.id = "node_dns".into();
    generic_fail.is_kill_item = false;
    generic_fail.summary = "DNS 仍未落入 Fake-IP 网段".into();
    let out_dns = format_post_fix_recheck_failure_message("node_dns", "已尝试写入 Fake-IP。", Some(&generic_fail));
    assert!(out_dns.contains("但复测仍未通过：DNS 仍未落入 Fake-IP 网段"));
    assert!(!out_dns.contains("Tailscale"));
}

#[test]
fn fix03_preflight_line_scan_eliminates_cross_line_json_false_and_renewal_false_positives() {
    // 合成反例：跨行 permission_error (len=164) + 下一行 len=1300、JSON 布尔假值、正常续期、单独 400 invalid_grant
    let synthetic_benign = concat!(
        "[2026-12-13T04:00:00.000Z] [warn] API 403 permission_error (len=164)\n",
        "[2026-12-13T04:00:01.000Z] [info] asset payload len=1300 ok\n",
        "[2026-12-13T04:00:02.000Z] [info] {\"account_banned\":false,\"verification_required\":false}\n",
        "[2026-12-13T04:00:03.000Z] [info] forced_renewal succeeded\n",
        "[2026-12-13T04:00:04.000Z] [warn] oauth token refresh HTTP 400 invalid_grant\n",
    );
    assert!(
        scan_text_for_ban_contamination(synthetic_benign).is_empty(),
        "跨行 len=164+len=1300、布尔假值、正常续期与单独 400 invalid_grant 必须 0 封号误报"
    );
    assert!(
        scan_text_for_identity_verify_confirmed(synthetic_benign).is_empty(),
        "跨行 len=164+len=1300 与 verification_required:false 必须 0 身份认证误报"
    );

    // 正例：同行真实组织停用、提前吊销续期、130 字节吊销权限与 Persona KYC 实锤必须检出
    let real_ban_and_verify = concat!(
        "[2026-12-13T04:05:00.000Z] [error] 403 This organization has been disabled.\n",
        "[2026-12-13T04:05:01.000Z] [error] forced_renewal: a live token was expired early\n",
        "[2026-12-13T04:05:02.000Z] [error] permission_error (len=130)\n",
        "[2026-12-13T04:05:03.000Z] [warn] kyc_required=true identity check\n",
    );
    let bans = scan_text_for_ban_contamination(real_ban_and_verify);
    assert!(bans.contains(&"organization_disabled"), "实得: {bans:?}");
    assert!(bans.contains(&"forced_token_revocation"), "实得: {bans:?}");
    assert!(bans.contains(&"oauth_403_revoked_permission"), "实得: {bans:?}");
    let ver = scan_text_for_identity_verify_confirmed(real_ban_and_verify);
    assert!(ver.contains(&"persona_kyc_verification"), "实得: {ver:?}");
}

#[test]
fn fix03_single_account_multi_org_warns_and_confirms_ok_while_true_multi_account_fails() {
    let mut audit = crate::watchdog::AccountLogAudit {
        scanned_files: 2,
        unique_account_ids: vec!["acc_same".into()],
        unique_org_ids: vec!["1111aaaa".into(), "2222bbbb".into()],
        ..Default::default()
    };
    let mut local = crate::account_audit::local_scan::LocalAccountAudit::default();
    local.desktop.org_id_prefixes = vec!["1111aaaa".into(), "2222bbbb".into()];
    local.desktop.latest_active_org_prefix = Some("2222bbbb".into());

    // 1. 单一 accountId 关联 2 个组织（如个人空间 + Team 组织），未确认前判 Warn（绝非多账号混登 Fail）
    let (item_warn, multi_warn, latest) =
        evaluate_single_account_lock(&audit, &local, &HashMap::new(), None);
    assert_eq!(item_warn.status, CheckStatus::Warn);
    assert!(!multi_warn);
    assert!(item_warn.summary.contains("同一账号关联 2 个组织"));
    assert_eq!(latest.as_deref(), Some("2222bbbb"));

    // 2. 用户点「确认继续使用当前号」后变为 Ok
    let (item_ok, multi_ok, _) =
        evaluate_single_account_lock(&audit, &local, &HashMap::new(), Some("2222bbbb"));
    assert_eq!(item_ok.status, CheckStatus::Ok);
    assert!(!multi_ok);

    // 3. 若检出 2 个不同 accountId，则严格判为多账号混登 Fail
    audit.unique_account_ids = vec!["acc_one".into(), "acc_two".into()];
    let (item_fail, multi_fail, _) =
        evaluate_single_account_lock(&audit, &local, &HashMap::new(), Some("2222bbbb"));
    assert_eq!(item_fail.status, CheckStatus::Fail);
    assert!(multi_fail);
}

#[test]
fn fix03_evaluate_local_ban_contamination_distinguishes_appeal_vs_clean_and_reports_unreadable() {
    let (item, is_fail) = evaluate_local_ban_contamination_with_io(
        3,
        1,
        &["organization_disabled".to_string()],
        &[],
        false,
        "🇺🇸 US-01",
        Some("🇺🇸 US-01"),
    );
    assert!(is_fail);
    assert_eq!(item.status, CheckStatus::Fail);
    assert!(item.evidence.contains("读取失败 1 份"));
    assert!(item.guide.contains("不会解除云端封禁或组织停用"));
    assert!(item.guide.contains("清理账户记录（备份）"));

    // 0 份可读 + 2 份读取失败 -> 诚实给出 Warn 而非假绿 Ok
    let (warn_item, warn_fail) =
        evaluate_local_ban_contamination_with_io(0, 2, &[], &[], false, "🇺🇸 US-01", None);
    assert!(!warn_fail);
    assert_eq!(warn_item.status, CheckStatus::Warn);
    assert!(warn_item.summary.contains("2 份本地日志读取失败"));
}

#[test]
fn fix06_s1_pure_proxy_providers_zero_compliant_nodes_enforces_fail_closed_reject() {
    // 运行时 Mihomo /proxies 返回的叶子节点全部为禁区节点（含大写 BY / CU / MO / 香港）
    let mut runtime_proxies = HashMap::new();
    runtime_proxies.insert(
        "GLOBAL".to_string(),
        serde_json::json!({ "type": "Selector", "all": ["🇭🇰 香港 01", "BY-Minsk", "CU-Havana", "MO-Macau"] }),
    );
    for leaf in ["🇭🇰 香港 01", "BY-Minsk", "CU-Havana", "MO-Macau"] {
        runtime_proxies.insert(leaf.to_string(), serde_json::json!({ "type": "Shadowsocks" }));
    }
    runtime_proxies.insert("DIRECT".to_string(), serde_json::json!({ "type": "Direct" }));
    runtime_proxies.insert("REJECT".to_string(), serde_json::json!({ "type": "Reject" }));

    assert!(
        crate::mihomo::has_zero_compliant_runtime_leaf_proxies(&runtime_proxies),
        "全禁区运行态叶子节点池必须判定为 0 合规节点"
    );

    // 构造纯 proxy-providers 的订阅 YAML
    let raw_yaml = "\
proxy-providers:
  ProviderA:
    type: http
    url: https://claude.ai/sub
    path: ./providers/a.yaml
proxy-groups:
  - name: Proxy
    type: select
    use:
      - ProviderA
rules:
  - MATCH,Proxy
";
    let mut doc: serde_yaml::Value = serde_yaml::from_str(raw_yaml).unwrap();
    inject_claude_fixed_into_yaml_value_full(&mut doc, true, &[], &[], &[], false).unwrap();
    assert!(enforce_fail_closed_reject_on_claude_fixed(&mut doc));

    let rendered = serde_yaml::to_string(&doc).unwrap();
    let reparsed: serde_yaml::Value = serde_yaml::from_str(&rendered).unwrap();
    let cf_group = reparsed["proxy-groups"]
        .as_sequence()
        .unwrap()
        .iter()
        .find(|g| g["name"].as_str() == Some("Claude-Fixed"))
        .expect("应存在 Claude-Fixed 组");
    assert!(cf_group.get("use").is_none(), "0 合规节点时必须移除 provider use 防空组回退");
    assert_eq!(
        cf_group["proxies"].as_sequence().unwrap(),
        &vec![serde_yaml::Value::String("REJECT".into())],
        "0 合规节点时 Claude-Fixed 必须 Fail-Closed 锁死 REJECT"
    );
}

#[tokio::test]
#[ignore = "真机只读 preflight 分项耗时基准测试（连续 5 轮打印每一项毫秒耗时与中位数）"]
async fn live_preflight_timing_breakdown() {
    let cfg = crate::config::load_config(&crate::config::default_config_path());
    let mut totals = Vec::new();
    for round in 1..=5 {
        let bundle = run_all_preflight_checks(&cfg, 0).await;
        totals.push(bundle.timings.total_ms);
        println!(
            "[ROUND {round}] total={}ms | must={}/{} opt={}/{} | {}",
            bundle.timings.total_ms,
            bundle.snapshot.must_passed,
            bundle.snapshot.must_total,
            bundle.snapshot.opt_passed,
            bundle.snapshot.opt_total,
            serde_json::to_string(&bundle.timings).unwrap()
        );
    }
    totals.sort_unstable();
    let med = totals[totals.len() / 2];
    println!("[SUMMARY] totals={totals:?} median={med}ms");
}
