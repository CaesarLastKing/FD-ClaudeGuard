//! `agy_auth_verify` 单元测试：覆盖 CLI 输出解析、Mihomo `/connections` 归因、合同裁决、30 分钟缓存复用、IP 漂移附注与可执行文件查找。

use std::collections::HashSet;

use super::agy_auth_verify::{
    adjudicate_agy_auth, analyze_mihomo_route_evidence, annotate_record_for_current_ip,
    apply_infer_restriction_to_agy_auth, apply_known_blocked_country_to_agy_auth,
    chain_confirms_expected_node, create_exclusive_verify_temp_dir_in,
    extract_detected_location_code, finalize_agy_auth_base_and_view, find_agy_executable_in,
    format_agy_spawn_error, format_exit_chain, invalidate_infer_verified_in_map,
    is_agy_process_info, is_non_leaf_proxy_type, is_rejected_chain, parse_agy_usage_output,
    parse_mihomo_connections_body, resolve_cached_agy_auth_view,
    route_confirms_strong_infer_verification, run_verify_agy_command,
    should_reuse_cached_agy_auth, validate_preconditions_from_state, AgyAuthRecord, CliVerdict,
    MihomoConnSample, RouteEvidence, AGY_AUTH_CACHE_TTL_SECS,
};
use super::agy_infer_guard::AgyInferRestrictionRecord;

fn sample_conn(
    id: &str,
    host: &str,
    process: &str,
    chains: &[&str],
    start_ms: Option<i64>,
    seen_new: bool,
) -> MihomoConnSample {
    MihomoConnSample {
        id: id.to_string(),
        host: host.to_string(),
        process: process.to_string(),
        process_path: if process.is_empty() {
            String::new()
        } else {
            format!(r"C:\Users\test\AppData\Local\agy\bin\{process}")
        },
        chains: chains.iter().map(|s| s.to_string()).collect(),
        rule: "DOMAIN-SUFFIX".to_string(),
        rule_payload: "googleapis.com".to_string(),
        start_ms,
        seen_new_in_window: seen_new,
    }
}

#[test]
fn parse_cli_usage_success_json() {
    let stdout = r#"{"status":"SUCCESS","command":{"name":"usage","data":{"groups":[{"id":"g1"}]}}}"#;
    let verdict = parse_agy_usage_output(stdout, "", Some(0), false);
    assert!(matches!(verdict, CliVerdict::Authorized { .. }));
}

#[test]
fn parse_cli_usage_success_with_noise_prefix() {
    let stdout = "Loading credentials...\n{\"status\":\"SUCCESS\",\"response\":{\"ok\":true}}\n";
    let verdict = parse_agy_usage_output(stdout, "", Some(0), false);
    assert!(matches!(verdict, CliVerdict::Authorized { .. }));
}

#[test]
fn parse_cli_location_not_eligible_extracts_cn_from_text_and_json() {
    let stderr = "Error: LOCATION_NOT_ELIGIBLE (Detected location: CN). Antigravity is unavailable.";
    let v1 = parse_agy_usage_output("", stderr, Some(1), false);
    assert_eq!(
        v1,
        CliVerdict::LocationRestricted {
            region_code: "CN".to_string(),
            detail: "Google 识别地区为 CN（LOCATION_NOT_ELIGIBLE）".to_string(),
        }
    );

    let json_stdout = r#"{"status":"ERROR","error":"region_not_eligible","region":"hk"}"#;
    let v2 = parse_agy_usage_output(json_stdout, "", Some(1), false);
    match v2 {
        CliVerdict::LocationRestricted { region_code, .. } => assert_eq!(region_code, "HK"),
        other => panic!("expected LocationRestricted, got {other:?}"),
    }

    assert_eq!(extract_detected_location_code("country_code=MO", None), "MO");
}

#[test]
fn parse_cli_unauthenticated_keywords() {
    for text in [
        "Error: not logged in. Please run agy login first.",
        r#"{"status":"ERROR","code":"CREDENTIALS_MISSING"}"#,
        "oauth error: invalid_grant (token expired)",
        "unauthenticated request",
    ] {
        let v = parse_agy_usage_output("", text, Some(1), false);
        assert!(
            matches!(v, CliVerdict::Unauthenticated { .. }),
            "expected Unauthenticated for: {text}, got {v:?}"
        );
    }
}

#[test]
fn parse_cli_timeout_and_generic_error() {
    let t = parse_agy_usage_output("", "", None, true);
    assert!(matches!(t, CliVerdict::Error { .. }));

    let e = parse_agy_usage_output("", "unexpected EOF", Some(2), false);
    match e {
        CliVerdict::Error { detail } => {
            assert!(detail.contains("退出码 2"));
            assert!(detail.contains("unexpected EOF"));
        }
        other => panic!("expected Error, got {other:?}"),
    }
}

#[test]
fn route_evidence_confirms_expected_node_and_formats_chain() {
    assert!(chain_confirms_expected_node(
        &["UnitedStates 04".into(), "Claude-Fixed".into()],
        "UnitedStates 04"
    ));
    assert!(!chain_confirms_expected_node(
        &["DIRECT".into(), "Claude-Fixed".into()],
        "UnitedStates 04"
    ));
    assert!(!chain_confirms_expected_node(
        &["REJECT".into()],
        "UnitedStates 04"
    ));
    assert_eq!(
        format_exit_chain(&["UnitedStates 04".into(), "Claude-Fixed".into()]),
        "Claude-Fixed → UnitedStates 04"
    );

    let samples = vec![
        // 其他浏览器进程访问 googleapis 必须被忽略
        sample_conn(
            "c-chrome",
            "oauth2.googleapis.com",
            "chrome.exe",
            &["DIRECT"],
            Some(100_100),
            true,
        ),
        // agy.exe 访问核心域走目标节点
        sample_conn(
            "c-agy",
            "daily-cloudcode-pa.googleapis.com",
            "agy.exe",
            &["UnitedStates 04", "Claude-Fixed"],
            Some(100_200),
            true,
        ),
    ];
    let ev = analyze_mihomo_route_evidence(&samples, "UnitedStates 04", 100_000);
    assert!(ev.confirmed_expected_node);
    assert_eq!(ev.matched_host, "daily-cloudcode-pa.googleapis.com");
    assert_eq!(ev.exit_chain, "Claude-Fixed → UnitedStates 04");
}

#[test]
fn route_evidence_rejects_direct_or_wrong_node_or_empty() {
    let empty_ev = analyze_mihomo_route_evidence(&[], "UnitedStates 04", 100_000);
    assert!(!empty_ev.confirmed_expected_node);

    // TUN 未上报进程名，但核心域走了 DIRECT → 必须拒判
    let direct_samples = vec![sample_conn(
        "c-direct",
        "cloudcode-pa.googleapis.com",
        "",
        &["DIRECT"],
        Some(100_300),
        true,
    )];
    let direct_ev = analyze_mihomo_route_evidence(&direct_samples, "UnitedStates 04", 100_000);
    assert!(!direct_ev.confirmed_expected_node);
    assert_eq!(direct_ev.exit_chain, "DIRECT");

    // 走了其他节点而非 expected_node → 必须拒判
    let wrong_samples = vec![sample_conn(
        "c-wrong",
        "aicode.googleapis.com",
        "agy.exe",
        &["Japan 01", "Claude-Fixed"],
        Some(100_400),
        true,
    )];
    let wrong_ev = analyze_mihomo_route_evidence(&wrong_samples, "UnitedStates 04", 100_000);
    assert!(!wrong_ev.confirmed_expected_node);
    assert_eq!(wrong_ev.exit_chain, "Claude-Fixed → Japan 01");
}

#[test]
fn parse_mihomo_connections_body_marks_new_connections() {
    let body = r#"{
        "connections": [
            {
                "id": "old-1",
                "start": "2026-12-16T10:00:00Z",
                "chains": ["UnitedStates 04", "Claude-Fixed"],
                "rule": "DOMAIN-SUFFIX",
                "rulePayload": "googleapis.com",
                "metadata": {
                    "host": "daily-cloudcode-pa.googleapis.com",
                    "process": "agy.exe",
                    "processPath": "C:\\agy\\agy.exe"
                }
            },
            {
                "id": "new-2",
                "start": "2026-12-16T11:18:01Z",
                "chains": ["UnitedStates 04", "Claude-Fixed"],
                "rule": "DOMAIN-SUFFIX",
                "rulePayload": "googleapis.com",
                "metadata": {
                    "host": "cloudcode-pa.googleapis.com",
                    "process": ""
                }
            }
        ]
    }"#;
    let mut baseline = HashSet::new();
    baseline.insert("old-1".to_string());
    let parsed = parse_mihomo_connections_body(body, &baseline);
    assert_eq!(parsed.len(), 2);
    assert!(!parsed[0].seen_new_in_window);
    assert!(parsed[1].seen_new_in_window);
    assert_eq!(parsed[1].host, "cloudcode-pa.googleapis.com");
}

#[test]
fn adjudicate_contract_covers_all_verdicts_and_safety_guards() {
    let confirmed_route = RouteEvidence {
        confirmed_expected_node: true,
        matched_host: "daily-cloudcode-pa.googleapis.com".into(),
        exit_chain: "Claude-Fixed → UnitedStates 04".into(),
        rule_summary: "DOMAIN-SUFFIX(googleapis.com)".into(),
        detail: "Mihomo 确认 daily-cloudcode-pa.googleapis.com 经由 Claude-Fixed → UnitedStates 04".into(),
        ..Default::default()
    };
    let unconfirmed_route = RouteEvidence {
        confirmed_expected_node: false,
        matched_host: String::new(),
        exit_chain: "DIRECT".into(),
        rule_summary: String::new(),
        detail: "实际走 DIRECT".into(),
        ..Default::default()
    };

    // 1. Authorized + 确认出口 → verified_ok
    let ok = adjudicate_agy_auth(
        &CliVerdict::Authorized { summary: "SUCCESS".into() },
        &confirmed_route,
        false,
        "UnitedStates 04",
        "38.190.xx.xx",
        1_700_000_000,
    );
    assert_eq!(ok.status, "verified_ok");
    assert_eq!(ok.exit_chain, "Claude-Fixed → UnitedStates 04");
    assert_eq!(ok.exit_ip, "38.190.xx.xx");

    // 2. Authorized + 未确认出口 → exit_unconfirmed（绝不判通过）
    let unconf_ok = adjudicate_agy_auth(
        &CliVerdict::Authorized { summary: "SUCCESS".into() },
        &unconfirmed_route,
        false,
        "UnitedStates 04",
        "38.190.xx.xx",
        1_700_000_000,
    );
    assert_eq!(unconf_ok.status, "exit_unconfirmed");

    // 3. Authorized + 探测期间切节点 → exit_unconfirmed
    let switched_ok = adjudicate_agy_auth(
        &CliVerdict::Authorized { summary: "SUCCESS".into() },
        &confirmed_route,
        true,
        "UnitedStates 04",
        "38.190.xx.xx",
        1_700_000_000,
    );
    assert_eq!(switched_ok.status, "exit_unconfirmed");

    // 4. LocationRestricted + 确认出口 → verified_restricted + region
    let restricted = adjudicate_agy_auth(
        &CliVerdict::LocationRestricted {
            region_code: "CN".into(),
            detail: "Detected location: CN".into(),
        },
        &confirmed_route,
        false,
        "UnitedStates 04",
        "38.190.xx.xx",
        1_700_000_000,
    );
    assert_eq!(restricted.status, "verified_restricted");
    assert_eq!(restricted.region, "CN");

    // 5. LocationRestricted + 未确认出口 → exit_unconfirmed（绝不写入限区）
    let unconf_rest = adjudicate_agy_auth(
        &CliVerdict::LocationRestricted {
            region_code: "CN".into(),
            detail: "Detected location: CN".into(),
        },
        &unconfirmed_route,
        false,
        "UnitedStates 04",
        "38.190.xx.xx",
        1_700_000_000,
    );
    assert_eq!(unconf_rest.status, "exit_unconfirmed");

    // 6. Unauthenticated → unauthenticated
    let unauth = adjudicate_agy_auth(
        &CliVerdict::Unauthenticated { detail: "请运行 agy login".into() },
        &unconfirmed_route,
        false,
        "UnitedStates 04",
        "",
        1_700_000_000,
    );
    assert_eq!(unauth.status, "unauthenticated");

    // 7. Error → error
    let err = adjudicate_agy_auth(
        &CliVerdict::Error { detail: "timeout".into() },
        &unconfirmed_route,
        false,
        "UnitedStates 04",
        "",
        1_700_000_000,
    );
    assert_eq!(err.status, "error");
}

#[test]
fn cache_reuse_and_ip_drift_annotation() {
    let base_rec = AgyAuthRecord {
        status: "verified_ok".into(),
        region: String::new(),
        detail: "通过".into(),
        exit_chain: "Claude-Fixed → UnitedStates 04".into(),
        verified_at_unix: 10_000,
        exit_ip: "38.190.xx.xx".into(),
        infer_verified: false,
    };

    // 30 分钟内 + 同出口 IP + force=false → 命中复用
    assert!(should_reuse_cached_agy_auth(&base_rec, 10_500, "38.190.xx.xx", false));
    // P1-2：当前 IP 为空或缓存记录 IP 为空均禁止复用（防跳过漂移校验）
    assert!(!should_reuse_cached_agy_auth(&base_rec, 10_500, "", false));
    let mut empty_ip_rec = base_rec.clone();
    empty_ip_rec.exit_ip.clear();
    assert!(!should_reuse_cached_agy_auth(&empty_ip_rec, 10_500, "38.190.xx.xx", false));
    assert!(!should_reuse_cached_agy_auth(&empty_ip_rec, 10_500, "", false));
    // force=true → 强制实时验证
    assert!(!should_reuse_cached_agy_auth(&base_rec, 10_500, "38.190.xx.xx", true));
    // 超过 30 分钟 → 过期
    assert!(!should_reuse_cached_agy_auth(
        &base_rec,
        10_000 + AGY_AUTH_CACHE_TTL_SECS,
        "38.190.xx.xx",
        false
    ));
    // 出口 IP 漂移变化 → 过期需重验
    assert!(!should_reuse_cached_agy_auth(&base_rec, 10_500, "140.235.xx.xx", false));

    // 展示时保留记录并附注出口变更提示
    let annotated = annotate_record_for_current_ip(base_rec, "140.235.xx.xx");
    assert_eq!(annotated.status, "verified_ok");
    assert!(annotated.detail.contains("出口 IP 已变更"));
    assert!(annotated.detail.contains("38.190.xx.xx → 140.235.xx.xx"));
}

#[test]
fn find_agy_executable_in_respects_official_dirs_and_rejects_path_fallback() {
    let base = std::env::temp_dir().join(format!("fd-agy-find-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let lad = base.join("local");
    let up = base.join("user");
    let path_bin = base.join("path_bin");
    std::fs::create_dir_all(path_bin.as_path()).unwrap();
    let exe_in_path = path_bin.join("agy.exe");
    std::fs::File::create(&exe_in_path).unwrap();

    // P3：仅存在于 PATH 的伪造 agy.exe 绝不得被选中（防凭据环境劫持）
    let found_path = find_agy_executable_in(Some(&lad), Some(&up), Some(path_bin.as_os_str()));
    assert_eq!(found_path, None, "不得回退到 PATH 里的伪造 agy.exe");

    // 仅官方安装目录 %LOCALAPPDATA%\agy\bin\agy.exe 才会被选中
    let primary_dir = lad.join("agy").join("bin");
    std::fs::create_dir_all(&primary_dir).unwrap();
    let primary_exe = primary_dir.join("agy.exe");
    std::fs::File::create(&primary_exe).unwrap();
    let found_primary = find_agy_executable_in(Some(&lad), Some(&up), Some(path_bin.as_os_str()));
    assert_eq!(found_primary.as_deref(), Some(primary_exe.as_path()));

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn redteam_p0_3_rejects_baseline_revival_and_generic_host_and_filters_noise() {
    // ① 基线旧连接（有 id 且 seen_new_in_window=false）即使 start_ms 在窗口内也绝不复活
    let baseline_old = vec![sample_conn(
        "old-id-1",
        "daily-cloudcode-pa.googleapis.com",
        "agy.exe",
        &["UnitedStates 04", "Claude-Fixed"],
        Some(100_050),
        false,
    )];
    let old_ev = analyze_mihomo_route_evidence(&baseline_old, "UnitedStates 04", 100_000);
    assert!(!old_ev.confirmed_expected_node);

    // 无 id 时仅 start_ms >= window_start_ms 才可入窗，早于窗口的拒绝
    let anon_before = vec![sample_conn(
        "",
        "daily-cloudcode-pa.googleapis.com",
        "agy.exe",
        &["UnitedStates 04", "Claude-Fixed"],
        Some(99_999),
        false,
    )];
    assert!(!analyze_mihomo_route_evidence(&anon_before, "UnitedStates 04", 100_000).confirmed_expected_node);

    // ② 无进程名 + 泛 *.googleapis.com 必须拒绝单独确认出口
    let generic_no_proc = vec![
        sample_conn(
            "c-generic-1",
            "oauth2.googleapis.com",
            "",
            &["UnitedStates 04", "Claude-Fixed"],
            Some(100_100),
            true,
        ),
        sample_conn(
            "c-generic-2",
            "storage.googleapis.com",
            "",
            &["UnitedStates 04", "Claude-Fixed"],
            Some(100_150),
            true,
        ),
    ];
    assert!(!analyze_mihomo_route_evidence(&generic_no_proc, "UnitedStates 04", 100_000).confirmed_expected_node);

    // ③ P2 #5b：已有明确 agy.exe 核心域连接（p==4）时，保留同期 p==2 核心域违规连接作否决检查（走 DIRECT 即拒批）
    let mixed_direct = vec![
        sample_conn(
            "c-noise-no-proc",
            "cloudcode-pa.googleapis.com",
            "",
            &["DIRECT"],
            Some(100_120),
            true,
        ),
        sample_conn(
            "c-agy-real",
            "daily-cloudcode-pa.googleapis.com",
            "agy.exe",
            &["UnitedStates 04", "Claude-Fixed"],
            Some(100_180),
            true,
        ),
    ];
    let mixed_direct_ev = analyze_mihomo_route_evidence(&mixed_direct, "UnitedStates 04", 100_000);
    assert!(!mixed_direct_ev.confirmed_expected_node, "同期无进程元数据核心域走 DIRECT 必须拒批");
    assert!(!mixed_direct_ev.has_exact_agy_process_core_match);
    assert_eq!(mixed_direct_ev.exit_chain, "DIRECT");

    // 同期 p==2 核心域走错节点也必须拒批
    let mixed_wrong = vec![
        sample_conn(
            "c-wrong-no-proc",
            "cloudcode-pa.googleapis.com",
            "",
            &["Japan 01", "Claude-Fixed"],
            Some(100_130),
            true,
        ),
        sample_conn(
            "c-agy-real-2",
            "daily-cloudcode-pa.googleapis.com",
            "agy.exe",
            &["UnitedStates 04", "Claude-Fixed"],
            Some(100_180),
            true,
        ),
    ];
    let mixed_wrong_ev = analyze_mihomo_route_evidence(&mixed_wrong, "UnitedStates 04", 100_000);
    assert!(!mixed_wrong_ev.confirmed_expected_node, "同期无进程元数据核心域走错节点必须拒批");

    // 同期 p==2 核心域同样合规走预期节点时，放行但 p==2 不参与强通过授予计数
    let mixed_ok = vec![
        sample_conn(
            "c-ok-no-proc",
            "cloudcode-pa.googleapis.com",
            "",
            &["UnitedStates 04", "Claude-Fixed"],
            Some(100_120),
            true,
        ),
        sample_conn(
            "c-agy-real-3",
            "daily-cloudcode-pa.googleapis.com",
            "agy.exe",
            &["UnitedStates 04", "Claude-Fixed"],
            Some(100_180),
            true,
        ),
    ];
    let mixed_ok_ev = analyze_mihomo_route_evidence(&mixed_ok, "UnitedStates 04", 100_000);
    assert!(mixed_ok_ev.confirmed_expected_node);
    assert!(mixed_ok_ev.has_exact_agy_process_core_match);
    assert_eq!(mixed_ok_ev.matched_host, "daily-cloudcode-pa.googleapis.com");
    assert_eq!(mixed_ok_ev.matched_conn_count, 1, "p==2 仅作违规否决，不计入 p==4 强通过授予数");
}

#[test]
fn redteam_p1_1_chain_and_nested_group_guards_and_chain_order() {
    // 拒绝 COMPATIBLE
    assert!(!chain_confirms_expected_node(
        &["UnitedStates 04".into(), "COMPATIBLE".into(), "Claude-Fixed".into()],
        "UnitedStates 04"
    ));
    assert!(!chain_confirms_expected_node(
        &["COMPATIBLE".into(), "Claude-Fixed".into()],
        "COMPATIBLE"
    ));
    // 拒绝未经过 Claude-Fixed（如 GLOBAL 或其他策略组）
    assert!(!chain_confirms_expected_node(
        &["UnitedStates 04".into(), "GLOBAL".into()],
        "UnitedStates 04"
    ));
    assert!(!chain_confirms_expected_node(&["UnitedStates 04".into()], "UnitedStates 04"));
    // 拒绝预期节点不是 chains[0] 实际落地首项
    assert!(!chain_confirms_expected_node(
        &["Relay-Exit".into(), "UnitedStates 04".into(), "Claude-Fixed".into()],
        "UnitedStates 04"
    ));
    // 统一按 Mihomo 原始逆序格式化
    assert_eq!(
        format_exit_chain(&["Claude-Fixed".into(), "GLOBAL".into()]),
        "GLOBAL → Claude-Fixed"
    );
    // 嵌套策略组与非代理类型拦截
    for non_leaf in ["Selector", "URLTest", "Fallback", "LoadBalance", "Direct", "Reject", "Compatible", "selector"] {
        assert!(is_non_leaf_proxy_type(non_leaf), "应拦截非落地类型: {non_leaf}");
    }
    for leaf in ["Shadowsocks", "VMess", "Trojan", "Vless", "Hysteria2"] {
        assert!(!is_non_leaf_proxy_type(leaf), "应放行落地代理类型: {leaf}");
    }
}

#[test]
fn redteam_p1_3_sanitizes_google_oauth_tokens_and_minimizes_json_error() {
    let ya29 = "ya29.a0AfH6SMC_1234567890-abcdefGHIJKL";
    let refresh = "1//0gAbCdEfGhIjKlMnOpQrStUvWxYz123456";
    let sanitized = crate::maintenance::sanitize_sensitive_text(&format!("at={ya29} rt={refresh}"));
    assert!(!sanitized.contains("ya29."), "ya29 token 未脱敏: {sanitized}");
    assert!(!sanitized.contains("1//0g"), "1// refresh token 未脱敏: {sanitized}");

    let raw_json = format!(
        r#"{{"status":"ERROR","code":"UPSTREAM_502","message":"failed with {ya29}","rawSecret":"{refresh}","extraDump":"SENSITIVE_PAYLOAD_XYZ"}}"#
    );
    match parse_agy_usage_output(&raw_json, "", Some(1), false) {
        CliVerdict::Error { detail } => {
            assert!(detail.contains("UPSTREAM_502"), "应保留最小 error code: {detail}");
            assert!(!detail.contains("ya29."), "JSON message 内 ya29 必须脱敏: {detail}");
            assert!(!detail.contains("1//0g"), "JSON 其他字段 refresh token 绝不透传: {detail}");
            assert!(!detail.contains("SENSITIVE_PAYLOAD_XYZ"), "整段原始 JSON 绝不透传: {detail}");
        }
        other => panic!("expected Error, got {other:?}"),
    }
}

#[test]
fn redteam_p1_4_and_p2_1_proxy_407_exit_code_natural_restriction_and_cc_regex() {
    // 407 Proxy Authentication Required 绝不误判为 Unauthenticated
    for proxy_err in [
        "HTTP/1.1 407 Proxy Authentication Required",
        "proxy error: 407 unauthenticated upstream proxy",
        "Error: authentication required by corporate gateway",
        "hint: see docs for agy login flags",
    ] {
        let v = parse_agy_usage_output("", proxy_err, Some(1), false);
        assert!(
            matches!(v, CliVerdict::Error { .. }),
            "不应误判为 Unauthenticated: {proxy_err} -> {v:?}"
        );
    }

    // 非 0 退出码绝不误判为 Authorized（即使 stdout 含 SUCCESS JSON）
    let ok_json = r#"{"status":"SUCCESS","command":{"name":"usage","data":{"groups":[{"id":"g1"}]}}}"#;
    let non_zero = parse_agy_usage_output(ok_json, "", Some(1), false);
    assert!(matches!(non_zero, CliVerdict::Error { .. }), "非 0 退出码不应判 Authorized: {non_zero:?}");
    let no_code = parse_agy_usage_output(ok_json, "", None, false);
    assert!(matches!(no_code, CliVerdict::Error { .. }), "无退出码不应判 Authorized: {no_code:?}");

    // 自然语言限区短语命中
    for phrase in [
        "Antigravity is not available in your country",
        "Service is not available in your region right now",
        "Error: region is not supported (Detected location: CN)",
        "Error: unsupported location",
    ] {
        let v = parse_agy_usage_output("", phrase, Some(1), false);
        assert!(
            matches!(v, CliVerdict::LocationRestricted { .. }),
            "自然语言限区短语未命中: {phrase} -> {v:?}"
        );
    }

    // P2-1：小写英文词 "is" / "no" / "in" 绝不误提取为两字国码
    assert_eq!(extract_detected_location_code("region: is not supported", None), "");
    assert_eq!(extract_detected_location_code("region: no data available", None), "");
    assert_eq!(extract_detected_location_code("region: in maintenance", None), "");
    assert_eq!(extract_detected_location_code("region: CN (blocked)", None), "CN");
}

#[test]
fn redteam_p0_2_three_way_probe_lock_mutual_exclusion() {
    // 1. 持有 AGY 锁时，批量深度核验、原地单测与二次 AGY 锁均必须失败
    let agy_guard = super::try_acquire_agy_auth_lock().expect("应能获取 AGY 锁");
    assert!(super::is_agy_auth_verify_running());
    assert!(super::try_acquire_agy_auth_lock().is_none());
    assert!(!super::try_acquire_deep_audit_lock());
    assert!(super::try_acquire_in_place_probe_lock().is_none());
    drop(agy_guard);
    assert!(!super::is_agy_auth_verify_running());

    // 2. 持有批量深度核验锁时，AGY 锁与原地单测锁均必须失败
    assert!(super::try_acquire_deep_audit_lock());
    struct DeepReleaseGuard;
    impl Drop for DeepReleaseGuard {
        fn drop(&mut self) { super::release_deep_audit_lock(); }
    }
    let deep_guard = DeepReleaseGuard;
    assert!(super::try_acquire_agy_auth_lock().is_none());
    assert!(super::try_acquire_in_place_probe_lock().is_none());
    drop(deep_guard);

    // 3. 持有原地单测锁时，AGY 锁与批量深度核验锁均必须失败
    let in_place_guard = super::try_acquire_in_place_probe_lock().expect("应能获取原地单测锁");
    assert!(super::is_in_place_probe_running());
    assert!(super::try_acquire_agy_auth_lock().is_none());
    assert!(!super::try_acquire_deep_audit_lock());
    drop(in_place_guard);
    assert!(!super::is_in_place_probe_running());

    // 4. 全部释放后 AGY 锁可重新正常获取
    let agy_again = super::try_acquire_agy_auth_lock();
    assert!(agy_again.is_some());
    drop(agy_again);
}

#[test]
fn redteam_r2_stale_long_conn_407_boundary_and_reject_drop_guards() {
    // 1. 即使 seen_new_in_window=true（异常漏基线），10 分钟前建立的旧长连接必被 window_start_ms-5000 下限防线拦截
    let window_start = 1_797_400_000_000i64;
    let stale_long_conn = MihomoConnSample {
        id: "stale-antigravity-conn".into(),
        host: "daily-cloudcode-pa.googleapis.com".into(),
        process: "Antigravity.exe".into(),
        process_path: String::new(),
        chains: vec!["UnitedStates 04".into(), "Claude-Fixed".into()],
        rule: "DomainSuffix".into(),
        rule_payload: "googleapis.com".into(),
        start_ms: Some(window_start - 600_000),
        seen_new_in_window: true,
    };
    let ev = analyze_mihomo_route_evidence(&[stale_long_conn], "UnitedStates 04", window_start);
    assert!(!ev.confirmed_expected_node, "10 分钟前的旧长连接绝不可复活确认出口");

    // 2. 真实未登录报错中含无边界数字 407（如 407ms）绝不得误伤为代理 407 错误
    let unauth_with_407ms = parse_agy_usage_output(
        "",
        "Error (407ms): User is not logged in. Please run agy login.",
        Some(1),
        false,
    );
    assert!(
        matches!(unauth_with_407ms, CliVerdict::Unauthenticated { .. }),
        "含 407ms 的未登录报错不得被误判为代理 407: {unauth_with_407ms:?}"
    );

    // 3. RejectDrop 与 Relay 必须被识别为非叶子节点类型
    assert!(is_non_leaf_proxy_type("RejectDrop"));
    assert!(is_non_leaf_proxy_type("REJECT-DROP"));
    assert!(is_non_leaf_proxy_type("Relay"));
}

#[test]
fn p1_1_validate_preconditions_requires_tun_and_leaf_node_in_rule_mode() {
    // TUN 未开启时必须直接拒绝前置校验，绝不允许进入 spawn 暴露真实 IP
    let no_tun = validate_preconditions_from_state("rule", false, "UnitedStates 04", Some("Vless"));
    assert!(no_tun.is_err(), "TUN 未开启必须拒绝前置校验");
    assert!(no_tun.unwrap_err().contains("TUN"), "报错应明确指出未开启 TUN 模式");

    assert!(validate_preconditions_from_state("direct", true, "UnitedStates 04", Some("Vless")).is_err());
    assert!(validate_preconditions_from_state("global", true, "UnitedStates 04", Some("Vless")).is_err());
    assert!(validate_preconditions_from_state("rule", true, "", Some("Vless")).is_err());
    assert!(validate_preconditions_from_state("rule", true, "DIRECT", Some("Direct")).is_err());
    assert!(validate_preconditions_from_state("rule", true, "AutoGroup", Some("Selector")).is_err());
    assert!(validate_preconditions_from_state("rule", true, "UnitedStates 04", Some("Vless")).is_ok());
}

#[test]
fn p1_2_and_p2_route_evidence_telemetry_reject_core_only_and_no_ide_spoof() {
    assert!(is_rejected_chain(&["REJECT".into()]));
    assert!(is_rejected_chain(&["REJECT-DROP".into()]));
    assert!(!is_rejected_chain(&["UnitedStates 04".into(), "Claude-Fixed".into()]));

    // P2-1：仅接受精确可执行文件名 agy / agy.exe，严禁 Antigravity IDE 或相似前缀冒充
    assert!(is_agy_process_info("agy.exe", ""));
    assert!(is_agy_process_info("agy", ""));
    assert!(is_agy_process_info("", r"C:\Users\demo\AppData\Local\agy\bin\agy.exe"));
    assert!(!is_agy_process_info("Antigravity.exe", r"C:\Users\demo\AppData\Local\Programs\Antigravity\Antigravity.exe"));
    assert!(!is_agy_process_info("agy.helper.exe", ""));

    // 1. 核心域正确 + 遥测域（play.googleapis.com / businessaicode.googleapis.com）REJECT → 通过
    let core_ok_plus_telemetry_reject = vec![
        sample_conn("c-tel-1", "play.googleapis.com", "agy.exe", &["REJECT"], Some(100_100), true),
        sample_conn("c-tel-2", "businessaicode.googleapis.com", "agy.exe", &["REJECT-DROP"], Some(100_120), true),
        sample_conn("c-core", "daily-cloudcode-pa.googleapis.com", "agy.exe", &["UnitedStates 04", "Claude-Fixed"], Some(100_150), true),
    ];
    let ev1 = analyze_mihomo_route_evidence(&core_ok_plus_telemetry_reject, "UnitedStates 04", 100_000);
    assert!(ev1.confirmed_expected_node, "遥测 REJECT 不得污染核心域对账: {ev1:?}");
    assert_eq!(ev1.matched_host, "daily-cloudcode-pa.googleapis.com");

    // 2. 仅遥测域 REJECT（无核心域）→ 未确认
    let only_telemetry_reject = vec![
        sample_conn("c-tel-only", "play.googleapis.com", "agy.exe", &["REJECT"], Some(100_110), true),
        sample_conn("c-tel-only2", "businessaicode.googleapis.com", "agy.exe", &["REJECT"], Some(100_130), true),
    ];
    assert!(!analyze_mihomo_route_evidence(&only_telemetry_reject, "UnitedStates 04", 100_000).confirmed_expected_node);

    // 3. 核心域 DIRECT + 遥测域 REJECT → 未确认
    let core_direct_plus_telemetry_reject = vec![
        sample_conn("c-tel-3", "play.googleapis.com", "agy.exe", &["REJECT"], Some(100_100), true),
        sample_conn("c-core-direct", "cloudcode-pa.googleapis.com", "agy.exe", &["DIRECT"], Some(100_150), true),
    ];
    let ev3 = analyze_mihomo_route_evidence(&core_direct_plus_telemetry_reject, "UnitedStates 04", 100_000);
    assert!(!ev3.confirmed_expected_node);
    assert_eq!(ev3.exit_chain, "DIRECT");

    // 4. 仅 oauth2.googleapis.com 走预期节点（无核心域）→ 未确认（禁止仅非核心域出绿）
    let only_oauth2 = vec![
        sample_conn("c-oauth", "oauth2.googleapis.com", "agy.exe", &["UnitedStates 04", "Claude-Fixed"], Some(100_160), true),
    ];
    let ev4 = analyze_mihomo_route_evidence(&only_oauth2, "UnitedStates 04", 100_000);
    assert!(!ev4.confirmed_expected_node, "仅非核心域 oauth2 绝不能单独出绿: {ev4:?}");

    // 5. Antigravity.exe 进程连接核心域 → 不被识别为 agy 进程，无 agy.exe 证据不得通过
    let ide_spoof = vec![MihomoConnSample {
        id: "c-ide-1".into(),
        host: "daily-cloudcode-pa.googleapis.com".into(),
        process: "Antigravity.exe".into(),
        process_path: r"C:\Users\test\AppData\Local\Programs\Antigravity\Antigravity.exe".into(),
        chains: vec!["UnitedStates 04".into(), "Claude-Fixed".into()],
        rule: "DOMAIN-SUFFIX".into(),
        rule_payload: "googleapis.com".into(),
        start_ms: Some(100_180),
        seen_new_in_window: true,
    }];
    assert!(!analyze_mihomo_route_evidence(&ide_spoof, "UnitedStates 04", 100_000).confirmed_expected_node);
}

#[tokio::test]
async fn p2_4_run_verify_agy_command_auto_silent_skips_when_gate_busy() {
    let gate = tokio::sync::Mutex::new(());
    let _held = gate.lock().await;
    let res = run_verify_agy_command(&gate, false, true).await;
    assert_eq!(res.err().as_deref(), Some("preflight_busy_skipped"));
}

#[test]
fn p2_3_config_auto_verify_agy_on_startup_defaults_false_and_patches() {
    let mut cfg = crate::config::AppConfig::default();
    assert!(!cfg.auto_verify_agy_on_startup, "启动自动验 AGY 默认必须关闭");
    cfg.apply_patch(crate::config::AppConfigPatch {
        auto_verify_agy_on_startup: Some(true),
        ..Default::default()
    });
    assert!(cfg.auto_verify_agy_on_startup);
}

#[test]
fn v0521_user_location_not_supported_and_blocked_country_guard() {
    // Google 模型推理/API 标准 400 限区报错必须识别为 LocationRestricted
    let verdict = parse_agy_usage_output(
        "",
        "FAILED_PRECONDITION (code 400): User location is not supported for the API use.",
        Some(1),
        false,
    );
    assert!(
        matches!(verdict, CliVerdict::LocationRestricted { .. }),
        "User location is not supported 必须判为地区受限: {verdict:?}"
    );

    // 已知实测禁区落地国（HK）即使 usage 配额接口误放行也必须收口为 verified_restricted
    let ok_rec = AgyAuthRecord {
        status: "verified_ok".into(),
        region: String::new(),
        detail: "已获取 AGY 配额快照（2 组）".into(),
        exit_chain: "Claude-Fixed → HK-01".into(),
        verified_at_unix: 1_797_800_459,
        exit_ip: "152.175.xx.xx".into(),
        infer_verified: false,
    };
    let hk_guarded = apply_known_blocked_country_to_agy_auth(ok_rec.clone(), "HK");
    assert_eq!(hk_guarded.status, "verified_restricted");
    assert_eq!(hk_guarded.region, "HK");

    let us_kept = apply_known_blocked_country_to_agy_auth(ok_rec, "US");
    assert_eq!(us_kept.status, "verified_ok");
}

#[test]
fn p1_3_infer_restricted_is_view_only_never_pins_session_and_cached_branch_guards_blocked_country() {
    let t_old = 1_790_000_000i64;
    let t_hit = t_old + 3 * 86_400; // 3 天后触发真实 400
    let raw_ok = AgyAuthRecord {
        status: "verified_ok".into(),
        region: String::new(),
        detail: "已获取 AGY 配额快照（3 组）".into(),
        exit_chain: "Claude-Fixed → US-01".into(),
        verified_at_unix: t_old,
        exit_ip: "38.190.xx.xx".into(),
        infer_verified: false,
    };
    let infer_hit = AgyInferRestrictionRecord {
        node_name: "US-01".into(),
        exit_ip: "38.190.xx.xx".into(),
        exit_ip_hash: String::new(),
        reason: "AGY 推理接口返回 400（LOCATION_NOT_ELIGIBLE）".into(),
        last_seen_unix: t_hit,
        hit_count: 2,
    };

    // 1. 拆分基础态与视图态：持久化基础态保持 verified_ok（绝不把 infer_restricted 写进会话态），展示态为 infer_restricted 且更新时间戳
    let (base_rec, view_rec) = finalize_agy_auth_base_and_view(raw_ok.clone(), "US", Some(&infer_hit));
    assert_eq!(base_rec.status, "verified_ok", "基础态绝不可变为 infer_restricted 以防会话永久钉死");
    assert_eq!(base_rec.verified_at_unix, t_old);
    assert_eq!(view_rec.status, "infer_restricted");
    assert_eq!(
        view_rec.verified_at_unix, t_hit,
        "视图态 verified_at_unix 必须刷新为最新 400 命中时间而非 3 天前旧验证时间"
    );

    // 当推理 400 记录过期/清除后，用同一基础态重算视图应立即恢复 verified_ok，不会永久钉死
    let recovered = apply_infer_restriction_to_agy_auth(base_rec, None);
    assert_eq!(recovered.status, "verified_ok");

    // 2. 30 分钟缓存命中分支补齐已知禁区国兜底（HK/CN 缓存即便曾为 verified_ok 也必须收口为 verified_restricted）
    let hk_cached_view = resolve_cached_agy_auth_view(raw_ok.clone(), "HK", None);
    assert_eq!(hk_cached_view.status, "verified_restricted");
    assert_eq!(hk_cached_view.region, "HK");

    // 3. 合规国缓存命中 + 无推理 400 维持 verified_ok；叠加推理 400 时升级 infer_restricted 并刷新命中时间
    let us_cached_ok = resolve_cached_agy_auth_view(raw_ok.clone(), "US", None);
    assert_eq!(us_cached_ok.status, "verified_ok");
    let us_cached_infer = resolve_cached_agy_auth_view(raw_ok, "US", Some(&infer_hit));
    assert_eq!(us_cached_infer.status, "infer_restricted");
    assert_eq!(us_cached_infer.verified_at_unix, t_hit);
}

#[test]
fn p2_2_apply_infer_restriction_syncs_exit_ip_when_hit_reports_newer_ip() {
    let base_rec = AgyAuthRecord {
        status: "verified_ok".into(),
        region: String::new(),
        detail: "已获取 AGY 配额快照".into(),
        exit_chain: "Claude-Fixed → US-01".into(),
        verified_at_unix: 1_790_000_000,
        exit_ip: "10.0.xx.xx".into(),
        infer_verified: false,
    };
    let hit_with_new_ip = AgyInferRestrictionRecord {
        node_name: "US-01".into(),
        exit_ip: "38.190.xx.xx".into(),
        exit_ip_hash: String::new(),
        reason: "AGY 推理接口返回 400（LOCATION_NOT_ELIGIBLE）".into(),
        last_seen_unix: 1_790_000_900,
        hit_count: 1,
    };
    let updated = apply_infer_restriction_to_agy_auth(base_rec.clone(), Some(&hit_with_new_ip));
    assert_eq!(updated.status, "infer_restricted");
    assert_eq!(updated.exit_ip, "38.190.xx.xx", "跨 IP 命中 infer_restricted 时必须同步更新 rec.exit_ip");

    // 命中记录 exit_ip 为空时保留原 rec.exit_ip 不被清空
    let hit_without_ip = AgyInferRestrictionRecord {
        exit_ip: String::new(),
        ..hit_with_new_ip
    };
    let kept = apply_infer_restriction_to_agy_auth(base_rec, Some(&hit_without_ip));
    assert_eq!(kept.status, "infer_restricted");
    assert_eq!(kept.exit_ip, "10.0.xx.xx");
}

#[test]
fn opt_p2_1_and_p2_5_record_compat_and_route_observability() {
    // 1. 旧版 JSON 缺少 inferVerified 字段时必须向下兼容反序列化为 false
    let legacy_json = r#"{"status":"verified_ok","region":"","detail":"ok","exitChain":"Claude-Fixed → US-01","verifiedAtUnix":1700000000,"exitIp":"38.190.xx.xx"}"#;
    let parsed: AgyAuthRecord = serde_json::from_str(legacy_json).expect("旧版 JSON 应兼容反序列化");
    assert_eq!(parsed.status, "verified_ok");
    assert!(!parsed.infer_verified);

    // 2. 出口对账证据携带命中连接数与脱敏 basename（不泄露用户目录路径）
    let samples = vec![
        sample_conn("c1", "daily-cloudcode-pa.googleapis.com", "agy.exe", &["UnitedStates 04", "Claude-Fixed"], Some(100_100), true),
        sample_conn("c2", "cloudcode-pa.googleapis.com", "agy.exe", &["UnitedStates 04", "Claude-Fixed"], Some(100_120), true),
    ];
    let ev = analyze_mihomo_route_evidence(&samples, "UnitedStates 04", 100_000);
    assert!(ev.confirmed_expected_node);
    assert_eq!(ev.matched_conn_count, 2);
    assert_eq!(ev.matched_process_basename, "agy.exe");
    assert!(!ev.matched_process_basename.contains("Users"));
}

#[tokio::test]
#[ignore = "真机端到端验收：调用本机 agy.exe usage --json 并同步对账 Mihomo /connections"]
async fn live_verify_current_node_agy_auth_end_to_end() {
    let res = super::agy_auth_verify::verify_current_node_agy_auth(true).await;
    println!("LIVE AGY AUTH VERIFY RESULT: {res:#?}");
    assert!(res.is_ok(), "真机端到端验证应返回结构化结果: {res:?}");
}

#[test]
fn rt_p1_3_strong_infer_verification_requires_p4_exact_agy_process_evidence() {
    // 1. find-process-mode: off 缺进程元数据（仅命中 p==2）：普通观察保持兼容，但绝不授予强 infer_verified 标记
    let no_proc_samples = vec![sample_conn(
        "c-noprocess-core",
        "daily-cloudcode-pa.googleapis.com",
        "",
        &["UnitedStates 04", "Claude-Fixed"],
        Some(100_120),
        true,
    )];
    let ev_weak = analyze_mihomo_route_evidence(&no_proc_samples, "UnitedStates 04", 100_000);
    assert!(ev_weak.confirmed_expected_node, "普通观察兼容逻辑应保留");
    assert!(!ev_weak.has_exact_agy_process_core_match, "缺进程元数据不得标记命中 p==4");
    assert!(
        !route_confirms_strong_infer_verification(&ev_weak),
        "无 p==4 精确 agy.exe 进程实证时不得授予强推理验真"
    );

    // 2. 存在明确 agy.exe 核心域连接（p==4）：允许授予强推理验真
    let exact_proc_samples = vec![sample_conn(
        "c-agy-core",
        "daily-cloudcode-pa.googleapis.com",
        "agy.exe",
        &["UnitedStates 04", "Claude-Fixed"],
        Some(100_150),
        true,
    )];
    let ev_strong = analyze_mihomo_route_evidence(&exact_proc_samples, "UnitedStates 04", 100_000);
    assert!(ev_strong.confirmed_expected_node);
    assert!(ev_strong.has_exact_agy_process_core_match);
    assert!(route_confirms_strong_infer_verification(&ev_strong));
}

#[test]
fn rt_p1_8_exclusive_temp_dir_and_p2_8_sanitized_spawn_error_basename() {
    let base = std::env::temp_dir();
    let d1 = create_exclusive_verify_temp_dir_in(&base).expect("创建独占沙盒目录 1 应成功");
    let d2 = create_exclusive_verify_temp_dir_in(&base).expect("创建独占沙盒目录 2 应成功");
    assert_ne!(d1, d2, "128-bit 随机目录名不得碰撞");
    let n1 = d1.file_name().and_then(|s| s.to_str()).unwrap_or("");
    assert!(n1.starts_with("fd-agy-verify-"));
    assert_eq!(n1.len(), "fd-agy-verify-".len() + 32);
    let _ = std::fs::remove_dir_all(&d1); // swallow-ok: 测试临时目录清理
    let _ = std::fs::remove_dir_all(&d2); // swallow-ok: 测试临时目录清理

    // P2 #8：cmd.spawn 报错仅保留 basename 并清洗敏感 token，绝不泄露含用户名的完整路径
    let exe_path = std::path::Path::new(r"C:\Users\secret_alice\AppData\Local\agy\bin\agy.exe");
    let msg = format_agy_spawn_error(exe_path, "access denied with ya29.a0AfH6SMC_1234567890-abcdef");
    assert!(msg.contains("agy.exe"), "应保留可执行文件名: {msg}");
    assert!(!msg.contains("secret_alice"), "绝不可泄露含用户名的绝对路径: {msg}");
    assert!(!msg.contains("ya29."), "错误详情中的敏感 token 应被清洗: {msg}");
}

#[test]
fn p2_4a_invalidate_infer_verified_clears_target_node_and_same_ip_siblings() {
    let mut map = std::collections::HashMap::new();
    let mk = |ip: &str, infer_verified: bool| AgyAuthRecord {
        status: "verified_ok".into(),
        region: String::new(),
        detail: "配额 + 最小推理实测通过".into(),
        exit_chain: "Claude-Fixed → Node".into(),
        verified_at_unix: 1_800_000_000,
        exit_ip: ip.into(),
        infer_verified,
    };
    map.insert("US-01".into(), mk("38.190.xx.xx", true));
    map.insert("US-02-Sibling".into(), mk("38.190.xx.xx", true));
    map.insert("JP-01-Other".into(), mk("45.10.xx.xx", true));

    let changed = invalidate_infer_verified_in_map(&mut map, "US-01", Some("38.190.xx.xx"));
    assert_eq!(changed, 2, "目标节点与同 IP 兄弟节点均应失效 infer_verified");
    assert!(!map["US-01"].infer_verified);
    assert!(!map["US-02-Sibling"].infer_verified);
    assert!(map["JP-01-Other"].infer_verified, "不同 IP 的其他节点不应受影响");

    // 视图叠加 infer_restricted 时也必须同步将 infer_verified 置 false
    let hit = AgyInferRestrictionRecord {
        node_name: "JP-01-Other".into(),
        exit_ip: "45.10.xx.xx".into(),
        exit_ip_hash: String::new(),
        reason: "400".into(),
        last_seen_unix: 1_800_000_100,
        hit_count: 1,
    };
    let view = apply_infer_restriction_to_agy_auth(map["JP-01-Other"].clone(), Some(&hit));
    assert_eq!(view.status, "infer_restricted");
    assert!(!view.infer_verified);
}

#[test]
fn r2_p1_5_and_p2_1_json_single_pass_anti_splice_anti_quadratic_and_usage_priority() {
    // 1. 拼接洗白：>= 2 个顶层 JSON 对象（ERROR 后拼接 SUCCESS，含换行/紧邻/夹杂日志）均必须 Fail-Closed
    let splice_cases = [
        "{\"status\":\"ERROR\",\"error\":\"upstream fail\"}\n{\"status\":\"SUCCESS\",\"command\":{\"name\":\"usage\"}}",
        "{\"status\":\"ERROR\",\"error\":\"upstream fail\"}{\"status\":\"SUCCESS\",\"command\":{\"name\":\"usage\"}}",
        "{\"status\":\"ERROR\",\"error\":\"upstream fail\"}\n[info] divider\n{\"status\":\"SUCCESS\",\"command\":{\"name\":\"usage\"}}",
    ];
    for spliced in splice_cases {
        assert_eq!(super::agy_auth_verify::try_parse_json_from_text(spliced), None, "多顶层 JSON 拼接必须 Fail-Closed: {spliced}");
        let v = parse_agy_usage_output(spliced, "", Some(0), false);
        assert!(
            !matches!(v, CliVerdict::Authorized { .. }),
            "拼接洗白绝不可判 Authorized: {spliced} -> {v:?}"
        );
    }

    // 2. 大量 `{` 防 O(N²) 回归：超 16 候选直接有界 Fail-Closed（毫秒级完成）
    let many_open_braces = "{".repeat(100_000);
    assert_eq!(super::agy_auth_verify::try_parse_json_from_text(&many_open_braces), None);
    let many_bad_objs = "{bad}\n".repeat(10_000);
    assert_eq!(super::agy_auth_verify::try_parse_json_from_text(&many_bad_objs), None);
    let hidden_second = format!(
        "{{\"status\":\"ERROR\"}}\n{}{{\"status\":\"SUCCESS\",\"command\":{{\"name\":\"usage\"}}}}",
        "{x}\n".repeat(20)
    );
    assert_eq!(super::agy_auth_verify::try_parse_json_from_text(&hidden_second), None);

    // 3. P2 #1：JSON SUCCESS（无 error 且 exit_code==0）优先返回 Authorized，不被 stderr 文档噪声误判限区
    let ok_json = r#"{"status":"SUCCESS","command":{"name":"usage","data":{"groups":[{"id":"g1"}]}}}"#;
    let noisy_stderr = "docs hint: LOCATION_NOT_ELIGIBLE means user location is not supported";
    assert!(matches!(
        parse_agy_usage_output(ok_json, noisy_stderr, Some(0), false),
        CliVerdict::Authorized { .. }
    ));

    // 4. P2 #1：JSON SUCCESS 但含非空 error 限区字段时绝不判 Authorized
    let ok_with_err = r#"{"status":"SUCCESS","command":{"name":"usage"},"error":"LOCATION_NOT_ELIGIBLE"}"#;
    assert!(matches!(
        parse_agy_usage_output(ok_with_err, "", Some(0), false),
        CliVerdict::LocationRestricted { .. }
    ));

    // 5. P2 #1：JSON 非 SUCCESS 且含非限区 error 字段时，仅基于 error 字段匹配 RESTRICTED_KEYS，不被 stderr 噪声误判限区
    let net_err_json = r#"{"status":"ERROR","error":"tls handshake timeout"}"#;
    assert!(matches!(
        parse_agy_usage_output(net_err_json, noisy_stderr, Some(1), false),
        CliVerdict::Error { .. }
    ));
}
