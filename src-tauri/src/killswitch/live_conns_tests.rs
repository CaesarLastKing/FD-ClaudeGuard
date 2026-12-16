use super::*;

fn sample_anom_conn(id: &str) -> ClaudeConn {
    ClaudeConn {
        id: id.to_string(),
        anomaly: true,
        process: "Claude.exe".to_string(),
        host: "claude.ai:443".to_string(),
        rule: "Match".to_string(),
        chain: "DIRECT".to_string(),
        action: "直连泄漏".to_string(),
        time: "12:00:00".to_string(),
        started_at_ms: Some(1_760_000_000_000),
        bytes_label: "460 B".to_string(),
        total_bytes: 460,
        domain_category: "web_chat".to_string(),
        domain_kind: "core".to_string(),
        purpose_label: "主站与会话".to_string(),
        purpose_detail: "主站会话直连".to_string(),
        is_unlisted_domain: false,
        client_surface: "desktop".to_string(),
        client_surface_label: "客户端".to_string(),
        ended_at_ms: None,
        acked: false,
        severe_leak: true,
        ai_platform: "claude".to_string(),
    }
}

#[test]
fn m03_parse_http_response_distinguishes_errors_from_empty_array() {
    let err_io = parse_live_connections_http_response(
        Err("named pipe timeout".into()),
        &[],
        &[],
        true,
    );
    assert!(err_io.is_err());

    let err_status = parse_live_connections_http_response(
        Ok((503, "service unavailable".into())),
        &[],
        &[],
        true,
    );
    assert!(err_status.is_err());

    let err_json = parse_live_connections_http_response(
        Ok((200, "{broken json".into())),
        &[],
        &[],
        true,
    );
    assert!(err_json.is_err());

    // M-03：顶层缺 "connections" 键、顶层非对象、或 connections 非数组且非 null 必须返回 Err，严禁误当空表
    for bad_body in [
        r#"{}"#,
        r#"[]"#,
        r#"{"connections":"invalid"}"#,
        r#"{"connections":123}"#,
        r#"{"connections":true}"#,
        r#"{"connections":{}}"#,
    ] {
        let err_schema = parse_live_connections_http_response(
            Ok((200, bad_body.into())),
            &[],
            &[],
            true,
        );
        assert!(err_schema.is_err(), "非法结构 `{bad_body}` 必须返回 Err 保留上轮基线");
    }

    // Mihomo Go 0 活跃连接序列化 nil slice 返回 {"connections": null}，必须视为合法空表
    let ok_null = parse_live_connections_http_response(
        Ok((200, r#"{"downloadTotal":0,"uploadTotal":0,"connections":null}"#.into())),
        &[],
        &[],
        true,
    )
    .expect("Mihomo 0 连接 connections: null 必须视为合法空表");
    assert!(ok_null.is_empty());

    let ok_empty = parse_live_connections_http_response(
        Ok((200, r#"{"connections":[]}"#.into())),
        &[],
        &[],
        true,
    )
    .expect("合法空连接表必须返回 Ok([])");
    assert!(ok_empty.is_empty());
}

#[test]
fn m03_three_step_sequence_anomaly_then_failure_preserves_count_then_empty_clears() {
    let acked = HashSet::new();

    // Step 1：有 1 条未确认异常
    let (list1, mut snapshot_live_anom) =
        apply_fetched_live_connections(Ok(vec![sample_anom_conn("c-1")]), &acked)
            .expect("第 1 步采集应成功");
    assert_eq!(list1.len(), 1);
    assert_eq!(snapshot_live_anom, 1);

    // Step 2：采集失败 -> 必须返回 Err，调用方保留 snapshot_live_anom = 1 绝不清零
    let res2 = apply_fetched_live_connections(
        Err("未检测到在线的 Clash Verge Mihomo 实例".into()),
        &acked,
    );
    assert!(res2.is_err(), "采集失败必须返回 Err 而非静默转空表");
    if let Ok((_, anom2)) = res2 {
        snapshot_live_anom = anom2;
    }
    assert_eq!(snapshot_live_anom, 1, "采集失败不得清零快照未确认异常数");

    // Step 3：恢复且返回真实空数组 [] -> 清零为 0
    let (list3, anom3) =
        apply_fetched_live_connections(Ok(Vec::new()), &acked).expect("第 3 步真实空表应成功");
    snapshot_live_anom = anom3;
    assert!(list3.is_empty());
    assert_eq!(snapshot_live_anom, 0, "仅真实成功空表才允许清零");
}

#[test]
fn m03_ack_and_close_skip_recompute_on_fetch_failure_without_losing_acked_ids() {
    let mut acked = HashSet::new();
    for i in 0..2005 {
        acked.insert(format!("old-{i}"));
    }

    // ack_flow_anomalies 遇到采集失败：新 ID 必须登记成功，跳过重算（返回 None），且不得误用空集清空 >2000 的 acked 集合
    let recomputed = register_acked_flow_ids_and_recompute(
        &mut acked,
        vec!["c-target".into()],
        Err("pipe disconnected".into()),
    );
    assert!(recomputed.is_none());
    assert!(acked.contains("c-target"));
    assert!(acked.len() > 2000, "采集失败时不得按空表清空历史已确认 ID");

    // close_connection 掐断后复查失败：返回 None 跳过重算
    assert_eq!(
        recompute_after_close_connection(&acked, Err("http 502".into())),
        None
    );

    // 复查成功且无新未确认异常：返回 Some(0)
    assert_eq!(
        recompute_after_close_connection(&acked, Ok(vec![sample_anom_conn("c-target")])),
        Some(0)
    );

    // M-03：HTTP 200 `{}` 或 `{"connections":"invalid"}` 经前后台与 ack/close 复查链路时绝不误清零上轮告警计数；
    // 而 Mihomo 合法 0 连接 `{"connections":null}` 与 `{"connections":[]}` 可正确清零
    let (mut live_conns_cache, mut snapshot_live_anom) =
        apply_fetched_live_connections(Ok(vec![sample_anom_conn("c-keep")]), &HashSet::new())
            .expect("初始有 1 条异常");
    assert_eq!(snapshot_live_anom, 1);

    for bad_body in [r#"{}"#, r#"{"connections":"invalid"}"#] {
        let fetched = parse_live_connections_http_response(Ok((200, bad_body.into())), &[], &[], true);
        if let Ok((next_conns, next_anom)) = apply_fetched_live_connections(fetched.clone(), &acked) {
            live_conns_cache = next_conns;
            snapshot_live_anom = next_anom;
        }
        assert_eq!(live_conns_cache.len(), 1, "`{bad_body}` 不得覆盖上轮连接缓存");
        assert_eq!(snapshot_live_anom, 1, "`{bad_body}` 不得清零上轮异常角标");
        assert_eq!(register_acked_flow_ids_and_recompute(&mut acked, vec!["c-x".into()], fetched.clone()), None);
        assert_eq!(recompute_after_close_connection(&acked, fetched), None);
    }

    for empty_body in [r#"{"connections":null}"#, r#"{"connections":[]}"#] {
        let fetched = parse_live_connections_http_response(Ok((200, empty_body.into())), &[], &[], true);
        let (next_conns, next_anom) = apply_fetched_live_connections(fetched, &acked).expect("合法空表应通过");
        assert!(next_conns.is_empty());
        assert_eq!(next_anom, 0, "合法空表 `{empty_body}` 应清零异常角标");
    }
}

#[test]
fn lazy_host_scan_skips_browser_only_and_hosts_breakdown_prevents_orca_cross_label() {
    let empty_ports = std::collections::HashMap::new();
    let browser_only: serde_json::Value = serde_json::json!({
        "connections": [
            {
                "id": "b1",
                "metadata": {
                    "network": "tcp",
                    "host": "claude.ai",
                    "destinationPort": "443",
                    "process": "chrome.exe",
                    "processPath": "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe"
                },
                "chains": ["US-01", "Claude-Fixed"],
                "rule": "DomainSuffix",
                "upload": 100,
                "download": 200,
                "start": "2026-12-14T10:00:00Z"
            }
        ]
    });
    assert!(
        !super::super::conn_parse::mihomo_connections_value_need_claude_host_scan(
            &browser_only,
            &empty_ports,
            &empty_ports
        ),
        "纯浏览器连接场景不应触发 Win32 宿主进程扫描"
    );

    let claude_conns_val: serde_json::Value = serde_json::json!({
        "connections": [
            {
                "id": "cli1",
                "metadata": {
                    "network": "tcp",
                    "host": "api.anthropic.com",
                    "destinationPort": "443",
                    "process": "claude.exe",
                    "processPath": "C:\\Users\\demo\\.local\\bin\\claude.exe"
                },
                "chains": ["US-01", "Claude-Fixed"],
                "rule": "DomainSuffix",
                "upload": 100,
                "download": 200,
                "start": "2026-12-14T10:00:00Z"
            },
            {
                "id": "empty1",
                "metadata": {
                    "network": "tcp",
                    "host": "api.anthropic.com",
                    "destinationPort": "443",
                    "process": "claude.exe",
                    "processPath": ""
                },
                "chains": ["US-01", "Claude-Fixed"],
                "rule": "DomainSuffix",
                "upload": 100,
                "download": 200,
                "start": "2026-12-14T10:00:00Z"
            }
        ]
    });
    assert!(
        super::super::conn_parse::mihomo_connections_value_need_claude_host_scan(
            &claude_conns_val,
            &empty_ports,
            &empty_ports
        ),
        "含 claude.exe 连接时应按需触发宿主进程拆解"
    );

    // 多端并发：Orca CLI + 独立 CLI + 桌面端同时运行时，绝不误把独立 CLI 或空路径连接强标为 Orca CLI
    let mixed_hosts = crate::process::ClaudeProcHostBreakdown {
        total: 3,
        orca_cli: 1,
        desktop: 1,
        standalone_cli: 1,
    };
    let parsed_mixed = super::super::conn_parse::parse_claude_connections_value_with_hosts(
        &claude_conns_val,
        &empty_ports,
        &empty_ports,
        &[],
        &[],
        false,
        mixed_hosts,
    );
    assert_eq!(parsed_mixed.len(), 2);
    let cli_conn = parsed_mixed.iter().find(|c| c.id == "cli1").unwrap();
    let empty_conn = parsed_mixed.iter().find(|c| c.id == "empty1").unwrap();
    assert_eq!(cli_conn.client_surface, "cli");
    assert_eq!(empty_conn.client_surface, "desktop");

    // 仅 Orca CLI 运行时，正确标注为 Orca CLI
    let only_orca = crate::process::ClaudeProcHostBreakdown {
        total: 1,
        orca_cli: 1,
        desktop: 0,
        standalone_cli: 0,
    };
    let parsed_orca = super::super::conn_parse::parse_claude_connections_value_with_hosts(
        &claude_conns_val,
        &empty_ports,
        &empty_ports,
        &[],
        &[],
        false,
        only_orca,
    );
    assert!(parsed_orca
        .iter()
        .all(|c| c.client_surface == "orca" && c.client_surface_label == "Orca CLI"));
}
