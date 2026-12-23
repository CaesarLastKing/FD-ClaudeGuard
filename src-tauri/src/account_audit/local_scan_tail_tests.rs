use super::*;
use tempfile::tempdir;

#[test]
fn graceful_degradation_on_missing_and_corrupted_files() {
    let dir = tempdir().unwrap();
    let bad_json = dir.path().join(".claude.json");
    crate::config::atomic_write_text_safe(&bad_json, "{not-valid-json", "test").unwrap();

    let ctx = ProfileContext {
        profile_id: "broken".into(),
        cli_config_dir: Some(dir.path().join("nonexistent-cli")),
        claude_json_path: Some(bad_json),
        desktop_data_dirs: Vec::new(),
        expected_geo: None,
        bound_proxy_port: None,
        scan_system_env: false,
    };

    let report = scan_local_profile(&ctx);
    assert!(report.claude_json.exists);
    assert!(report.claude_json.parse_error.is_some());
    assert!(!report.cross_client_org_mismatch);
    assert_eq!(report.hygiene.privacy_enabled_count, 0);
}

#[test]
fn r2_p0_4_rfc3339_utc_z_portal_timestamp_not_shifted_by_local_tz() {
    let (disp_z, ms_z) = extract_log_line_timestamp(
        "[2026-04-06T14:22:10.123Z] WARN portal.anthropic.com/verify?org=abcd1234",
    )
    .expect("should extract bracketed RFC3339 Z timestamp");
    assert_eq!(disp_z, "2026-04-06 14:22:10");
    let expected_ms = chrono::DateTime::parse_from_rfc3339("2026-04-06T14:22:10.123Z")
        .unwrap()
        .timestamp_millis();
    assert_eq!(
        ms_z,
        Some(expected_ms),
        "UTC Z 时间戳必须严格按 UTC 解析，绝不能被本机 UTC+8 偏移倒退 8 小时"
    );

    let (_, ms_offset) =
        extract_log_line_timestamp("2026-04-06T22:22:10.123+08:00 INFO portal")
            .expect("should extract +08:00 timestamp");
    assert_eq!(ms_offset, Some(expected_ms));

    let (_, ms_z_colon) =
        extract_log_line_timestamp("2026-04-06T14:22:10.123Z: WARN portal.anthropic.com/verify")
            .expect("should extract Z with trailing colon");
    assert_eq!(ms_z_colon, Some(expected_ms));

    let (_, ms_no_colon_tz) =
        extract_log_line_timestamp("2026-04-06T22:22:10.123+0800 WARN portal.anthropic.com/verify")
            .expect("should extract +0800 without colon");
    assert_eq!(ms_no_colon_tz, Some(expected_ms));

    let tmp = tempfile::tempdir().unwrap();
    let logs = tmp.path().join("logs");
    fs::create_dir_all(&logs).unwrap();
    crate::config::atomic_write_text_safe(
        &logs.join("mcp-server-github.log"),
        "2026-04-06T14:22:10.123Z: [error] HTTP 400 invalid_grant oauth token revoked\n",
        "test",
    )
    .unwrap();
    let summary = scan_desktop_logs(&[DesktopDataRoot {
        kind: "Test".into(),
        dir: tmp.path().to_path_buf(),
    }]);
    assert_eq!(summary.account_banned_hits, 0, "MCP 插件日志绝不误杀主号永封");
    assert_eq!(summary.mcp_error_hits, 1);

    crate::config::atomic_write_text_safe(
        &logs.join("main.log"),
        "\
2026-12-07 06:02:56 [warn] [PreviewContext] Load failed, retry {
  serverId: 'preview-local_0af26fca-3c96-4ed8-8b49-ed76c1988df7',
  tabId: 'tab-7',
  errorCode: -101,
  errorDescription: 'ERR_CONNECTION_RESET',
  attempt: 1,
  maxRetries: 5,
  heldRetries: 0
}
2026-12-07 06:03:00 [info] [PreviewContext] Server stopped
  Error: net::ERR_CONNECTION_RESET
2026-12-07 06:03:05 [error] request via http://127.0.0.1:7897 failed: ERR_CONNECTION_RESET
2026-12-07 04:13:47 [info] [remote-tools-device] socket closed: 1006
",
        "test",
    )
    .unwrap();
    let summary2_now_ms = chrono::DateTime::parse_from_rfc3339("2026-12-07T12:00:00Z")
        .unwrap()
        .timestamp_millis();
    let summary2 = scan_desktop_logs_at(
        &[DesktopDataRoot {
            kind: "Test".into(),
            dir: tmp.path().to_path_buf(),
        }],
        summary2_now_ms,
    );
    assert_eq!(
        summary2.disconnect_hits, 3,
        "应保留 1006、127.0.0.1:7897 代理重置与单行 PreviewContext 后的无时间戳 ERR_CONNECTION_RESET 共 3 条"
    );

    crate::config::atomic_write_text_safe(
        &logs.join("main.log"),
        "\
2026-12-07 08:19:28 [info] [remote-tools-device] socket closed: 1006
2026-12-07 08:19:32 [info] [remote-tools-device] authenticated
2026-12-07 08:25:00 [info] [remote-tools-device] socket closed: 1006
2026-12-07 08:25:02 [error] POST /api/event returned 403 credential: cookie withheld (182 chars)
2026-12-07 08:25:05 [info] [remote-tools-device] authenticated
",
        "test",
    )
    .unwrap();
    let summary3_now_ms = chrono::DateTime::parse_from_rfc3339("2026-12-07T12:00:00Z")
        .unwrap()
        .timestamp_millis();
    let summary3 = scan_desktop_logs_at(
        &[DesktopDataRoot {
            kind: "Test".into(),
            dir: tmp.path().to_path_buf(),
        }],
        summary3_now_ms,
    );
    assert_eq!(
        summary3.disconnect_hits, 1,
        "08:19:28 自愈无 403 的 1006 应自动降级，仅保留 08:25:00 伴随 403 的 1 条"
    );
    assert_eq!(summary3.cookie_403_hits, 1);
}
