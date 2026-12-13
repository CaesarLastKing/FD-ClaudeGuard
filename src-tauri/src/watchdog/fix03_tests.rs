use super::*;

#[test]
fn v0435_preview_context_local_reset_ignored_while_real_proxy_disconnect_kept() {
    let sample = "\
2026-12-07 06:02:56 [warn] [PreviewContext] Load failed, retry {
  serverId: 'preview-local_0af26fca-3c96-4ed8-8b49-ed76c1988df7',
  tabId: 'tab-7',
  errorCode: -101,
  errorDescription: 'ERR_CONNECTION_RESET',
  attempt: 1,
  maxRetries: 5,
  heldRetries: 0
}
2026-12-07 06:02:57 [warn] [PreviewContext] Load failed, retry {
  serverId: 'preview-local_0af26fca-3c96-4ed8-8b49-ed76c1988df7',
  tabId: 'tab-7',
  errorCode: -102,
  errorDescription: 'ERR_CONNECTION_REFUSED',
  attempt: 2,
  maxRetries: 5,
  heldRetries: 0
}
2026-12-07 06:03:10 [info] [remote-tools-device] socket closed: 1006
2026-12-07 06:03:12 [warn] net::ERR_CONNECTION_RESET while calling https://api.anthropic.com/v1/messages
";
    let (events, ignored_noise, noise_map, _) =
        scan_log_text_with_context_detailed("main.log", sample, 40);
    let disconnect_evs: Vec<_> = events.iter().filter(|e| e.tag == "网络断连").collect();
    assert_eq!(disconnect_evs.len(), 2);
    assert!(!disconnect_evs.iter().any(|e| e.line == 5));
    assert!(ignored_noise >= 2);
    assert_eq!(
        noise_map.get("本地预览服务连接重置 (PreviewContext)").copied(),
        Some(2)
    );

    let redteam_sample = "\
2026-12-07 06:05:00 [info] [PreviewContext] Server stopped
  Error: net::ERR_CONNECTION_RESET
2026-12-07 06:05:10 [error] Error: connect ECONNREFUSED 127.0.0.1:7897
2026-12-07 06:05:11 [warn] FetchError: read ECONNRESET 127.0.0.1:7890
2026-12-07 06:05:12 [error] request via http://localhost:7897 failed: ERR_CONNECTION_RESET
2026-12-07 06:05:14 [warn] [PreviewContext] Load failed {
  meta: { nested: true },
  serverId: 'preview-local_nested',
  errorDescription: 'ERR_CONNECTION_RESET'
}
";
    let (rt_events, _, rt_noise_map, _) =
        scan_log_text_with_context_detailed("main.log", redteam_sample, 40);
    let rt_disconnects: Vec<_> = rt_events.iter().filter(|e| e.tag == "网络断连").collect();
    assert_eq!(rt_disconnects.len(), 4);
    assert_eq!(
        rt_noise_map.get("本地预览服务连接重置 (PreviewContext)").copied(),
        Some(1)
    );

    let ws_1006_sample = "\
2026-12-07 08:19:28 [info] [remote-tools-device] socket closed: 1006
2026-12-07 08:19:30 [info] [remote-tools-device] socket open
2026-12-07 08:19:32 [info] [remote-tools-device] authenticated
2026-12-07 08:25:00 [info] [remote-tools-device] socket closed: 1006
2026-12-07 08:25:02 [error] POST /api/event returned 403 credential: cookie withheld (182 chars)
2026-12-07 08:25:05 [info] [remote-tools-device] authenticated
2026-12-07 08:26:00 [info] [remote-tools-device] socket closed: 1006
2026-12-07 08:26:02 [warn] navigation to https://claude.ai/ failed with status code 403
2026-12-07 08:26:05 [info] [remote-tools-device] authenticated
2026-12-07 08:28:00 [info] [remote-tools-device] socket closed: 1006
2026-12-07 08:28:03 [warn] [remote-tools-device] unauthenticated
2026-12-07 08:30:00 [info] [remote-tools-device] socket closed: 1006
2026-12-07 08:31:00 [info] [remote-tools-device] authenticated
";
    let (ws_evs, _, ws_noise_map, _) =
        scan_log_text_with_context_detailed("main.log", ws_1006_sample, 40);
    let active_ws_disconnects: Vec<_> = ws_evs
        .iter()
        .filter(|e| e.anomaly && e.tag == "网络断连")
        .collect();
    assert_eq!(active_ws_disconnects.len(), 4);
    assert!(
        ws_evs
            .iter()
            .any(|e| !e.anomaly && e.acked && e.level == "ok" && e.time.contains("08:19:28"))
    );
    assert_eq!(
        ws_noise_map.get("已自动重连恢复的长连接断开 (1006)").copied(),
        Some(1)
    );
}

#[test]
fn fix03_watchdog_bracket_utc_zero_offset_mcp_skip_and_plain_invalid_grant_warn() {
    // 1. 方括号包裹的 [2026-...Z] UTC 时间戳必须保留 Z，绝不可产生 8h 偏移
    let five_min_ago = chrono::Utc::now() - chrono::Duration::minutes(5);
    let bracket_line = format!("[{}] [error] account_banned", five_min_ago.to_rfc3339());
    let extracted = extract_timestamp(&bracket_line).expect("应解析方括号 RFC3339 时间戳");
    assert!(
        extracted.ends_with('Z') || extracted.contains('+'),
        "extract_timestamp 必须保留 UTC 时区后缀 Z: {extracted}"
    );
    let parsed_ms = parse_log_ts_epoch_ms(&extracted).expect("应转换为真实 UTC epoch ms");
    let diff = (chrono::Utc::now().timestamp_millis() - parsed_ms).abs();
    assert!(diff < 420_000, "方括号 UTC 时间戳误差必须小于 7 分钟，实际 diff={diff}ms");

    // 2. MCP 插件日志文件在 scan_log_text_with_context_detailed 中不产出封号告警
    let (mcp_evs, _, _, _) = scan_log_text_with_context_detailed(
        "mcp-server-filesystem.log",
        "[2026-12-13T04:00:00.000Z] [error] account_banned organization_disabled\n",
        10,
    );
    assert!(
        mcp_evs.is_empty(),
        "mcp-server-*.log 中的错误绝不可被当作 Claude 封号事件: {mcp_evs:?}"
    );

    // 3. 单独的 400 invalid_grant（无 revoked/banned/disabled）应归为 warn 登录会话失效，而非 error 封号
    let (ig_evs, _, _, _) = scan_log_text_with_context_detailed(
        "main.log",
        "[2026-12-13T04:01:00.000Z] [warn] token refresh failed: HTTP 400 invalid_grant\n",
        10,
    );
    assert_eq!(ig_evs.len(), 1);
    assert_eq!(ig_evs[0].level, "warn");
    assert!(
        !ig_evs[0].tag.contains("封号"),
        "单独 400 invalid_grant 不得标为封号: {:?}",
        ig_evs[0]
    );

    // 4. JSON 布尔假值 {"account_banned":false} 与正常续期 forced_renewal succeeded 绝不触发异常
    let (benign_evs, _, _, _) = scan_log_text_with_context_detailed(
        "main.log",
        concat!(
            "[2026-12-13T04:02:00.000Z] [info] {\"account_banned\":false,\"verification_required\":false}\n",
            "[2026-12-13T04:02:05.000Z] [info] forced_renewal succeeded\n",
        ),
        10,
    );
    assert!(
        benign_evs.iter().all(|e| !e.anomaly),
        "布尔假值与续期成功绝不可触发异常事件: {benign_evs:?}"
    );
}
