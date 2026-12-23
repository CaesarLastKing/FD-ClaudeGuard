//! C7：`auto_cut_severe_leaks_on` 复用 `close_conn_ids_concurrently`（含单请求超时、并发上限与失败原因码）回归测试。

use super::*;
use crate::mihomo::MihomoEndpoint;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn make_direct_claude_conn(id: &str, host: &str) -> ClaudeConn {
    ClaudeConn {
        id: id.to_string(),
        anomaly: true,
        process: "claude.exe".to_string(),
        host: host.to_string(),
        rule: "MATCH".to_string(),
        chain: "DIRECT".to_string(),
        action: "DIRECT".to_string(),
        time: String::new(),
        started_at_ms: None,
        bytes_label: "0 B".to_string(),
        total_bytes: 0,
        domain_category: "core_api".to_string(),
        domain_kind: "core".to_string(),
        purpose_label: "核心 API".to_string(),
        purpose_detail: String::new(),
        is_unlisted_domain: false,
        client_surface: "desktop".to_string(),
        client_surface_label: "客户端".to_string(),
        ended_at_ms: None,
        acked: false,
        severe_leak: true,
        ai_platform: "claude".to_string(),
    }
}

#[tokio::test]
async fn c7_auto_cut_severe_leaks_reuses_timeout_and_filters_failed_and_hung_conns() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind loopback");
    let addr = listener.local_addr().expect("local_addr");

    let server = tokio::spawn(async move {
        for _ in 0..3 {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                if req.contains("DELETE /connections/conn-ok") {
                    let _ = sock
                        .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await;
                } else if req.contains("DELETE /connections/conn-500") {
                    let _ = sock
                        .write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await;
                } else {
                    // 模拟挂起超过单请求 2s 超时
                    tokio::time::sleep(Duration::from_secs(6)).await;
                }
            });
        }
    });

    let ep = MihomoEndpoint::Http(format!("http://127.0.0.1:{}", addr.port()));
    let conns = vec![
        make_direct_claude_conn("conn-ok", "api.anthropic.com"),
        make_direct_claude_conn("conn-500", "claude.ai"),
        make_direct_claude_conn("conn-hang", "api.claude.ai"),
    ];

    let started = Instant::now();
    let (summaries, cut_ids) = auto_cut_severe_leaks_on(&ep, &conns).await;
    let elapsed = started.elapsed();

    server.abort();

    assert!(
        elapsed < Duration::from_secs(5),
        "挂起请求必须被单请求 2s 硬超时及时截断，实际耗时 {:?}",
        elapsed
    );
    assert_eq!(cut_ids.len(), 1, "仅 204 成功的连接才可计入 cut_ids: {cut_ids:?}");
    assert!(cut_ids.contains("conn-ok"));
    assert!(!cut_ids.contains("conn-500"));
    assert!(!cut_ids.contains("conn-hang"));
    assert_eq!(summaries.len(), 1);
    assert!(summaries[0].contains("api.anthropic.com"));
}
