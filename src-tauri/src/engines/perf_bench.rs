use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::windows::named_pipe::ClientOptions;

/// 仅用于模拟改动前：每次重新打开命名管道 + Connection: close + 无哈希缓存反序列化
async fn legacy_pipe_get(pipe_path: &str, path: &str) -> Result<String, String> {
    let mut client = ClientOptions::new()
        .open(pipe_path)
        .map_err(|e| format!("open pipe failed: {e}"))?;
    let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    client
        .write_all(req.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    client.flush().await.map_err(|e| e.to_string())?;
    let mut raw = Vec::new();
    client
        .read_to_end(&mut raw)
        .await
        .map_err(|e| e.to_string())?;
    let (_, body) = crate::mihomo::parse_http_response(&raw)?;
    Ok(body)
}

async fn run_legacy_tick(pipe_path: &str, run_slow: bool) {
    if let Ok(cfg_body) = legacy_pipe_get(pipe_path, "/configs").await {
        let _: Result<serde_json::Value, _> = serde_json::from_str(&cfg_body);
    }
    if let Ok(grp_body) = legacy_pipe_get(pipe_path, "/proxies/Claude-Fixed").await {
        let _: Result<serde_json::Value, _> = serde_json::from_str(&grp_body);
    }
    if run_slow {
        let _ = tokio::task::spawn_blocking(crate::watchdog::claude_logs_fingerprint).await;
        let _ = tokio::task::spawn_blocking(|| crate::process::list_claude_processes_fresh().len())
            .await;
        if let Ok(conn_body) = legacy_pipe_get(pipe_path, "/connections").await {
            let _ = tokio::task::spawn_blocking(move || {
                let need = crate::killswitch::mihomo_connections_need_local_port_lookup(&conn_body);
                let empty = std::collections::HashMap::new();
                let _ = (
                    need,
                    crate::killswitch::parse_claude_connections_with_options(
                        &conn_body,
                        &empty,
                        &empty,
                        &[],
                        &[],
                        true,
                    ),
                );
            })
            .await;
        }
    }
}

#[tokio::test]
#[ignore = "真机 Get-Process 稳态对比基准：按 FD_BENCH_MODE=before|after 真实运行 300ms 管道 + 500ms 进程 + 1s 连接 + 日志监听，供外部 Get-Process 采样"]
async fn live_perf02_steady_radar_get_process_benchmark() {
    let mode = std::env::var("FD_BENCH_MODE").unwrap_or_else(|_| "after".to_string());
    let duration_secs: u64 = std::env::var("FD_BENCH_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(25);
    let ep = crate::mihomo::discover_endpoint()
        .await
        .expect("本机 Clash Verge / Mihomo 控制口应在线");
    let pipe_path = match &ep {
        crate::mihomo::MihomoEndpoint::NamedPipe(p) => p.clone(),
        _ => panic!("真机基准需要 Mihomo 命名管道模式，当前: {:?}", ep),
    };
    let init_claude = crate::process::list_claude_processes_fresh().len();
    println!(
        "[PERF02-READY] pid={} mode={} claude_procs={} duration_secs={} pipe_kind=named_pipe",
        std::process::id(),
        mode,
        init_claude,
        duration_secs
    );

    let stop_flag = Arc::new(AtomicBool::new(false));
    let deadline = Instant::now() + Duration::from_secs(duration_secs);

    let proc_count = Arc::new(AtomicU32::new(init_claude as u32));
    let stop_proc = stop_flag.clone();
    let proc_count_writer = proc_count.clone();
    let mode_proc = mode.clone();
    let proc_handle = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_millis(500));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        while !stop_proc.load(Ordering::Relaxed) {
            ticker.tick().await;
            let is_before = mode_proc == "before";
            let cnt = tokio::task::spawn_blocking(move || {
                if is_before {
                    crate::process::list_claude_processes_fresh().len() as u32
                } else {
                    crate::process::list_claude_processes().len() as u32
                }
            })
            .await
            .unwrap_or(0);
            proc_count_writer.store(cnt, Ordering::Relaxed);
        }
    });

    let (_log_tx, mut log_rx) = tokio::sync::mpsc::unbounded_channel::<(u64, u64)>();
    if mode == "after" {
        let init_fp = tokio::task::spawn_blocking(crate::watchdog::claude_logs_fingerprint)
            .await
            .unwrap_or((0, 0));
        crate::engines::log_watch::spawn_claude_log_fs_watcher(_log_tx, init_fp);
    }

    let mut last_slow = Instant::now() - Duration::from_secs(2);
    let mut ticks = 0u64;
    while Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(300)).await;
        ticks += 1;
        let run_slow = last_slow.elapsed() >= Duration::from_millis(950);
        if run_slow {
            last_slow = Instant::now();
        }

        if mode == "before" {
            run_legacy_tick(&pipe_path, run_slow).await;
        } else {
            let _ = crate::mihomo::fetch_configs(&ep).await;
            let _ = crate::mihomo::fetch_proxy_group_now(&ep, "Claude-Fixed").await;
            while log_rx.try_recv().is_ok() {}
            if run_slow {
                let _procs_now = proc_count.load(Ordering::Relaxed);
                let _ = crate::killswitch::get_live_claude_connections_on(&ep).await;
            }
        }
    }

    stop_flag.store(true, Ordering::Relaxed);
    let _ = proc_handle.await;
    let (pipe_opens, pipe_reuses) = crate::mihomo::named_pipe_pool_stats();
    println!(
        "[PERF02-DONE] mode={mode} ticks={ticks} pipe_opens={pipe_opens} pipe_reuses={pipe_reuses}"
    );
}
