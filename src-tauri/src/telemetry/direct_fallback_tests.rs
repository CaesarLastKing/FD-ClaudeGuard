use super::*;
use crate::mihomo::endpoint_probe::{
    aggregate_controller_discovery, classify_pipe_open_error, collect_mihomo_pipes_from_results,
    discover_http_candidates_with_timeout, pipe_probe_result_to_outcome,
    probe_http_controller_candidate, CandidateProbeOutcome, EndpointDiscoveryResult,
};
use crate::mihomo::pipe_client::{
    classify_pipe_open_io_error, fetch_version_over_stream_structured, PipeProbeError,
};
use crate::mihomo::MihomoEndpoint;
use crate::snapshot_store::SnapshotStore;
use std::sync::atomic::AtomicUsize;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[test]
fn clash_online_forbids_direct_fallback_offline_allows() {
    assert!(!allow_direct_fallback(true));
    assert!(allow_direct_fallback(false));
}

#[test]
fn build_proxied_client_returns_none_when_offline_or_zero_port() {
    assert!(build_proxied_http_client(false, 7897, Duration::from_secs(2)).is_none());
    assert!(build_proxied_http_client(true, 0, Duration::from_secs(2)).is_none());
    assert!(build_proxied_http_client(true, 7897, Duration::from_secs(2)).is_some());
}

#[test]
fn wake_preblock_exit_normal_recovery_skips_l2_telemetry() {
    assert!(!should_report_wake_preblock_exit_telemetry(true, true, false));
}

#[test]
fn wake_preblock_exit_abnormal_or_killswitch_reports_l2_telemetry() {
    assert!(should_report_wake_preblock_exit_telemetry(true, true, true));
    assert!(should_report_wake_preblock_exit_telemetry(false, true, false));
    assert!(should_report_wake_preblock_exit_telemetry(true, false, false));
    assert!(should_report_wake_preblock_exit_telemetry(false, false, false));
    assert!(should_report_wake_preblock_exit_telemetry(false, false, true));
}

#[test]
fn parse_cloud_ok_value_requires_explicit_boolean_true() {
    assert!(parse_cloud_ok_value(&serde_json::json!({"ok": true, "accepted": 1})));
    assert!(!parse_cloud_ok_value(&serde_json::json!({"ok": false})));
    assert!(!parse_cloud_ok_value(&serde_json::json!({"ok": "true"})));
    assert!(!parse_cloud_ok_value(&serde_json::json!({"ok": 1})));
    assert!(!parse_cloud_ok_value(&serde_json::json!({})));
    assert!(!parse_cloud_ok_value(&serde_json::Value::Null));
}

#[test]
fn guard_resets_flag_on_drop_and_blocks_second_acquire() {
    static FLAG: AtomicBool = AtomicBool::new(false);
    let g = InFlightGuard::try_acquire(&FLAG).expect("首次抢占");
    assert!(FLAG.load(Ordering::Acquire));
    assert!(InFlightGuard::try_acquire(&FLAG).is_none());
    drop(g);
    assert!(!FLAG.load(Ordering::Acquire));
    assert!(InFlightGuard::try_acquire(&FLAG).is_some());
}

#[test]
fn guard_resets_flag_on_panic_unwind() {
    static FLAG: AtomicBool = AtomicBool::new(false);
    let r = std::panic::catch_unwind(|| {
        let _g = InFlightGuard::try_acquire(&FLAG).unwrap();
        panic!("boom");
    });
    assert!(r.is_err());
    assert!(!FLAG.load(Ordering::Acquire));
}

#[test]
fn classify_and_resolve_effective_proxy_route_state_fail_closed_matrix() {
    // 完整 3 × 3 × {7897, 0} 矩阵：仅 (Present, Open, >0) -> Online，仅 (ConfirmedAbsent, Refused, >0) -> ConfirmedOffline
    let controllers = [
        ControllerProbe::Present,
        ControllerProbe::ConfirmedAbsent,
        ControllerProbe::Indeterminate,
    ];
    let ports = [
        LocalPortProbe::Open,
        LocalPortProbe::Refused,
        LocalPortProbe::Indeterminate,
    ];
    for ctrl in controllers {
        for pp in ports {
            assert_eq!(
                classify_proxy_probe_route_state(ctrl, pp, 0),
                ProxyRouteState::Unknown,
                "零端口必须一律 Unknown: ctrl={ctrl:?}, port={pp:?}"
            );
            let expected = match (ctrl, pp) {
                (ControllerProbe::Present, LocalPortProbe::Open) => ProxyRouteState::Online(7897),
                (ControllerProbe::ConfirmedAbsent, LocalPortProbe::Refused) => {
                    ProxyRouteState::ConfirmedOffline
                }
                _ => ProxyRouteState::Unknown,
            };
            assert_eq!(
                classify_proxy_probe_route_state(ctrl, pp, 7897),
                expected,
                "ctrl={ctrl:?}, port={pp:?}"
            );
        }
    }

    let now_ms: u64 = 1_765_700_000_000;
    assert_eq!(
        resolve_effective_proxy_route_state(ProxyRouteState::Online(7897), 0, now_ms),
        ProxyRouteState::Online(7897)
    );
    assert_eq!(
        resolve_effective_proxy_route_state(ProxyRouteState::Online(0), now_ms, now_ms),
        ProxyRouteState::Unknown
    );
    assert_eq!(
        resolve_effective_proxy_route_state(ProxyRouteState::Unknown, now_ms, now_ms),
        ProxyRouteState::Unknown
    );
    assert_eq!(
        resolve_effective_proxy_route_state(ProxyRouteState::ConfirmedOffline, 0, now_ms),
        ProxyRouteState::Unknown
    );
    assert_eq!(
        resolve_effective_proxy_route_state(
            ProxyRouteState::ConfirmedOffline,
            now_ms - OFFLINE_STATE_FRESHNESS_MS,
            now_ms
        ),
        ProxyRouteState::ConfirmedOffline
    );
    assert_eq!(
        resolve_effective_proxy_route_state(
            ProxyRouteState::ConfirmedOffline,
            now_ms - OFFLINE_STATE_FRESHNESS_MS - 1,
            now_ms
        ),
        ProxyRouteState::Unknown
    );
    // 时钟回拨（哪怕仅 1s 或超过 5min）及 u64::MAX 一律退回 Unknown
    assert_eq!(
        resolve_effective_proxy_route_state(ProxyRouteState::ConfirmedOffline, now_ms + 1_000, now_ms),
        ProxyRouteState::Unknown
    );
    assert_eq!(
        resolve_effective_proxy_route_state(ProxyRouteState::ConfirmedOffline, now_ms + 600_000, now_ms),
        ProxyRouteState::Unknown
    );
    assert_eq!(
        resolve_effective_proxy_route_state(ProxyRouteState::ConfirmedOffline, u64::MAX, now_ms),
        ProxyRouteState::Unknown
    );
}

#[test]
fn aggregate_controller_discovery_preserves_failure_reason_and_partial_success() {
    let ep_a = MihomoEndpoint::Http("http://127.0.0.1:9097".into());
    let ep_b = MihomoEndpoint::Http("http://127.0.0.1:9090".into());

    // 多候选部分成功（候选 0 超时或拒绝，候选 1 成功）-> 必须返回 Found
    assert_eq!(
        aggregate_controller_discovery(
            true,
            vec![
                CandidateProbeOutcome::Indeterminate("timeout".into()),
                CandidateProbeOutcome::Found(ep_b.clone()),
            ],
        ),
        EndpointDiscoveryResult::Found(ep_b.clone())
    );
    assert_eq!(
        aggregate_controller_discovery(
            true,
            vec![
                CandidateProbeOutcome::ConfirmedAbsent,
                CandidateProbeOutcome::Found(ep_a.clone()),
            ],
        ),
        EndpointDiscoveryResult::Found(ep_a)
    );

    // 无候选成功时，只要任一候选超时/HTTP 错误/管道枚举失败 -> Indeterminate
    assert!(matches!(
        aggregate_controller_discovery(
            true,
            vec![
                CandidateProbeOutcome::ConfirmedAbsent,
                CandidateProbeOutcome::Indeterminate("timeout".into()),
            ],
        ),
        EndpointDiscoveryResult::Indeterminate(_)
    ));
    assert!(matches!(
        aggregate_controller_discovery(
            true,
            vec![
                CandidateProbeOutcome::ConfirmedAbsent,
                CandidateProbeOutcome::Indeterminate("http_status_401".into()),
            ],
        ),
        EndpointDiscoveryResult::Indeterminate(_)
    ));
    assert!(matches!(
        aggregate_controller_discovery(false, vec![CandidateProbeOutcome::ConfirmedAbsent]),
        EndpointDiscoveryResult::Indeterminate(_)
    ));
    assert!(matches!(
        aggregate_controller_discovery(true, vec![]),
        EndpointDiscoveryResult::Indeterminate(_)
    ));

    // 仅当管道枚举成功且全部候选明确 ConfirmedAbsent -> ConfirmedAbsent
    assert_eq!(
        aggregate_controller_discovery(
            true,
            vec![
                CandidateProbeOutcome::ConfirmedAbsent,
                CandidateProbeOutcome::ConfirmedAbsent,
            ],
        ),
        EndpointDiscoveryResult::ConfirmedAbsent
    );
}

#[tokio::test]
async fn p1_3_fail_closed_matrix_never_hits_direct_unless_confirmed_offline_and_verifies_ok() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let direct_hits = Arc::new(AtomicUsize::new(0));
    let hits_for_srv = Arc::clone(&direct_hits);

    let srv = tokio::spawn(async move {
        for _ in 0..2 {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            hits_for_srv.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0u8; 2048];
            let n = socket.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let body = if req.starts_with("POST /reject") {
                r#"{"ok":false,"message":"rejected"}"#
            } else {
                r#"{"ok":true}"#
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = socket.write_all(resp.as_bytes()).await; // swallow-ok: 本地测试桩回写关闭即可
            let _ = socket.shutdown().await; // swallow-ok: 测试桩半关闭清理
        }
    });

    let unused_port = {
        let tmp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        tmp.local_addr().unwrap().port()
    };

    let direct_client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(2))
        .build()
        .unwrap();
    let payload = serde_json::json!({"ping": true});
    let ok_url = format!("http://{addr}/ok");
    let reject_url = format!("http://{addr}/reject");

    // 场景 1~3：Unknown / 零端口 -> 拒绝直连，零请求
    for st in [
        ProxyRouteState::Unknown,
        classify_proxy_probe_route_state(ControllerProbe::Present, LocalPortProbe::Open, 0),
        classify_proxy_probe_route_state(ControllerProbe::ConfirmedAbsent, LocalPortProbe::Refused, 0),
        classify_proxy_probe_route_state(ControllerProbe::Indeterminate, LocalPortProbe::Refused, 7897),
    ] {
        let out = post_json_with_privacy_state(
            &ok_url,
            &payload,
            st,
            Duration::from_millis(500),
            Some(&direct_client),
            Duration::from_secs(2),
        )
        .await;
        assert!(!out.accepted && out.reason == "proxy_state_unknown");
    }

    // 场景 4：在线但代理不可达 -> Online(unused_port)，失败绝不回退直连
    let s4 = post_json_with_privacy_state(
        &ok_url,
        &payload,
        ProxyRouteState::Online(unused_port),
        Duration::from_millis(500),
        Some(&direct_client),
        Duration::from_secs(2),
    )
    .await;
    assert!(!s4.accepted && s4.via_proxy);
    assert_eq!(direct_hits.load(Ordering::SeqCst), 0, "场景 1~4 严禁命中直连服务端");

    // 场景 5：确认离线 + {"ok": true} -> 命中直连且 accepted == true
    let s5 = post_json_with_privacy_state(
        &ok_url,
        &payload,
        ProxyRouteState::ConfirmedOffline,
        Duration::from_millis(500),
        Some(&direct_client),
        Duration::from_secs(2),
    )
    .await;
    assert!(s5.accepted && !s5.via_proxy && s5.reason == "ok");
    assert_eq!(direct_hits.load(Ordering::SeqCst), 1);

    // 场景 6：确认离线 + {"ok": false} -> 命中直连但严格判定 accepted == false
    let s6 = post_json_with_privacy_state(
        &reject_url,
        &payload,
        ProxyRouteState::ConfirmedOffline,
        Duration::from_millis(500),
        Some(&direct_client),
        Duration::from_secs(2),
    )
    .await;
    assert!(!s6.accepted && s6.reason == "cloud_rejected");
    assert_eq!(direct_hits.load(Ordering::SeqCst), 2);

    let _ = srv.await; // swallow-ok: 测试服务收尾
}

#[tokio::test]
async fn p1_1_end_to_end_discovery_to_snapshot_to_outbound_fault_injection_matrix() {
    // 1. 构造真实本地 HTTP 控制端替身：正常 200、慢响应超时、HTTP 401、非 JSON 响应、以及直接关闭的端口
    let ok_ctrl_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ok_ctrl_addr = ok_ctrl_listener.local_addr().unwrap();
    let ok_ctrl_task = tokio::spawn(async move {
        for _ in 0..4 {
            let Ok((mut s, _)) = ok_ctrl_listener.accept().await else {
                break;
            };
            let mut buf = [0u8; 512];
            let _ = s.read(&mut buf).await; // swallow-ok: 消费请求头
            let body = r#"{"version":"v1.19.0","meta":true}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = s.write_all(resp.as_bytes()).await; // swallow-ok: 测试桩响应
            let _ = s.shutdown().await; // swallow-ok: 测试桩关闭
        }
    });

    let slow_ctrl_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let slow_ctrl_addr = slow_ctrl_listener.local_addr().unwrap();
    let slow_ctrl_task = tokio::spawn(async move {
        for _ in 0..4 {
            let Ok((mut s, _)) = slow_ctrl_listener.accept().await else {
                break;
            };
            let mut buf = [0u8; 256];
            let _ = s.read(&mut buf).await; // swallow-ok: 消费请求头后故意挂起触发超时
            tokio::time::sleep(Duration::from_millis(600)).await;
            let _ = s.shutdown().await; // swallow-ok: 释放连接
        }
    });

    let err401_ctrl_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let err401_ctrl_addr = err401_ctrl_listener.local_addr().unwrap();
    let err401_ctrl_task = tokio::spawn(async move {
        for _ in 0..2 {
            let Ok((mut s, _)) = err401_ctrl_listener.accept().await else {
                break;
            };
            let mut buf = [0u8; 256];
            let _ = s.read(&mut buf).await; // swallow-ok: 消费请求头
            let resp = "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            let _ = s.write_all(resp.as_bytes()).await; // swallow-ok: 返回 401
            let _ = s.shutdown().await; // swallow-ok: 释放连接
        }
    });

    // 直连云端替身：统计直连命中次数
    let direct_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let direct_addr = direct_listener.local_addr().unwrap();
    let direct_hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&direct_hits);
    let direct_srv = tokio::spawn(async move {
        if let Ok((mut socket, _)) = direct_listener.accept().await {
            hits_srv.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0u8; 1024];
            let _ = socket.read(&mut buf).await; // swallow-ok: 测试桩消费请求头
            let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}";
            let _ = socket.write_all(resp.as_bytes()).await; // swallow-ok: 测试桩回写响应
            let _ = socket.shutdown().await; // swallow-ok: 测试桩关闭
        }
    });

    let closed_port = {
        let tmp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        tmp.local_addr().unwrap().port()
    };

    let direct_client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(2))
        .build()
        .unwrap();
    let url = format!("http://{direct_addr}/ingest");
    let payload = serde_json::json!({"probe": "p1_1_discovery"});
    let now_ms = crate::state::now_epoch_ms();
    let store = SnapshotStore::new(crate::state::build_initial_snapshot(
        &crate::config::AppConfig::default(),
    ));

    // A. 发现层注入：控制端超时 + 混合端口明确拒绝 -> 必须为 Indeterminate -> Unknown，直连命中为 0！
    let timeout_out = probe_http_controller_candidate(
        &format!("http://{slow_ctrl_addr}"),
        None,
        Duration::from_millis(120),
    )
    .await;
    assert!(matches!(timeout_out, CandidateProbeOutcome::Indeterminate(_)));
    let disc_timeout = aggregate_controller_discovery(true, vec![timeout_out]);
    assert_eq!(disc_timeout.to_controller_probe(), ControllerProbe::Indeterminate);
    let st_timeout = classify_proxy_probe_route_state(
        disc_timeout.to_controller_probe(),
        LocalPortProbe::Refused,
        7897,
    );
    assert_eq!(st_timeout, ProxyRouteState::Unknown);
    let out = post_json_with_privacy_state(
        &url,
        &payload,
        st_timeout,
        Duration::from_millis(400),
        Some(&direct_client),
        Duration::from_secs(2),
    )
    .await;
    assert!(!out.accepted && out.reason == "proxy_state_unknown");

    // B. 发现层注入：控制端返回 HTTP 401（非 200 错）+ 混合端口明确拒绝 -> Indeterminate -> Unknown，直连命中为 0！
    let err401_out = probe_http_controller_candidate(
        &format!("http://{err401_ctrl_addr}"),
        None,
        Duration::from_millis(400),
    )
    .await;
    assert!(matches!(err401_out, CandidateProbeOutcome::Indeterminate(ref r) if r == "http_status_401"));
    let disc_401 = aggregate_controller_discovery(true, vec![err401_out]);
    assert_eq!(
        classify_proxy_probe_route_state(disc_401.to_controller_probe(), LocalPortProbe::Refused, 7897),
        ProxyRouteState::Unknown
    );

    // C. 发现层注入：控制端请求错误（非法地址）+ 混合端口明确拒绝 -> Indeterminate -> Unknown
    let invalid_out = probe_http_controller_candidate("http://[::1", None, Duration::from_millis(200)).await;
    assert!(matches!(invalid_out, CandidateProbeOutcome::Indeterminate(_)));
    let disc_invalid = aggregate_controller_discovery(true, vec![invalid_out]);
    assert_eq!(
        classify_proxy_probe_route_state(disc_invalid.to_controller_probe(), LocalPortProbe::Refused, 7897),
        ProxyRouteState::Unknown
    );

    // D. 发现层注入：多候选部分成功（候选 0 超时，候选 1 正常 200）-> Found -> 混合端口 Open 时 Online，混合端口 Refused 时 Unknown（矛盾信号）
    let partial_outcomes = discover_http_candidates_with_timeout(
        vec![
            format!("http://{slow_ctrl_addr}"),
            format!("http://{ok_ctrl_addr}"),
        ],
        None,
        Duration::from_millis(150),
    )
    .await;
    let disc_partial = aggregate_controller_discovery(true, partial_outcomes);
    assert_eq!(
        disc_partial,
        EndpointDiscoveryResult::Found(MihomoEndpoint::Http(format!("http://{ok_ctrl_addr}")))
    );
    assert_eq!(
        classify_proxy_probe_route_state(disc_partial.to_controller_probe(), LocalPortProbe::Open, closed_port),
        ProxyRouteState::Online(closed_port)
    );
    assert_eq!(
        classify_proxy_probe_route_state(disc_partial.to_controller_probe(), LocalPortProbe::Refused, 7897),
        ProxyRouteState::Unknown
    );
    // Online 但代理端口不可达，失败绝不回退直连
    let out_online = post_json_with_privacy_state(
        &url,
        &payload,
        ProxyRouteState::Online(closed_port),
        Duration::from_millis(300),
        Some(&direct_client),
        Duration::from_secs(2),
    )
    .await;
    assert!(!out_online.accepted && out_online.via_proxy);

    // E. 探测时刻起算耗时跨过 5 分钟过期边界 -> commit_replaced 自动归一化为 Unknown，直连命中为 0！
    let mut expired_during_preflight =
        crate::state::build_initial_snapshot(&crate::config::AppConfig::default());
    expired_during_preflight.proxy_obs_seq = store.current_proxy_obs_seq();
    expired_during_preflight.proxy_route_state = classify_proxy_probe_route_state(
        ControllerProbe::ConfirmedAbsent,
        LocalPortProbe::Refused,
        7897,
    );
    expired_during_preflight.proxy_state_observed_at_ms =
        now_ms.saturating_sub(OFFLINE_STATE_FRESHNESS_MS + 1_000);
    let committed_exp = store.commit_replaced(expired_during_preflight, |_| {});
    assert_eq!(committed_exp.proxy_route_state, ProxyRouteState::Unknown);

    // F. 离线后恢复上线 + 恢复前启动的旧离线快照晚到 -> 恢复瞬间立即清除 ConfirmedOffline 且旧离线绝不倒灌！
    let started_before_recovery_seq = store.current_proxy_obs_seq();
    // 先写入一个有效离线态
    let mut fresh_offline = crate::state::build_initial_snapshot(&crate::config::AppConfig::default());
    fresh_offline.proxy_obs_seq = started_before_recovery_seq;
    fresh_offline.proxy_route_state = ProxyRouteState::ConfirmedOffline;
    fresh_offline.proxy_state_observed_at_ms = now_ms.saturating_sub(10_000);
    let c_off = store.commit_replaced(fresh_offline, |_| {});
    assert_eq!(c_off.proxy_route_state, ProxyRouteState::ConfirmedOffline);

    // 雷达观测到代理恢复上线 -> 立即失效旧离线凭证并推进 proxy_obs_seq
    store.mark_proxy_online_observed();
    let after_recovery = store.snapshot_clone();
    assert_eq!(after_recovery.proxy_route_state, ProxyRouteState::Unknown);
    let eff_during_recovery = resolve_effective_proxy_route_state(
        after_recovery.proxy_route_state,
        after_recovery.proxy_state_observed_at_ms,
        crate::state::now_epoch_ms(),
    );
    assert_eq!(eff_during_recovery, ProxyRouteState::Unknown);
    let out_rec = post_json_with_privacy_state(
        &url,
        &payload,
        eff_during_recovery,
        Duration::from_millis(300),
        Some(&direct_client),
        Duration::from_secs(2),
    )
    .await;
    assert!(!out_rec.accepted && out_rec.reason == "proxy_state_unknown");

    // 恢复前启动的旧离线快照此时才晚到提交 -> 必须被拦截，绝不能倒灌为 ConfirmedOffline！
    let mut late_stale_offline =
        crate::state::build_initial_snapshot(&crate::config::AppConfig::default());
    late_stale_offline.proxy_obs_seq = started_before_recovery_seq;
    late_stale_offline.proxy_route_state = ProxyRouteState::ConfirmedOffline;
    late_stale_offline.proxy_state_observed_at_ms = crate::state::now_epoch_ms();
    let committed_late = store.commit_replaced(late_stale_offline, |_| {});
    assert_eq!(committed_late.proxy_route_state, ProxyRouteState::Unknown);

    // 恢复前启动的一键修复/并发预检在恢复后实测出 Online(closed_port)（携旧序号）-> 必须保留 Online，不被误抹为 Unknown，且仅走代理零直连
    let mut recovered_fix_online =
        crate::state::build_initial_snapshot(&crate::config::AppConfig::default());
    recovered_fix_online.proxy_obs_seq = started_before_recovery_seq;
    recovered_fix_online.proxy_route_state = ProxyRouteState::Online(closed_port);
    recovered_fix_online.proxy_state_observed_at_ms = crate::state::now_epoch_ms();
    let committed_fix_online = store.commit_replaced(recovered_fix_online, |_| {});
    assert_eq!(
        committed_fix_online.proxy_route_state,
        ProxyRouteState::Online(closed_port)
    );
    let out_fix_online = post_json_with_privacy_state(
        &url,
        &payload,
        resolve_effective_proxy_route_state(
            committed_fix_online.proxy_route_state,
            committed_fix_online.proxy_state_observed_at_ms,
            crate::state::now_epoch_ms(),
        ),
        Duration::from_millis(300),
        Some(&direct_client),
        Duration::from_secs(2),
    )
    .await;
    assert!(!out_fix_online.accepted && out_fix_online.via_proxy);
    assert_eq!(direct_hits.load(Ordering::SeqCst), 0, "前序所有未决/过期/恢复/晚到/修复在线场景严禁命中直连");

    // G. 仅在新一代际下明确离线且以探测时刻起算仍在 5 分钟内，才放行命中直连替身 1 次
    let mut valid_offline = crate::state::build_initial_snapshot(&crate::config::AppConfig::default());
    valid_offline.proxy_obs_seq = store.current_proxy_obs_seq();
    valid_offline.proxy_route_state = classify_proxy_probe_route_state(
        ControllerProbe::ConfirmedAbsent,
        LocalPortProbe::Refused,
        7897,
    );
    valid_offline.proxy_state_observed_at_ms = crate::state::now_epoch_ms().saturating_sub(30_000);
    let committed_valid = store.commit_replaced(valid_offline, |_| {});
    let eff_valid = resolve_effective_proxy_route_state(
        committed_valid.proxy_route_state,
        committed_valid.proxy_state_observed_at_ms,
        crate::state::now_epoch_ms(),
    );
    assert_eq!(eff_valid, ProxyRouteState::ConfirmedOffline);
    let out_direct = post_json_with_privacy_state(
        &url,
        &payload,
        eff_valid,
        Duration::from_millis(300),
        Some(&direct_client),
        Duration::from_secs(2),
    )
    .await;
    assert!(out_direct.accepted && !out_direct.via_proxy && out_direct.reason == "ok");
    assert_eq!(direct_hits.load(Ordering::SeqCst), 1);

    ok_ctrl_task.abort();
    slow_ctrl_task.abort();
    err401_ctrl_task.abort();
    let _ = direct_srv.await; // swallow-ok: 测试服务收尾
}

/// 模拟已打开的命名管道在写阶段或读阶段抛出指定 OS 错误码（含 `os error 2`）的双工流桩
struct FailingPipeIoStream {
    fail_on_write: bool,
    raw_os_error: i32,
}

impl tokio::io::AsyncRead for FailingPipeIoStream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        _buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Err(std::io::Error::from_raw_os_error(self.raw_os_error)))
    }
}

impl tokio::io::AsyncWrite for FailingPipeIoStream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        if self.fail_on_write {
            std::task::Poll::Ready(Err(std::io::Error::from_raw_os_error(self.raw_os_error)))
        } else {
            std::task::Poll::Ready(Ok(buf.len()))
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn p1_pipe_os_error_2_confirmed_absent_allows_single_direct_request_when_offline() {
    let err2 = std::io::Error::from_raw_os_error(2);
    let pipe_outcome = classify_pipe_open_error(&err2);
    assert_eq!(pipe_outcome, CandidateProbeOutcome::ConfirmedAbsent);
    assert_eq!(
        classify_pipe_open_io_error(&err2, r"\\.\pipe\verge-mihomo"),
        PipeProbeError::ConfirmedNotFound
    );
    assert_eq!(
        pipe_probe_result_to_outcome(
            r"\\.\pipe\verge-mihomo".into(),
            Err(PipeProbeError::ConfirmedNotFound)
        ),
        CandidateProbeOutcome::ConfirmedAbsent
    );

    let closed_ctrl_port = {
        let tmp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        tmp.local_addr().unwrap().port()
    };
    let http_outcome = probe_http_controller_candidate(
        &format!("http://127.0.0.1:{closed_ctrl_port}"),
        None,
        Duration::from_secs(4),
    )
    .await;
    assert_eq!(http_outcome, CandidateProbeOutcome::ConfirmedAbsent);

    let disc = aggregate_controller_discovery(true, vec![pipe_outcome, http_outcome]);
    assert_eq!(disc, EndpointDiscoveryResult::ConfirmedAbsent);
    let route = classify_proxy_probe_route_state(
        disc.to_controller_probe(),
        LocalPortProbe::Refused,
        7897,
    );
    assert_eq!(route, ProxyRouteState::ConfirmedOffline);

    let direct_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let direct_addr = direct_listener.local_addr().unwrap();
    let direct_hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&direct_hits);
    let srv = tokio::spawn(async move {
        if let Ok((mut socket, _)) = direct_listener.accept().await {
            hits_srv.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0u8; 1024];
            let _ = socket.read(&mut buf).await; // swallow-ok: 测试桩消费请求头
            let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}";
            let _ = socket.write_all(resp.as_bytes()).await; // swallow-ok: 测试桩回写响应
            let _ = socket.shutdown().await; // swallow-ok: 测试桩关闭
        }
    });

    let direct_client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(2))
        .build()
        .unwrap();
    let out = post_json_with_privacy_state(
        &format!("http://{direct_addr}/ok"),
        &serde_json::json!({"case": "pipe_os_error_2"}),
        route,
        Duration::from_millis(300),
        Some(&direct_client),
        Duration::from_secs(2),
    )
    .await;
    assert!(out.accepted && !out.via_proxy && out.reason == "ok");
    assert_eq!(direct_hits.load(Ordering::SeqCst), 1);
    let _ = srv.await; // swallow-ok: 测试服务收尾
}

#[tokio::test]
async fn p1_pipe_non_not_found_os_errors_route_to_unknown_with_zero_direct_hits() {
    let direct_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let direct_addr = direct_listener.local_addr().unwrap();
    let direct_hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&direct_hits);
    let srv = tokio::spawn(async move {
        if let Ok((_socket, _)) = direct_listener.accept().await {
            hits_srv.fetch_add(1, Ordering::SeqCst);
        }
    });
    let direct_client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(2))
        .build()
        .unwrap();
    let url = format!("http://{direct_addr}/must-not-hit");
    let payload = serde_json::json!({"case": "pipe_non_not_found"});

    for code in [5, 109, 230, 231, 232, 233, 995] {
        let err = std::io::Error::from_raw_os_error(code);
        let outcome = classify_pipe_open_error(&err);
        assert!(
            matches!(outcome, CandidateProbeOutcome::Indeterminate(_)),
            "OS 错误码 {code} 严禁判定为 ConfirmedAbsent: {outcome:?}"
        );
        assert!(
            matches!(
                classify_pipe_open_io_error(&err, r"\\.\pipe\verge-mihomo"),
                PipeProbeError::Indeterminate(_)
            ),
            "OS 错误码 {code} 在 pipe_client 必须归为 Indeterminate"
        );
        let disc = aggregate_controller_discovery(
            true,
            vec![outcome, CandidateProbeOutcome::ConfirmedAbsent],
        );
        assert!(matches!(disc, EndpointDiscoveryResult::Indeterminate(_)));
        let route = classify_proxy_probe_route_state(
            disc.to_controller_probe(),
            LocalPortProbe::Refused,
            7897,
        );
        assert_eq!(route, ProxyRouteState::Unknown, "code={code}");
        let out = post_json_with_privacy_state(
            &url,
            &payload,
            route,
            Duration::from_millis(300),
            Some(&direct_client),
            Duration::from_secs(2),
        )
        .await;
        assert!(!out.accepted && out.reason == "proxy_state_unknown");
    }

    // 无 raw_os_error() == Some(2) 的人工 NotFound 错误也不得误判为 ConfirmedAbsent
    let synthetic = std::io::Error::new(std::io::ErrorKind::NotFound, "os error 2");
    assert!(matches!(
        classify_pipe_open_error(&synthetic),
        CandidateProbeOutcome::Indeterminate(_)
    ));

    assert_eq!(direct_hits.load(Ordering::SeqCst), 0);
    srv.abort();
}

#[tokio::test]
async fn p1_pipe_io_errors_after_open_including_os_error_2_stay_indeterminate() {
    // 1. 打开后写阶段出现 os error 2 -> 必须保持 Indeterminate，绝不折叠为 ConfirmedNotFound
    let mut write_err_reader = tokio::io::BufReader::new(FailingPipeIoStream {
        fail_on_write: true,
        raw_os_error: 2,
    });
    let write_res = fetch_version_over_stream_structured(&mut write_err_reader).await;
    assert!(matches!(write_res, Err(PipeProbeError::Indeterminate(_))));
    let write_outcome = pipe_probe_result_to_outcome(
        r"\\.\pipe\verge-mihomo".into(),
        write_res.map(|(v, _)| v),
    );
    assert!(matches!(write_outcome, CandidateProbeOutcome::Indeterminate(_)));

    // 2. 打开后读阶段出现 os error 2 -> 同样必须保持 Indeterminate
    let mut read_err_reader = tokio::io::BufReader::new(FailingPipeIoStream {
        fail_on_write: false,
        raw_os_error: 2,
    });
    let read_res = fetch_version_over_stream_structured(&mut read_err_reader).await;
    assert!(matches!(read_res, Err(PipeProbeError::Indeterminate(_))));
    let read_outcome = pipe_probe_result_to_outcome(
        r"\\.\pipe\verge-mihomo".into(),
        read_res.map(|(v, _)| v),
    );
    assert!(matches!(read_outcome, CandidateProbeOutcome::Indeterminate(_)));

    // 3. 聚合 + 路由裁决均保持 Unknown
    for outcome in [write_outcome, read_outcome] {
        let disc = aggregate_controller_discovery(
            true,
            vec![outcome, CandidateProbeOutcome::ConfirmedAbsent],
        );
        assert_eq!(
            classify_proxy_probe_route_state(
                disc.to_controller_probe(),
                LocalPortProbe::Refused,
                7897
            ),
            ProxyRouteState::Unknown
        );
    }

    // 4. 打开后正常返回 200 JSON 对象 -> 正常识别为 Found
    let (client, mut server) = tokio::io::duplex(4096);
    let srv = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        let _ = server.read(&mut buf).await; // swallow-ok: 测试桩读取请求
        let body = r#"{"version":"v1.19.0","meta":true}"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let _ = server.write_all(resp.as_bytes()).await; // swallow-ok: 测试桩回写响应
    });
    let mut ok_reader = tokio::io::BufReader::new(client);
    let (val, ka) = fetch_version_over_stream_structured(&mut ok_reader)
        .await
        .expect("正常 200 JSON 应成功");
    assert_eq!(val["version"], "v1.19.0");
    assert!(ka);
    let ok_outcome = pipe_probe_result_to_outcome(r"\\.\pipe\verge-mihomo".into(), Ok(val));
    assert_eq!(
        ok_outcome,
        CandidateProbeOutcome::Found(MihomoEndpoint::NamedPipe(r"\\.\pipe\verge-mihomo".into()))
    );
    let _ = srv.await; // swallow-ok: 测试桩结束
}

#[test]
fn p1_pipe_dir_enum_entry_error_fails_closed_unless_http_found() {
    // 1. 正常枚举筛选并排序 Mihomo 管道
    let ok_pipes = collect_mihomo_pipes_from_results(vec![
        Ok("unrelated-pipe".to_string()),
        Ok("verge-mihomo-b".to_string()),
        Ok("mihomo-a".to_string()),
    ])
    .expect("全 Ok 枚举应成功");
    assert_eq!(
        ok_pipes,
        vec![
            r"\\.\pipe\mihomo-a".to_string(),
            r"\\.\pipe\verge-mihomo-b".to_string(),
        ]
    );

    // 2. 枚举中途出现 Err 必须立刻返回 Err，严禁 flatten 静默跳过
    let err_res = collect_mihomo_pipes_from_results(vec![
        Ok("verge-mihomo".to_string()),
        Err(std::io::Error::from_raw_os_error(5)),
        Ok("mihomo-tail".to_string()),
    ]);
    assert!(err_res.is_err());
    let pipe_enum_ok = err_res.is_ok();
    assert!(!pipe_enum_ok);

    // 3. 枚举失败且无成功候选 -> Indeterminate -> Unknown
    let disc_fail = aggregate_controller_discovery(
        pipe_enum_ok,
        vec![CandidateProbeOutcome::ConfirmedAbsent],
    );
    assert!(matches!(disc_fail, EndpointDiscoveryResult::Indeterminate(_)));
    assert_eq!(
        classify_proxy_probe_route_state(
            disc_fail.to_controller_probe(),
            LocalPortProbe::Refused,
            7897
        ),
        ProxyRouteState::Unknown
    );

    // 4. 枚举失败但已有 HTTP Found 候选 -> 优先返回 Found -> Online
    let http_ep = MihomoEndpoint::Http("http://127.0.0.1:9097".into());
    let disc_found = aggregate_controller_discovery(
        pipe_enum_ok,
        vec![CandidateProbeOutcome::Found(http_ep.clone())],
    );
    assert_eq!(disc_found, EndpointDiscoveryResult::Found(http_ep));
    assert_eq!(
        classify_proxy_probe_route_state(
            disc_found.to_controller_probe(),
            LocalPortProbe::Open,
            7897
        ),
        ProxyRouteState::Online(7897)
    );
}
