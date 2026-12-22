//! 遥测出口 client_event_id 与 install_id_hash 契约对齐单测（从 telemetry/mod.rs 拆出以守住文件体积基线）。

use super::*;
use serde_json::json;

#[test]
fn r2_client_event_id_and_install_id_hash_contract_alignment() {
    let is_valid_cid = |s: &str| {
        (3..=96).contains(&s.len())
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'.' | b'_' | b'-'))
    };
    assert_eq!(normalize_client_event_id("claude:ev-1001"), "claude:ev-1001");
    let dirty = normalize_client_event_id("claude:C:\\Logs\\main (1) 中文.log:42");
    assert!(dirty.starts_with("claude:h-") && is_valid_cid(&dirty));
    let overlong = normalize_client_event_id(&format!("claude:{}", "a".repeat(120)));
    assert!(overlong.starts_with("claude:h-") && is_valid_cid(&overlong));
    let empty = normalize_client_event_id("   ");
    assert!(empty.starts_with("ev:h-") && is_valid_cid(&empty));

    // 统一上报出口 filter_events_with_quota 自动规范化畸形 client_event_id
    let mut store = TelemetryDedupStore::default();
    let selected = filter_events_with_quota(
        &mut store,
        vec![json!({ "client_event_id": "claude:桌面 日志 (1).log:99", "event_type": "claude_log_alert" })],
        "20261222",
        1_798_000_000,
    );
    let cid = selected[0]["client_event_id"].as_str().unwrap();
    assert!(cid.starts_with("claude:h-") && is_valid_cid(cid));

    // install_id_hash 校验：8..=64 hex 归一化，绝不兜底 "anonymous"
    assert_eq!(resolve_valid_install_id_hash("  9F2A8C1D "), Some("9f2a8c1d".into()));
    assert_eq!(resolve_valid_install_id_hash(""), None);
    assert_eq!(resolve_valid_install_id_hash("anonymous"), None);
    assert_eq!(resolve_valid_install_id_hash("zzzzzzzz"), None);
    let hb = build_heartbeat_payload("", "tick", 1, 1);
    assert_ne!(hb["install_id_hash"], "anonymous");
    let snap = crate::state::build_initial_snapshot(&AppConfig::default());
    let rep = PreflightReport { checked_at: String::new(), stage: "ready".into(), items: vec![] };
    let fb = build_anonymized_feedback_payload("", &snap, &rep, &[], None);
    assert_ne!(fb["install_id_hash"], "anonymous");
}
