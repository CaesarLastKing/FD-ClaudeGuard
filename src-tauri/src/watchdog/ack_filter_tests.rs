use super::*;

fn make_event(id: &str, level: &str, collapsed: &[&str]) -> LogEvent {
    LogEvent {
        id: id.to_string(),
        rule_id: None,
        anomaly: true,
        simulated: false,
        acked: false,
        level: level.to_string(),
        tag: "测试".to_string(),
        time: "12:00:00".to_string(),
        file: "main.log".to_string(),
        line: 1,
        title: format!("event-{id}"),
        cause: String::new(),
        context: String::new(),
        repeat_count: 1 + collapsed.len(),
        collapsed_ids: collapsed.iter().map(|s| (*s).to_string()).collect(),
        attribution_clue: None,
    }
}

#[test]
fn m02_exclude_critical_skips_fail_events_and_keeps_collapsed_warn_ids() {
    let events = vec![
        make_event("w-1", "warn", &["w-1-sub1", "w-1-sub2"]),
        make_event("c-late", "fail", &["c-late-sub1"]),
    ];

    // 自动确认（exclude_critical = true）：仅确认非 fail 事件，中途到达的 critical 及其子 ID 必须保持未读
    let auto_ids = collect_ack_target_log_ids(&events, true);
    assert_eq!(
        auto_ids,
        vec![
            "w-1".to_string(),
            "w-1-sub1".to_string(),
            "w-1-sub2".to_string()
        ]
    );
    assert!(!auto_ids.contains(&"c-late".to_string()));
    assert!(!auto_ids.contains(&"c-late-sub1".to_string()));

    // 模拟将 auto_ids 标为已读后重算 critical_count，c-late 必须仍为 1
    let mut after_auto = events.clone();
    for ev in &mut after_auto {
        if auto_ids.contains(&ev.id) {
            ev.acked = true;
        }
    }
    let remaining_crit = after_auto
        .iter()
        .filter(|e| is_critical_unread_log_event(e))
        .count();
    let remaining_warn = after_auto
        .iter()
        .filter(|e| is_warning_unread_log_event(e))
        .count();
    assert_eq!(remaining_crit, 1, "中途到达的 critical 事件在自动已读后必须保持未读=1");
    assert_eq!(remaining_warn, 0);

    // 手动「全部标为已读」（exclude_critical = false）：清空全部级别
    let manual_ids = collect_ack_target_log_ids(&events, false);
    assert!(manual_ids.contains(&"w-1".to_string()));
    assert!(manual_ids.contains(&"c-late".to_string()));
    assert!(manual_ids.contains(&"c-late-sub1".to_string()));
}
