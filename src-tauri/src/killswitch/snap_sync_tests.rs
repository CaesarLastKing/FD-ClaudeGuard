use super::*;
use crate::config::AppConfig;
use crate::state::build_initial_snapshot;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

#[test]
fn m01_snapshot_and_hud_copy_respect_four_states() {
    let mut snap = build_initial_snapshot(&AppConfig::default());
    assert!(!snap.kill_switch_active);
    assert_eq!(snap.kill_switch_firewall_applied, None);

    // 1) active=true, fw=true (完整证据)
    let ks_full = KillSwitchState {
        active: true,
        firewall_applied: true,
        claude_connections_closed: 3,
        firewall_evidence_known: true,
        ..Default::default()
    };
    apply_killswitch_activated_to_snapshot(&mut snap, &ks_full);
    assert!(snap.kill_switch_active);
    assert_eq!(snap.kill_switch_firewall_applied, Some(true));
    let hud_full = format_killswitch_hud_message(&ks_full, None);
    assert!(hud_full.contains("防火墙已锁死出站"));
    let hud_ctx_full = format_killswitch_hud_message(&ks_full, Some("防裸奔拦截：代理离线"));
    assert!(hud_ctx_full.contains("防火墙已锁死出站"));

    // 2) active=true, fw=false (降级保护：绝不出现「4 层」或「防火墙已锁死/封锁全部出站」)
    let ks_degraded = KillSwitchState {
        active: true,
        firewall_applied: false,
        claude_connections_closed: 2,
        firewall_evidence_known: true,
        ..Default::default()
    };
    apply_killswitch_activated_to_snapshot(&mut snap, &ks_degraded);
    assert!(snap.kill_switch_active);
    assert_eq!(snap.kill_switch_firewall_applied, Some(false));
    let hud_deg = format_killswitch_hud_message(&ks_degraded, None);
    assert!(hud_deg.contains("紧急强杀与盯防已生效（防火墙未写入）"));
    assert!(!hud_deg.contains("4 层"));
    assert!(!hud_deg.contains("锁死出站"));
    assert!(!hud_deg.contains("封锁全部出站"));
    let hud_ctx_deg = format_killswitch_hud_message(&ks_degraded, Some("防裸奔拦截：代理离线"));
    assert!(hud_ctx_deg.contains("紧急强杀与盯防已生效（防火墙未写入）"));
    assert!(!hud_ctx_deg.contains("4 层"));
    assert!(!hud_ctx_deg.contains("锁死出站"));

    // 3) 重算处保留真实证据，解除点复位为 None
    sync_killswitch_state_to_snapshot(&mut snap, &ks_degraded);
    assert_eq!(snap.kill_switch_firewall_applied, Some(false));
    apply_killswitch_cleared_to_snapshot(&mut snap);
    assert!(!snap.kill_switch_active);
    assert_eq!(snap.kill_switch_firewall_applied, None);

    // 4) 冷启动残留恢复路径（firewall_evidence_known=false）保持 None
    let ks_residual = KillSwitchState {
        active: true,
        firewall_applied: true,
        firewall_evidence_known: false,
        ..Default::default()
    };
    sync_killswitch_state_to_snapshot(&mut snap, &ks_residual);
    assert!(snap.kill_switch_active);
    assert_eq!(snap.kill_switch_firewall_applied, None);

    // 重算遇到已解除 ks 时复位为 None
    sync_killswitch_state_to_snapshot(&mut snap, &KillSwitchState::default());
    assert!(!snap.kill_switch_active);
    assert_eq!(snap.kill_switch_firewall_applied, None);

    // 5) 通知文案四态完整矩阵（active=false、active=true&known=false、active=true&fw=false、active=true&fw=true）
    //    以及 HUD 中性分支 + KillSwitchState JSON 序列化含 firewallEvidenceKnown
    let ks_inflight = KillSwitchState::default();
    let (title_inflight, body_inflight) =
        format_killswitch_alert_copy(&ks_inflight, "FD Claude Guard 防裸奔拦截", "检测到致命风险下启动 Claude");
    assert_eq!(title_inflight, "FD Claude Guard 防裸奔拦截：紧急熔断处理中");
    assert!(!title_inflight.contains("已生效"));
    assert!(!title_inflight.contains("4 层"));
    assert!(body_inflight.contains("紧急熔断正在执行中，请稍候查看最新状态"));
    assert!(!body_inflight.contains("已生效"));
    assert!(!body_inflight.contains("4 层"));
    assert!(!body_inflight.contains("锁死出站"));

    let (title_full, body_full) = format_killswitch_alert_copy(&ks_full, "运行中代理失守", "检测到 Clash 离线");
    assert!(title_full.contains("4 层热熔断"));
    assert!(body_full.contains("锁死出站"));

    let (title_deg, body_deg) = format_killswitch_alert_copy(&ks_degraded, "致命网络/出口泄露", "检测到 TUN 未接管");
    assert!(title_deg.contains("防火墙未写入"));
    assert!(!title_deg.contains("4 层"));
    assert!(!title_deg.contains("锁死出站"));
    assert!(body_deg.contains("防火墙未写入"));
    assert!(!body_deg.contains("4 层"));
    assert!(!body_deg.contains("锁死出站"));

    let (title_unk, body_unk) = format_killswitch_alert_copy(&ks_residual, "冷启动残留", "检测到旧防火墙规则");
    assert!(title_unk.contains("紧急熔断保护已生效"));
    assert!(!title_unk.contains("4 层"));
    assert!(!title_unk.contains("防火墙未写入"));
    assert!(!title_unk.contains("锁死出站"));
    assert!(body_unk.contains("检测到旧防火墙规则"));
    assert!(!body_unk.contains("4 层"));
    assert!(!body_unk.contains("锁死出站"));
    let hud_unk = format_killswitch_hud_message(&ks_residual, Some("冷启动残留"));
    assert!(hud_unk.contains("紧急熔断保护已生效"));
    assert!(!hud_unk.contains("4 层"));
    assert!(!hud_unk.contains("防火墙未写入"));

    let serialized = serde_json::to_value(&ks_residual).expect("serialize KillSwitchState");
    assert_eq!(serialized.get("firewallEvidenceKnown").and_then(|v| v.as_bool()), Some(false));
}

#[tokio::test]
async fn m01_concurrent_trigger_waits_for_inflight_completion_and_handles_timeout() {
    let ks_lock = Arc::new(RwLock::new(KillSwitchState::default()));
    let polls = AtomicUsize::new(0);
    let ks_writer = Arc::clone(&ks_lock);

    // 模拟前 2 次轮询仍在执行熔断，第 3 次轮询前已完成写入并释放锁
    let waited = wait_for_inflight_killswitch_or_current(
        &ks_lock,
        || {
            let n = polls.fetch_add(1, Ordering::SeqCst);
            if n < 2 {
                true
            } else {
                let mut g = ks_writer.write().unwrap();
                g.active = true;
                g.firewall_applied = false;
                g.firewall_evidence_known = true;
                false
            }
        },
        10,
        Duration::from_millis(5),
    )
    .await;

    assert!(waited.active, "并发等待结束后应返回刚写妥的真实熔断态");
    assert!(!waited.firewall_applied);

    // 模拟超时未释放：不死锁，按当前值返回
    let ks_timeout_lock = RwLock::new(KillSwitchState::default());
    let timed_out = wait_for_inflight_killswitch_or_current(
        &ks_timeout_lock,
        || true,
        3,
        Duration::from_millis(2),
    )
    .await;
    assert!(!timed_out.active);
}
