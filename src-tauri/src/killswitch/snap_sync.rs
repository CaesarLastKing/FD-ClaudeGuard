//! M-01：紧急熔断防火墙生效证据三态快照同步、HUD 文案生成与并发触发有界等待辅助模块。

use super::KillSwitchState;
use crate::killswitch::safety::read_rwlock_recover;
use crate::protocol::FD_ERR_KILL_SWITCH;
use crate::state::GuardSnapshot;
use std::sync::RwLock;
use std::time::{Duration, Instant};

/// 激活点统一收口：将 `KillSwitchState` 的 `active` 与防火墙实测生效证据同步至 `GuardSnapshot`
pub fn apply_killswitch_activated_to_snapshot(snap: &mut GuardSnapshot, ks: &KillSwitchState) {
    snap.kill_switch_active = ks.active;
    snap.kill_switch_firewall_applied = if ks.active {
        if ks.firewall_evidence_known {
            Some(ks.firewall_applied)
        } else {
            None
        }
    } else {
        None
    };
    if ks.active {
        snap.health_level = "danger".into();
        snap.status_label = "已自动熔断".into();
    }
}

/// 解除点统一收口：复位 `kill_switch_active = false` 与 `kill_switch_firewall_applied = None`
pub fn apply_killswitch_cleared_to_snapshot(snap: &mut GuardSnapshot) {
    snap.kill_switch_active = false;
    snap.kill_switch_firewall_applied = None;
}

/// 重算点统一收口：按 `state.killswitch` 当前状态同步（未激活必复位为 `None`，冷启动残留恢复态保持 `None`）
pub fn sync_killswitch_state_to_snapshot(snap: &mut GuardSnapshot, ks: &KillSwitchState) {
    if ks.active {
        snap.kill_switch_active = true;
        snap.kill_switch_firewall_applied = if ks.firewall_evidence_known {
            Some(ks.firewall_applied)
        } else {
            None
        };
        snap.health_level = "danger".into();
        snap.status_label = "已自动熔断".into();
    } else {
        snap.kill_switch_active = false;
        snap.kill_switch_firewall_applied = None;
    }
}

/// 按 `firewall_evidence_known` / `firewall_applied` 生成诚实的 HUD 事件行文案：
/// - `firewall_evidence_known == false`：「紧急熔断保护已生效」（不夸大 4 层也不误报未写入）
/// - `firewall_applied == true`：「已自动 4 层热熔断（防火墙已锁死出站）」
/// - `firewall_applied == false`：「紧急强杀与盯防已生效（防火墙未写入）」（绝不含「4 层」或「锁死/封锁出站」）
pub fn format_killswitch_hud_message(ks: &KillSwitchState, context_reason: Option<&str>) -> String {
    let status_clause = if !ks.firewall_evidence_known {
        "紧急熔断保护已生效"
    } else if ks.firewall_applied {
        "已自动 4 层热熔断（防火墙已锁死出站）"
    } else {
        "紧急强杀与盯防已生效（防火墙未写入）"
    };
    match context_reason.map(str::trim).filter(|s| !s.is_empty()) {
        Some(ctx) => format!("{ctx} · {status_clause}"),
        None => format!(
            "[{FD_ERR_KILL_SWITCH}] {status_clause}（掐断 {} 条连接）",
            ks.claude_connections_closed
        ),
    }
}

/// M-01：按真实 `KillSwitchState` 的防火墙实测证据生成系统通知 `(title, body)`。
/// 未激活（`!ks.active`）绝不宣称“已生效”；仅当 `active && firewall_evidence_known && firewall_applied` 时才允许出现「4 层」或「锁死出站」。
pub fn format_killswitch_alert_copy(
    ks: &KillSwitchState,
    scene_label: &str,
    fact_reason: &str,
) -> (String, String) {
    let scene = scene_label.trim();
    let fact = fact_reason.trim();
    if !ks.active {
        let title = if scene.is_empty() {
            "紧急熔断处理中".to_string()
        } else {
            format!("{scene}：紧急熔断处理中")
        };
        let body = if fact.is_empty() {
            "紧急熔断正在执行中，请稍候查看最新状态。".to_string()
        } else {
            format!("{fact}；紧急熔断正在执行中，请稍候查看最新状态。")
        };
        return (title, body);
    }
    if !ks.firewall_evidence_known {
        let title = if scene.is_empty() {
            "紧急熔断保护已生效".to_string()
        } else {
            format!("{scene}：紧急熔断保护已生效")
        };
        let body = if fact.is_empty() {
            format!("已强杀 Claude（{} 个）并开启防复活盯防。", ks.killed_processes)
        } else {
            fact.to_string()
        };
        return (title, body);
    }
    if ks.firewall_applied {
        let title = if scene.is_empty() {
            "已自动 4 层热熔断".to_string()
        } else {
            format!("{scene}：已自动 4 层热熔断")
        };
        let body = if fact.is_empty() {
            format!(
                "防火墙已锁死出站并掐断 {} 条连接、强杀 {} 个进程，恢复代理后再解除熔断。",
                ks.claude_connections_closed, ks.killed_processes
            )
        } else {
            format!("{fact}；已强杀 Claude 并锁死出站，恢复代理后再解除熔断。")
        };
        return (title, body);
    }
    let title = if scene.is_empty() {
        "紧急熔断降级生效（防火墙未写入）".to_string()
    } else {
        format!("{scene}：紧急熔断降级生效（防火墙未写入）")
    };
    let body = if fact.is_empty() {
        format!(
            "已掐断 {} 条连接、强杀 {} 个进程并开启防复活盯防，但防火墙未写入，请检查管理员权限或 Windows Defender 防火墙服务。",
            ks.claude_connections_closed, ks.killed_processes
        )
    } else {
        format!(
            "{fact}；已强杀 Claude（{} 个）并开启防复活盯防，但防火墙未写入，请检查管理员权限或 Windows Defender 防火墙服务。",
            ks.killed_processes
        )
    };
    (title, body)
}

/// 手动 `trigger_killswitch` 抢占原子锁失败时的有界异步轮询等待：
/// 等待并发执行中的熔断落定（在释放锁前已写妥 `state.killswitch`）后返回最新终态；超时记 `log_failure` 并返回当前快照。
pub async fn wait_for_inflight_killswitch_or_current<F>(
    ks_lock: &RwLock<KillSwitchState>,
    is_triggering_fn: F,
    max_polls: usize,
    poll_interval: Duration,
) -> KillSwitchState
where
    F: Fn() -> bool,
{
    let started = Instant::now();
    let mut released = false;
    for _ in 0..max_polls {
        if !is_triggering_fn() {
            released = true;
            break;
        }
        tokio::time::sleep(poll_interval).await;
    }
    if !released && is_triggering_fn() {
        crate::logger::log_failure(
            "killswitch",
            "trigger_wait_timeout",
            "timeout",
            Some(started.elapsed().as_millis() as u64),
            "等待并发熔断流程释放执行锁超时，返回当前熔断状态快照",
            None,
        );
    }
    read_rwlock_recover(ks_lock, "killswitch", "AppState.killswitch").clone()
}

#[cfg(test)]
#[path = "snap_sync_tests.rs"]
mod snap_sync_tests;
