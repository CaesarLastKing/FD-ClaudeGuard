//! C1（P1）：冷启动残留唤醒预阻断规则（`WakeWindow*` / `WakePreBlock*`）自愈清理。
//!
//! - 保留“`Wake*` 不得误置为永久熔断”的既有设计：仅在冷启动且无进行中唤醒流程时，
//!   自动只清理 `Wake*` 规则并复核留痕；
//! - 若清理失败（如权限不足）导致 `Wake*` 规则仍残留，返回 `CleanupFailed` 以便上层暴露可操作解除入口。

use crate::killswitch::{
    has_active_wake_rules, is_wake_recovery_active, set_wake_preblock_rule, KillSwitchState,
    FIREWALL_RULE_NAME,
};

/// C1：构造冷启动检测到残留防火墙阻断规则（永久 `BlockOut*` 或清理失败的 `Wake*`）时的同步熔断态
pub fn build_residual_firewall_killswitch_state(wake_cleanup_failed: bool) -> KillSwitchState {
    let reason = if wake_cleanup_failed {
        "冷启动检测到上次异常退出残留的唤醒临时防火墙规则（WakeWindow*）自动清理失败，Claude 出站可能仍被阻断；请点击「解除熔断并放行出站」或前往「一键网络急救」放行。".to_string()
    } else {
        "检测到上次熔断或升级重启前残留的 Windows 防火墙出站阻断规则仍在生效，已自动同步熔断态；确认网络健康后请点击「解除熔断并放行出站」。".to_string()
    };
    KillSwitchState {
        active: true,
        rule_name: FIREWALL_RULE_NAME.to_string(),
        target_exe: None,
        firewall_applied: true,
        claude_connections_closed: 0,
        killed_processes: 0,
        telemetry_cleared_bytes: 0,
        reason,
        updated_at: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        firewall_evidence_known: false,
    }
}

/// 冷启动残留 `Wake*` 规则自愈结果
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartupWakeCleanupOutcome {
    /// 当前存在进行中的唤醒恢复流程，严格跳过不干扰
    SkippedActiveWake,
    /// 未检测到残留的 `Wake*` 防火墙规则
    NoResidualWakeRules,
    /// 检测到残留 `Wake*` 规则并已自动清理、复核无残留（绝不置为永久熔断）
    Cleaned,
    /// 检测到残留 `Wake*` 规则，但自动清理失败或复核仍有残留（需向用户暴露可操作解除入口）
    CleanupFailed,
}

/// 可注入依赖的纯核心编排：冷启动且无活跃唤醒流程时，只清理 `Wake*` 规则并二次复核
pub(crate) fn cleanup_residual_wake_rules_on_startup_with<FActive, FHas, FRelease>(
    mut is_wake_active: FActive,
    mut has_wake_rules: FHas,
    mut release_wake_rules: FRelease,
) -> StartupWakeCleanupOutcome
where
    FActive: FnMut() -> bool,
    FHas: FnMut() -> bool,
    FRelease: FnMut() -> bool,
{
    if is_wake_active() {
        return StartupWakeCleanupOutcome::SkippedActiveWake;
    }
    if !has_wake_rules() {
        return StartupWakeCleanupOutcome::NoResidualWakeRules;
    }
    crate::logger::log_event(
        "WARN",
        "killswitch",
        "startup_residual_wake_rules_detected",
        None,
        "冷启动检测到上次异常退出残留的 WakeWindow*/WakePreBlock* 防火墙规则且当前无唤醒流程，开始自动定向清理",
        None,
    );
    let released_ok = release_wake_rules();
    let still_present = has_wake_rules();
    if released_ok && !still_present {
        crate::logger::log_event(
            "INFO",
            "killswitch",
            "startup_residual_wake_rules_cleaned",
            None,
            "冷启动已自动清理残留 WakeWindow*/WakePreBlock* 防火墙规则并复核通过（未误置永久熔断）",
            None,
        );
        StartupWakeCleanupOutcome::Cleaned
    } else {
        crate::logger::log_failure(
            "killswitch",
            "startup_residual_wake_cleanup_failed",
            "residual_rules",
            None,
            format!(
                "冷启动自动清理残留 WakeWindow* 防火墙规则失败（released_ok={released_ok}, still_present={still_present}），将暴露可操作解除入口"
            ),
            Some(serde_json::json!({
                "releasedOk": released_ok,
                "stillPresent": still_present,
            })),
        );
        StartupWakeCleanupOutcome::CleanupFailed
    }
}

/// 生产入口：冷启动定向清理残留 `Wake*` 规则（不触碰永久 `BlockOut*` 规则）
pub fn cleanup_residual_wake_rules_on_startup() -> StartupWakeCleanupOutcome {
    cleanup_residual_wake_rules_on_startup_with(
        is_wake_recovery_active,
        has_active_wake_rules,
        || set_wake_preblock_rule(false),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::killswitch::{bump_wake_rule_generation, current_wake_rule_generation};
    use crate::killswitch::safety::should_allow_gen_gated_release;
    use std::cell::Cell;

    #[test]
    fn c1_cleans_residual_wake_rules_on_cold_start_when_no_active_wake() {
        let residual = Cell::new(true);
        let release_calls = Cell::new(0usize);
        let outcome = cleanup_residual_wake_rules_on_startup_with(
            || false,
            || residual.get(),
            || {
                release_calls.set(release_calls.get() + 1);
                residual.set(false);
                true
            },
        );
        assert_eq!(outcome, StartupWakeCleanupOutcome::Cleaned);
        assert_eq!(release_calls.get(), 1);
        assert!(!residual.get());
    }

    #[test]
    fn c1_skips_cleanup_when_wake_recovery_is_active() {
        let release_calls = Cell::new(0usize);
        let outcome = cleanup_residual_wake_rules_on_startup_with(
            || true,
            || true,
            || {
                release_calls.set(release_calls.get() + 1);
                true
            },
        );
        assert_eq!(outcome, StartupWakeCleanupOutcome::SkippedActiveWake);
        assert_eq!(release_calls.get(), 0, "进行中的唤醒流程期间绝不得清理 Wake* 规则");
    }

    #[test]
    fn c1_reports_cleanup_failed_when_residual_persists_after_release() {
        // 即使 release 返回 true，但二次复核仍检测到残留，也必须按失败处理（禁 Fail-Open）
        let outcome_recheck_fail =
            cleanup_residual_wake_rules_on_startup_with(|| false, || true, || true);
        assert_eq!(outcome_recheck_fail, StartupWakeCleanupOutcome::CleanupFailed);

        // release 直接返回 false 也必须返回 CleanupFailed
        let outcome_release_fail =
            cleanup_residual_wake_rules_on_startup_with(|| false, || true, || false);
        assert_eq!(outcome_release_fail, StartupWakeCleanupOutcome::CleanupFailed);
    }

    #[test]
    fn c1_no_residual_wake_rules_is_noop() {
        let release_calls = Cell::new(0usize);
        let outcome = cleanup_residual_wake_rules_on_startup_with(
            || false,
            || false,
            || {
                release_calls.set(release_calls.get() + 1);
                true
            },
        );
        assert_eq!(outcome, StartupWakeCleanupOutcome::NoResidualWakeRules);
        assert_eq!(release_calls.get(), 0);
    }

    #[test]
    fn c1_bumping_wake_generation_invalidates_inflight_wake_writer() {
        let gen_before_quit = current_wake_rule_generation();
        let gen_after_quit = bump_wake_rule_generation();
        assert!(gen_after_quit > gen_before_quit);
        assert!(
            !should_allow_gen_gated_release(Some(gen_before_quit), gen_after_quit),
            "退出前推进唤醒世代号后，旧世代唤醒协程必须被拦截，防止退出清理后补写规则"
        );
    }

    #[test]
    fn c1_residual_state_distinguishes_wake_cleanup_failed_and_permanent_blockout() {
        let wake_ks = build_residual_firewall_killswitch_state(true);
        assert!(wake_ks.active);
        assert!(wake_ks.reason.contains("WakeWindow*") && wake_ks.reason.contains("一键网络急救"));
        let perm_ks = build_residual_firewall_killswitch_state(false);
        assert!(perm_ks.active);
        assert!(perm_ks.reason.contains("解除熔断并放行出站"));
    }
}
