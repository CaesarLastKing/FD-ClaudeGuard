/// 唤醒/切网预阻断恢复探测的精确阶段（消除黑箱日志并支持分级防误杀）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WakeProbeStage {
    Recovered,
    MihomoOffline,
    ConfigIncomplete,
    UnsafeNode,
    Probe204Timeout,
}

impl WakeProbeStage {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Recovered => "recovered",
            Self::MihomoOffline => "mihomo_offline",
            Self::ConfigIncomplete => "config_incomplete",
            Self::UnsafeNode => "unsafe_node",
            Self::Probe204Timeout => "probe_204_timeout",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WakeTimeoutAction {
    TriggerKillSwitch,
    WarnSlowAndRelease,
}

/// 纯函数：外层安全窗总超时（`tokio::time::timeout` 返回 `Err`）时的 Fail-Closed 阶段归因：
/// 仅当本轮已实时通过全部控制面校验并进入 204 测速才归因 `Probe204Timeout`，否则强制覆写 `MihomoOffline` 防旧状态逃逸
pub(crate) fn resolve_wake_timeout_outer_stage(round_control_plane_ok: bool) -> WakeProbeStage {
    if round_control_plane_ok {
        WakeProbeStage::Probe204Timeout
    } else {
        WakeProbeStage::MihomoOffline
    }
}

/// 纯函数：判定网卡/路由抖动事件是否允许启动纯网卡预阻断窗（P1-2 加固：若已有休眠或切网恢复安全窗运行中，严禁顶替、降级或无限续命）
#[allow(clippy::too_many_arguments)]
pub(crate) fn is_net_shift_preblock_eligible(
    manual_wake_event: bool,
    power_resumed_event: bool,
    wall_jump_secs: u64,
    wake_guard_enabled: bool,
    snap_procs_now: u32,
    snap_ks_active: bool,
    deep_audit_running: bool,
    wake_recovery_active: bool,
    cooldown_elapsed: bool,
) -> bool {
    manual_wake_event
        && !power_resumed_event
        && wall_jump_secs < 15
        && wake_guard_enabled
        && snap_procs_now > 0
        && !snap_ks_active
        && !deep_audit_running
        && !wake_recovery_active
        && cooldown_elapsed
}
