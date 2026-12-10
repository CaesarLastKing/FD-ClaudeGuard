pub mod account_audit;
pub mod config;
pub mod engines;
pub mod killswitch;
pub mod logger;
pub mod maintenance;
pub mod mihomo;
pub mod preflight;
pub mod process;
pub mod protocol;
pub mod rollback;
pub mod startup_audit;
pub mod state;
pub mod telemetry;
pub mod updater;
pub mod watchdog;

use crate::config::{
    default_config_path, load_config, save_config, should_start_hud_only, AppConfig,
    AppConfigPatch, MainWindowBounds, WindowPos,
};
use crate::killswitch::{
    auto_cut_severe_leaks_on, cleanup_all_guard_firewall_rules,
    close_all_live_claude_connections_on, close_mihomo_connection, get_live_claude_connections,
    get_live_claude_connections_on, has_active_guard_firewall_rules, has_active_wake_rules,
    release_killswitch, trigger_four_layer_killswitch,
    try_acquire_killswitch_trigger_lock, ClaudeConn, KillSwitchState,
};
use crate::maintenance::{
    backups_dir, clear_all_backups_in,
    create_manual_backup_snapshot, delete_backup_file_in, export_ai_diagnostic_bundle,
    list_backups_in, open_folder_and_select, preview_claude_cleanup_plan, restore_backup_file,
    BackupInfo, CleanupPlanPreview, DiagnosticBundleResult,
};
use crate::mihomo::{
    build_node_report, build_node_report_with_options, discover_endpoint, extract_proxy_group,
    fetch_configs, fetch_proxies_raw, fetch_proxy_group_now, get_deep_audit_progress,
    get_fresh_verified_record, invalidate_verified_node_record, is_blocked_node_name,
    is_deep_audit_cancelled, is_deep_audit_running, probe_single_node_deep_via_proxy_with_integrity,
    release_deep_audit_lock, request_cancel_deep_audit, reset_deep_audit_cancel,
    select_proxy_in_group, set_deep_audit_progress, try_acquire_deep_audit_lock,
    DeepAuditProgress, NodeReport,
};
use crate::preflight::{
    execute_fix_item, execute_one_click_fix_all, run_all_preflight_checks, BatchFixResult,
    FixResult,
};
use crate::process::{
    kill_claude_process_tree, list_claude_processes, KillHoldSnapshot, KillReport,
    KILL_HOLD_POLL_INTERVAL_MS,
};
use crate::protocol::{
    EVENT_DEDUP_WINDOW_MS, FD_ERR_KILL_SWITCH, FULL_AUDIT_INTERVAL_MS,
};
use crate::rollback::{
    inspect_rollback_status_cached, rollback_all_changes, rollback_single_item,
    run_network_emergency_rescue, NetworkRescueReport, RollbackActionReport, RollbackBatchReport,
    RollbackOverview,
};
use crate::startup_audit::{
    audit_windows_startup_items, is_windows_autostart_task_enabled,
    repair_autostart_task_power_settings_if_needed, sync_windows_autostart_task,
};
use crate::state::{
    AppState, CheckPart, CheckStatus, GuardSnapshot, HudEventLine, NavigatePayload,
    PreflightReport, StartupAuditReport,
};
use crate::watchdog::{
    claude_logs_fingerprint, collect_log_analysis, collect_log_analysis_with_acked,
    inspect_local_telemetry, LogEvent, LogStats, TelemetryInspection,
};
use crate::telemetry::{
    anonymous_install_short_id, build_anonymized_feedback_payload,
    build_fix_failed_telemetry_signature, flush_telemetry_events_if_enabled,
    submit_anonymous_feedback_report, telemetry_api_endpoint, FeedbackReportResult,
};
use serde::{Deserialize, Serialize};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant, SystemTime};
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{
    AppHandle, Emitter, Manager, PhysicalPosition, PhysicalSize, Size, State, WebviewUrl,
    WebviewWindowBuilder, WindowEvent,
};
use tauri_plugin_autostart::MacosLauncher;
use tauri_plugin_notification::NotificationExt;

const HUD_WIDTH: f64 = 250.0; // 238px 紧凑同心套环卡片 + 两侧 6px 留边
const HUD_EXPANDED_HEIGHT: f64 = 116.0;
const HUD_FOLDED_WIDTH: f64 = 100.0; // 88px 紧凑纯圆玻璃球 + 两侧 6px 留边
const HUD_FOLDED_HEIGHT: f64 = 100.0;
const HUD_SHELL_PADDING: f64 = 6.0;
const HUD_DOCK_OPEN_GAP: f64 = 0.0;
const HUD_CARD_PEEK: f64 = 10.0;
const HUD_ORB_PEEK: f64 = 12.0;
const HUD_SNAP_THRESHOLD: f64 = 14.0;
const HUD_RIGHT_MARGIN: f64 = 16.0;
const PREFLIGHT_CACHE_TTL_SECS: u64 = 6;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SwitchNodeResult {
    pub switched: bool,
    pub node_name: String,
    pub message: String,
    pub report: PreflightReport,
    pub snapshot: GuardSnapshot,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LogAnalysisReport {
    pub events: Vec<LogEvent>,
    pub stats: LogStats,
}

/// 计算主控制台窗口默认展开尺寸（理想 1380x860，异常小屏或高缩放下自动夹紧到显示器 90% 宽 x 88% 高防超界）
fn compute_main_window_default_size(
    monitor_logical_w: Option<f64>,
    monitor_logical_h: Option<f64>,
) -> (f64, f64) {
    let target_w = 1380.0_f64;
    let target_h = 860.0_f64;
    let w = match monitor_logical_w {
        Some(mw) if mw > 0.0 => target_w.min((mw * 0.90).floor()).max(960.0),
        _ => target_w,
    };
    let h = match monitor_logical_h {
        Some(mh) if mh > 0.0 => target_h.min((mh * 0.88).floor()).max(640.0),
        _ => target_h,
    };
    (w, h)
}

/// ND-02：Claude 运行中检测到非本工具主动发起的 `Claude-Fixed` 节点跳变（如机场订阅刷新回落或外部误切）分级处置
#[derive(Debug, Clone, PartialEq, Eq)]
enum UnexpectedNodeSwitchAction {
    /// 空闲态或本工具主动切换：允许按常规刷新锁定基线
    AllowBaselineUpdate,
    /// 运行中非预期同国变更（或未开自动熔断）：拒绝静默覆盖基线，立即告警并触发出口复核
    WarnAndAudit(String),
    /// 运行中跨国跳变或 24h 冷静期内非预期变更且已开自动熔断：立即 4 层热熔断防会话漂移
    HotKillSwitch(String),
}

/// ND-02 纯函数：判定运行中 `Claude-Fixed` 节点名变动是否属于非预期外部/订阅偷换
#[allow(clippy::too_many_arguments)]
fn evaluate_unexpected_runtime_node_switch(
    prev_node: &str,
    cur_node: &str,
    bg_claude_procs: u32,
    intentional_recent: bool,
    calm_24h: bool,
    auto_kill_switch: bool,
    deep_audit_running: bool,
    already_in_killswitch: bool,
) -> UnexpectedNodeSwitchAction {
    if bg_claude_procs == 0
        || intentional_recent
        || deep_audit_running
        || already_in_killswitch
        || prev_node.trim().is_empty()
        || cur_node.trim().is_empty()
        || prev_node == cur_node
    {
        return UnexpectedNodeSwitchAction::AllowBaselineUpdate;
    }

    let prev_cc = crate::mihomo::extract_region_code(prev_node);
    let cur_cc = crate::mihomo::extract_region_code(cur_node);
    let cross_country = prev_cc != "GL" && cur_cc != "GL" && prev_cc != cur_cc;

    if calm_24h {
        let msg = format!(
            "24h 冷静期保护：Claude 运行中检测到节点被外部/订阅刷新擅自变更（{prev_node} → {cur_node}），已拦截防漂移"
        );
        return if auto_kill_switch {
            UnexpectedNodeSwitchAction::HotKillSwitch(msg)
        } else {
            UnexpectedNodeSwitchAction::WarnAndAudit(msg)
        };
    }

    if cross_country {
        let msg = format!(
            "订阅更新或外部误切防线：Claude 运行中检测到节点跨国跳变（{prev_node} [{prev_cc}] → {cur_node} [{cur_cc}]），已拒绝静默放行"
        );
        return if auto_kill_switch {
            UnexpectedNodeSwitchAction::HotKillSwitch(msg)
        } else {
            UnexpectedNodeSwitchAction::WarnAndAudit(msg)
        };
    }

    UnexpectedNodeSwitchAction::WarnAndAudit(format!(
        "Claude 运行中检测到 Claude-Fixed 节点被外部/订阅更新变更（{prev_node} → {cur_node}），已拒绝静默覆盖基线并立即复核出口"
    ))
}

/// ND-02：记录本工具内显式主动切换的目标节点与时间戳（15 秒内豁免外部偷换告警）
static LAST_INTENTIONAL_NODE_SWITCH: std::sync::OnceLock<
    std::sync::Mutex<Option<(String, Instant)>>,
> = std::sync::OnceLock::new();

fn record_intentional_node_switch(node_name: &str) {
    let lock = LAST_INTENTIONAL_NODE_SWITCH.get_or_init(|| std::sync::Mutex::new(None));
    if let Ok(mut guard) = lock.lock() {
        *guard = Some((node_name.to_string(), Instant::now()));
    }
}

fn is_recent_intentional_node_switch(node_name: &str) -> bool {
    let lock = LAST_INTENTIONAL_NODE_SWITCH.get_or_init(|| std::sync::Mutex::new(None));
    if let Ok(guard) = lock.lock() {
        if let Some((ref target, ts)) = *guard {
            return target == node_name && ts.elapsed() <= Duration::from_secs(15);
        }
    }
    false
}

fn is_any_recent_intentional_node_switch() -> bool {
    let lock = LAST_INTENTIONAL_NODE_SWITCH.get_or_init(|| std::sync::Mutex::new(None));
    if let Ok(guard) = lock.lock() {
        if let Some((_, ts)) = *guard {
            return ts.elapsed() <= Duration::from_secs(18);
        }
    }
    false
}

/// v0.4.27：防裸奔入口分级决策原语（区分「真实裸奔致命红灯」与「单号待确认/脚本升级等软性黄灯」，杜绝重启后误杀正常 Claude 会话）
#[derive(Debug, Clone, PartialEq, Eq)]
enum AntiNakedLaunchAction {
    /// 全部必须项通过且代理在线，静默放行
    Allow,
    /// 仅存在软性提醒/待确认（无任何 Fail 且代理/TUN/规则/安全出口均健康），仅发温和预警提醒，绝不强杀或写防火墙封网
    WarnOnly(String),
    /// 存在真实裸奔致命风险（代理离线、任意必须项 Fail、或关键代理/出口命中直连/禁区/漂移），立即 4 层热熔断强杀
    HotKillSwitch(String),
}

fn evaluate_anti_naked_launch_action(
    report: Option<&PreflightReport>,
    snapshot: &GuardSnapshot,
) -> AntiNakedLaunchAction {
    if !snapshot.clash_online {
        return AntiNakedLaunchAction::HotKillSwitch("Clash 代理未在线".to_string());
    }
    let Some(rep) = report else {
        return if snapshot.must_passed < snapshot.must_total {
            AntiNakedLaunchAction::HotKillSwitch("首轮体检快照尚未就绪".to_string())
        } else {
            AntiNakedLaunchAction::Allow
        };
    };

    let mut fatal_reasons: Vec<String> = Vec::new();
    let mut soft_reasons: Vec<String> = Vec::new();

    for item in &rep.items {
        if item.part != CheckPart::Must || item.status == CheckStatus::Ok {
            continue;
        }
        if item.status == CheckStatus::Fail {
            fatal_reasons.push(format!("{}（红灯）", item.title));
            continue;
        }
        // P1-8：CheckStatus::Warn 严禁对拼接了用户节点名的 item.evidence 做裸子串匹配（防止 `🇺🇸US-DIRECT-IEPL` / `非禁区` 误杀）；
        // 仅依据结构化快照标志（node_down / node_drift_warn）与 item.summary 固定系统结论前缀判定是否升级致命拦截
        let is_core_net = matches!(
            item.id.as_str(),
            "node_proxy" | "node_group" | "node_tun" | "node_dns" | "node_geo"
        );
        let hits_structured_fatal = (item.id == "node_geo" && (snapshot.node_down || snapshot.node_drift_warn))
            || (is_core_net
                && (item.summary.contains("DRIFT DETECTED")
                    || item.summary.contains("代理未连接")
                    || item.summary.contains("代理离线")
                    || item.summary.contains("未运行")
                    || item.summary.contains("处于全局")
                    || item.summary.contains("处于直连")
                    || item.summary.contains("全局直连")
                    || item.summary.contains("禁区节点")
                    || item.summary.contains("落入禁区")
                    || item.summary.contains("无法连通")));
        if is_core_net && hits_structured_fatal {
            fatal_reasons.push(format!("{}（{}）", item.title, item.summary));
        } else {
            soft_reasons.push(item.title.clone());
        }
    }

    if !fatal_reasons.is_empty() {
        AntiNakedLaunchAction::HotKillSwitch(fatal_reasons.join("、"))
    } else if !soft_reasons.is_empty() {
        AntiNakedLaunchAction::WarnOnly(soft_reasons.join("、"))
    } else {
        AntiNakedLaunchAction::Allow
    }
}

/// v0.4.27：全仓唯一 Mihomo 写操作互斥原语——在任何改写策略组、切节点、热重载、急救或撤回前先取消并等待后台静默深测归位，
/// 彻底杜绝深测临时节点污染主策略组（如把「天悦云」误切到超时/限区探测节点）
async fn cancel_and_wait_deep_audit_idle() {
    MANUAL_NODE_SWITCH_GEN.fetch_add(1, Ordering::SeqCst);
    if is_deep_audit_running() {
        request_cancel_deep_audit();
        for _ in 0..20 {
            if !is_deep_audit_running() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(120)).await;
        }
    }
}

/// v0.4.27：构造冷启动检测到残留防火墙阻断规则时的同步熔断态（彻底消除「升级/重启后系统封着网、UI 却显示 12/12 全绿死锁」）
fn build_residual_firewall_killswitch_state() -> KillSwitchState {
    KillSwitchState {
        active: true,
        rule_name: crate::killswitch::FIREWALL_RULE_NAME.to_string(),
        target_exe: None,
        firewall_applied: true,
        claude_connections_closed: 0,
        killed_processes: 0,
        telemetry_cleared_bytes: 0,
        reason: "检测到上次熔断或升级重启前残留的 Windows 防火墙出站阻断规则仍在生效，已自动同步熔断态；确认网络健康后请点击「解除熔断并放行出站」。".to_string(),
        updated_at: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
    }
}

/// 若系统 Windows Defender 防火墙仍存在本工具永久熔断阻断规则（BlockOut*，严格排除临时 WakeWindow*）但内存熔断态为 false，
/// 立即同步为熔断态、挂载 Kill-Hold 事务锁并广播至前端
async fn sync_residual_killswitch_firewall_if_present(app: &AppHandle, state: &AppState) -> bool {
    let already_active = state
        .killswitch
        .read()
        .map(|k| k.active)
        .unwrap_or(false);
    if already_active {
        return true;
    }
    // P1-7：仅检查永久 BlockOut* 规则，排除唤醒临时 WakeWindow* 规则，彻底杜绝冷启动遇 NTP 跳变/唤醒窗口误置永久假熔断死锁
    let has_residual = tokio::task::spawn_blocking(
        crate::killswitch::has_active_permanent_block_firewall_rules,
    )
    .await
    .unwrap_or(false);
    if !has_residual {
        return false;
    }
    let ks = build_residual_firewall_killswitch_state();
    logger::log_warn(
        "killswitch",
        "冷启动检测到 Windows 防火墙仍存在残留 FDClaudeGuard_KillSwitch_BlockOut* 阻断规则，已自动拉齐为熔断态以提供「解除熔断并放行出站」入口",
    );
    if let Ok(mut guard) = state.killswitch.write() {
        *guard = ks.clone();
    }
    acquire_killswitch_tx_once(app, state, "检测到残留防火墙阻断规则，锁定防复活直到解除熔断");
    let snap_emit = if let Ok(mut snap) = state.snapshot.write() {
        snap.kill_switch_active = true;
        snap.health_level = "danger".into();
        snap.status_label = "防火墙阻断生效中".into();
        snap.hud_events.insert(
            0,
            HudEventLine {
                message: "检测到残留防火墙阻断规则，请点「解除熔断」放行 Claude".into(),
                time: chrono::Local::now().format("%H:%M").to_string(),
                level: "danger".into(),
                target_tab: "console".into(),
            },
        );
        snap.hud_events.truncate(4);
        Some(snap.clone())
    } else {
        None
    };
    if let Some(ref s) = snap_emit {
        emit_killswitch_and_snapshot(app, &ks, s);
    } else {
        let _ = app.emit("guard://killswitch", ks);
    }
    true
}

/// 持久化更新单号卫生锁已确认的唯一健康账号内部键（传入 None 即清空）
fn persist_confirmed_single_account_key(app: &AppHandle, state: &AppState, key: Option<String>) {
    let normalized = key
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    if let Ok(mut cfg) = state.config.write() {
        if cfg.confirmed_single_account_key != normalized {
            cfg.confirmed_single_account_key = normalized;
            let _ = save_config(&state.config_path, &cfg);
            let _ = app.emit("guard://config-changed", cfg.clone());
        }
    }
}

/// ND-03：日志网络断连突发滑窗追踪器（15 秒窗口内累计 >=2 次新增断连且满足 45 秒冷却即触发即时节点探活）
#[derive(Debug, Default)]
struct DisconnectBurstTracker {
    recent_hits: Vec<Instant>,
    last_probe_at: Option<Instant>,
}

impl DisconnectBurstTracker {
    fn record_and_should_probe(&mut self, hit_count: usize, now: Instant) -> bool {
        if hit_count == 0 {
            return false;
        }
        self.recent_hits
            .retain(|ts| now.saturating_duration_since(*ts) <= Duration::from_secs(15));
        for _ in 0..hit_count.min(8) {
            self.recent_hits.push(now);
        }
        if self.recent_hits.len() < 2 {
            return false;
        }
        if let Some(last) = self.last_probe_at {
            if now.saturating_duration_since(last) < Duration::from_secs(45) {
                return false;
            }
        }
        self.recent_hits.clear();
        self.last_probe_at = Some(now);
        true
    }
}

/// 运行中热熔断分级判定：区分「0ms 立即秒断」与「需事务锁互斥 + 800ms 二次复核确认的管道/TUN 瞬断」
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RuntimeKillSwitchTrigger {
    Immediate {
        reason_code: &'static str,
        reason: &'static str,
    },
    DebounceTransient {
        reason_code: &'static str,
        reason: &'static str,
    },
}

impl RuntimeKillSwitchTrigger {
    fn reason(self) -> &'static str {
        match self {
            Self::Immediate { reason, .. } | Self::DebounceTransient { reason, .. } => reason,
        }
    }
}

/// 纯函数：分类判定 Claude 运行中（bg_claude_procs > 0）代理突然失守的热熔断策略
/// - DIRECT 直连 / GLOBAL 脱组 / 切入禁区节点 -> 0ms 立即秒断
/// - 命名管道断开 / TUN 虚拟网卡瞬断 -> 需事务锁互斥 + 800ms 二次复核防重载订阅误杀
fn classify_runtime_killswitch_trigger(
    prev: &(bool, bool, String, String, String),
    cur: &(bool, bool, String, String, String),
    bg_claude_procs: u32,
    auto_kill_switch: bool,
    deep_audit_running: bool,
    already_in_killswitch: bool,
) -> Option<RuntimeKillSwitchTrigger> {
    // 严格防误杀红线：Claude 未运行、关闭自动熔断、后台深度核验期间、或已处于熔断态绝不触发
    if bg_claude_procs == 0 || !auto_kill_switch || deep_audit_running || already_in_killswitch {
        return None;
    }
    if cur.0 && cur.2.eq_ignore_ascii_case("direct") {
        return Some(RuntimeKillSwitchTrigger::Immediate {
            reason_code: "direct_mode",
            reason: "Claude 运行中检测到 Clash 切换为全局直连（DIRECT）模式，已自动 4 层热熔断",
        });
    }
    if cur.0
        && cur.2.eq_ignore_ascii_case("global")
        && !cur.3.is_empty()
        && !cur.3.eq_ignore_ascii_case("Claude-Fixed")
    {
        return Some(RuntimeKillSwitchTrigger::Immediate {
            reason_code: "global_escaped",
            reason: "Claude 运行中检测到 Clash GLOBAL 模式脱离 Claude-Fixed 策略组，已自动 4 层热熔断",
        });
    }
    if cur.0 && !cur.4.is_empty() && is_blocked_node_name(&cur.4) {
        return Some(RuntimeKillSwitchTrigger::Immediate {
            reason_code: "blocked_node",
            reason: "Claude 运行中检测到 Claude-Fixed 切入禁区节点，已自动 4 层热熔断",
        });
    }
    if prev.0 && !cur.0 {
        return Some(RuntimeKillSwitchTrigger::DebounceTransient {
            reason_code: "pipe_offline",
            reason: "Claude 运行中检测到 Clash Verge 离线 / 命名管道断开，已自动 4 层热熔断防退出回传 403",
        });
    }
    if (prev.1 || !prev.0) && cur.0 && !cur.1 {
        return Some(RuntimeKillSwitchTrigger::DebounceTransient {
            reason_code: "tun_disabled",
            reason: "Claude 运行中检测到 Clash TUN 虚拟网卡被关闭，已自动 4 层热熔断防裸连泄露",
        });
    }
    None
}

/// 方案 A+ 纯函数（P0 短路保护）：判定是否跳过已关闭本地 TCP 端口的 `discover_endpoint()` 探测、直接 0ms 视作离线
/// - 当上一拍在线、此前观测到已知 Mihomo 内核进程、此刻已知内核已全消失且无任何 Mihomo 命名管道残留时返回 `true`；
/// - 彻底避免 Windows Loopback TCP SYN 重传硬卡数秒拖垮 `<1ms` 内核退出唤醒与 0ms 秒断。
fn should_short_circuit_dead_kernel_endpoint_probe(
    saw_known_kernel_when_online: bool,
    was_online: bool,
    mihomo_kernel_alive: bool,
    has_mihomo_pipes: bool,
) -> bool {
    saw_known_kernel_when_online && was_online && !mihomo_kernel_alive && !has_mihomo_pipes
}

/// 方案 A+ 纯函数：判定 `pipe_offline` 瞬断是否可跳过 800ms 二次复核、直接 0ms 秒断
/// - 仅当故障为 `pipe_offline`、**此前在线时确实观测到已知 Mihomo 内核进程存活**、
///   此刻所有已知 Mihomo 内核进程均已消失（非重载订阅瞬断，亦防未知自定义客户端误杀）且不在事务锁期间时返回 `true`；
/// - 未知非白名单客户端、内核仍活着或 `tun_disabled` 均保留 800ms 二次复核防误杀。
fn should_skip_pipe_offline_debounce(
    reason_code: &str,
    saw_known_kernel_when_online: bool,
    mihomo_kernel_alive: bool,
    tx_locked: bool,
) -> bool {
    reason_code == "pipe_offline"
        && saw_known_kernel_when_online
        && !mihomo_kernel_alive
        && !tx_locked
}

/// 方案 A+ 纯函数：根据 Claude 是否运行、是否已熔断及代理是否在线，选择超轻量 Mihomo 配置哨兵轮询间隔（ms）
/// - Claude 运行中且未熔断且代理在线：300ms 高频哨兵（覆盖 DIRECT / 禁区节点 / 关 TUN 等 Mihomo 无 WS 推送的配置变更）
/// - 空闲态、已熔断态或已确认代理离线态（如关闭自动熔断后持续离线）：1000ms 低功耗周期，避免反复 300ms 读磁盘 YAML 与探测失败端口
fn select_radar_mihomo_poll_interval_ms(
    claude_procs_alive: bool,
    killswitch_active: bool,
    clash_online: bool,
) -> u64 {
    if claude_procs_alive && !killswitch_active && clash_online {
        300
    } else {
        1000
    }
}

/// 纯函数：判定 Claude 运行中（bg_claude_procs > 0）代理突然失守是否必须触发自动 4 层热熔断
/// 签名元组：(clash_online, tun_enable, clash_mode, global_now, claude_fixed_now)
#[cfg_attr(not(test), allow(dead_code))]
fn evaluate_runtime_killswitch_trigger(
    prev: &(bool, bool, String, String, String),
    cur: &(bool, bool, String, String, String),
    bg_claude_procs: u32,
    auto_kill_switch: bool,
    deep_audit_running: bool,
    already_in_killswitch: bool,
) -> Option<&'static str> {
    classify_runtime_killswitch_trigger(
        prev,
        cur,
        bg_claude_procs,
        auto_kill_switch,
        deep_audit_running,
        already_in_killswitch,
    )
    .map(RuntimeKillSwitchTrigger::reason)
}

/// 统一广播熔断状态与全局快照至主窗口与 HUD，确保触发与解除两端 100% 同步
fn emit_killswitch_and_snapshot(app: &AppHandle, ks: &KillSwitchState, snap: &GuardSnapshot) {
    let _ = app.emit("guard://killswitch", ks.clone());
    let _ = app.emit("guard://snapshot", snap.clone());
}

/// 同一轮未解除熔断的 (reasonCode, active) 60s 内最多推送 1 次原生通知
fn dispatch_killswitch_alert(
    app: &AppHandle,
    state: &AppState,
    reason_code: &str,
    active: bool,
    title: &str,
    body: &str,
) {
    let key = format!("ks:{reason_code}:{}", if active { 1 } else { 0 });
    let now = Instant::now();
    if let Ok(mut map) = state.alert_dedup.write() {
        // P2-5：淘汰超过 10 分钟的过期去重项，避免长时运行无限增长
        if map.len() > 64 {
            map.retain(|_, ts| ts.elapsed() < Duration::from_secs(600));
        }
        if let Some(prev) = map.get(&key) {
            if prev.elapsed() < Duration::from_secs(60) {
                return;
            }
        }
        map.insert(key.clone(), now);
    }
    logger::log_warn(
        "alert",
        format!("推送熔断原生通知 key={key} title={title}"),
    );
    let _ = app
        .notification()
        .builder()
        .title(title)
        .body(body)
        .show();
}

/// 解除熔断时立即重置熔断告警去重冷却，确保后续若再次发生真实故障能够第一时间推送通知
fn reset_killswitch_alert_dedup(state: &AppState) {
    if let Ok(mut map) = state.alert_dedup.write() {
        map.retain(|k, _| !k.starts_with("ks:") && !k.contains("killswitch"));
    }
}

/// 运行中预检完成后风险分级处置动作（A 级致命泄露自动 4 层热熔断；B 级非断链必须项醒目警示不清退；C 级建议项忽略）
#[derive(Debug, Clone, PartialEq, Eq)]
enum RuntimePreflightAction {
    None,
    HotKillSwitch(String),
    NotifyMustFail(Vec<String>),
}

/// 纯函数：根据完整预检报告对运行中的 Claude 执行 A/B/C 三级风险处置判定
fn evaluate_preflight_runtime_risk(
    report: &PreflightReport,
    clash_online: bool,
    bg_claude_procs: u32,
    auto_kill_switch: bool,
    deep_audit_running: bool,
    already_in_killswitch: bool,
) -> RuntimePreflightAction {
    if bg_claude_procs == 0 || deep_audit_running || already_in_killswitch {
        return RuntimePreflightAction::None;
    }

    let failed_must: Vec<&crate::state::PreflightItem> = report
        .items
        .iter()
        .filter(|i| i.part == crate::state::CheckPart::Must && i.status == crate::state::CheckStatus::Fail)
        .collect();
    if failed_must.is_empty() {
        return RuntimePreflightAction::None;
    }

    // A 级：致命代理/网络泄露硬故障（只要 Claude 运行中且开启自动熔断，立即 4 层热熔断 + 强杀清退 + 事务盯防）
    let mut level_a_reason: Option<String> = None;
    for item in &failed_must {
        match item.id.as_str() {
            "node_proxy" if !clash_online => {
                level_a_reason = Some(
                    "Claude 运行中预检确认代理引擎离线，已自动 4 层热熔断防裸连与退出回传 403".into(),
                );
                break;
            }
            "node_tun" => {
                level_a_reason = Some(
                    "Claude 运行中预检确认 Clash TUN 虚拟网卡未接管，已自动 4 层热熔断防裸连泄露".into(),
                );
                break;
            }
            "node_dns" => {
                level_a_reason = Some(
                    "Claude 运行中预检确认 Clash Fake-IP DNS 防泄漏失效，已自动 4 层热熔断".into(),
                );
                break;
            }
            "node_group" if item.is_kill_item => {
                level_a_reason = Some(format!(
                    "Claude 运行中预检确认策略组失守（{}），已自动 4 层热熔断",
                    item.summary
                ));
                break;
            }
            "node_geo" if item.is_kill_item => {
                level_a_reason = Some(format!(
                    "Claude 运行中实测出口落入高危/禁区（{}），已自动 4 层热熔断防封号",
                    item.summary
                ));
                break;
            }
            "sys_ipv6" if item.is_kill_item => {
                level_a_reason = Some(format!(
                    "Claude 运行中实测公网 IPv6 直连旁路泄漏（{}），已自动 4 层热熔断防暴露真实 IP",
                    item.summary
                ));
                break;
            }
            _ => {}
        }
    }

    if let Some(reason) = level_a_reason {
        if auto_kill_switch {
            return RuntimePreflightAction::HotKillSwitch(reason);
        }
        return RuntimePreflightAction::NotifyMustFail(
            failed_must.iter().map(|i| i.title.clone()).collect(),
        );
    }

    // B 级：非致命断链必须项（如 IPv6/定位/环境变量/单号锁/遥测等）——绝不静默强杀打断对话，推送醒目通知并由控制台横幅引导清退
    RuntimePreflightAction::NotifyMustFail(failed_must.iter().map(|i| i.title.clone()).collect())
}

/// 预检完成后统一执行运行中风险分级处置（复用在冷启动首检、手动复测、事件复检与 15 分钟全量巡检）
async fn apply_post_preflight_runtime_risk(
    app: &AppHandle,
    state: &AppState,
    report: &PreflightReport,
    snapshot: &mut GuardSnapshot,
    bg_claude_procs: u32,
) {
    let (auto_ks_on, anti_flush_on) = state
        .config
        .read()
        .map(|c| (c.auto_kill_switch, c.anti_upload_flush))
        .unwrap_or((true, true));
    let already_ks = state.killswitch.read().map(|k| k.active).unwrap_or(false);
    let action = evaluate_preflight_runtime_risk(
        report,
        snapshot.clash_online,
        bg_claude_procs,
        auto_ks_on,
        is_deep_audit_running(),
        already_ks,
    );

    match action {
        RuntimePreflightAction::None => {}
        RuntimePreflightAction::HotKillSwitch(reason) => {
            let Some(_ks_guard) = try_acquire_killswitch_trigger_lock() else {
                logger::log_warn("killswitch", "预检 A 级熔断跳过：已有并发熔断流程正在执行");
                return;
            };
            if state.killswitch.read().map(|k| k.active).unwrap_or(false) {
                return;
            }
            logger::log_event(
                "ERROR",
                "killswitch",
                "preflight_level_a_hot_killswitch",
                None,
                format!("预检命中 A 级致命泄露故障 ({bg_claude_procs} 个 Claude 进程存活): {reason}"),
                None,
            );
            acquire_killswitch_tx_once(app, state, "预检命中 A 级致命泄露故障热熔断防复活盯防");
            let ks = trigger_four_layer_killswitch(&reason, anti_flush_on).await;
            let live_procs_after_ks = tokio::task::spawn_blocking(|| {
                crate::process::list_claude_processes_fresh().len() as u32
            })
            .await
            .unwrap_or(0);
            if let Ok(mut guard) = state.killswitch.write() {
                *guard = ks.clone();
            }
            snapshot.kill_switch_active = true;
            snapshot.health_level = "danger".into();
            snapshot.status_label = "已自动熔断".into();
            snapshot.bg_claude_procs = live_procs_after_ks;
            snapshot.kill_hold_active = true;
            snapshot.kill_hold_tx_locked = true;
            snapshot.hud_events.insert(
                0,
                HudEventLine {
                    message: reason.clone(),
                    time: chrono::Local::now().format("%H:%M").to_string(),
                    level: "danger".into(),
                    target_tab: "console".into(),
                },
            );
            snapshot.hud_events.truncate(4);
            emit_killswitch_and_snapshot(app, &ks, snapshot);
            dispatch_killswitch_alert(
                app,
                state,
                "preflight_level_a",
                true,
                "致命网络/出口泄露：已自动 4 层热熔断",
                &reason,
            );
        }
        RuntimePreflightAction::NotifyMustFail(titles) => {
            let joined = titles.iter().take(3).cloned().collect::<Vec<_>>().join("、");
            let suffix = if titles.len() > 3 {
                format!(" 等 {} 项", titles.len())
            } else {
                String::new()
            };
            let body = format!(
                "Claude 当前有 {bg_claude_procs} 个进程运行中，但必须防护项未通过（{joined}{suffix}）；为防打断对话未静默强杀，建议前往控制台安全清退并修复。"
            );
            dispatch_native_alert(
                app,
                state,
                &format!("runtime_must_fail:{}", titles.join("|")),
                false,
                "FD Claude Guard 运行中必须项提醒",
                &body,
            );
        }
    }
}

/// 校验已持久化的主窗口几何边界是否合法且可见（防止多屏拔插 / DPI 切换导致窗口恢复到屏幕外不可见）
pub(crate) fn validate_main_window_bounds(
    bounds: MainWindowBounds,
    monitor_rects: &[(i32, i32, u32, u32)],
) -> Option<MainWindowBounds> {
    if bounds.width < 900 || bounds.height < 600 || bounds.width > 7680 || bounds.height > 4320 {
        return None;
    }
    if monitor_rects.is_empty() {
        return Some(bounds);
    }
    let bx1 = bounds.x as i64;
    let by1 = bounds.y as i64;
    let bx2 = bx1 + bounds.width as i64;
    let by2 = by1 + bounds.height as i64;
    // 顶部标题栏区域（高度前 80px）必须与任一可用显示器至少有 160x32 的可见交集，确保可拖拽找回
    let title_bottom = (by1 + 80).min(by2);
    let visible = monitor_rects.iter().any(|&(mx, my, mw, mh)| {
        let mx1 = mx as i64;
        let my1 = my as i64;
        let mx2 = mx1 + mw as i64;
        let my2 = my1 + mh as i64;
        let overlap_w = bx2.min(mx2) - bx1.max(mx1);
        let overlap_h = title_bottom.min(my2) - by1.max(my1);
        overlap_w >= 160 && overlap_h >= 32
    });
    if visible {
        Some(bounds)
    } else {
        None
    }
}

fn persist_main_window_bounds_debounced(app: &AppHandle, win: &tauri::WebviewWindow) {
    // P2-5：复用单任务防抖（拖拽 1000px 仅维持至多 1 个后台协程，静默合并为最终位置）
    struct PendingBoundsState {
        seq: u64,
        maximized: bool,
        pos_size: Option<(i32, i32, u32, u32)>,
    }
    static PENDING_BOUNDS: std::sync::OnceLock<std::sync::Mutex<PendingBoundsState>> =
        std::sync::OnceLock::new();
    static WORKER_ACTIVE: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);

    if win.is_minimized().unwrap_or(false) || !win.is_visible().unwrap_or(false) {
        return;
    }
    let maximized = win.is_maximized().unwrap_or(false);
    let pos_size = if maximized {
        None
    } else {
        match (win.outer_position(), win.inner_size()) {
            (Ok(p), Ok(s)) if s.width >= 900 && s.height >= 600 => Some((p.x, p.y, s.width, s.height)),
            _ => None,
        }
    };
    if !maximized && pos_size.is_none() {
        return;
    }

    let lock = PENDING_BOUNDS.get_or_init(|| {
        std::sync::Mutex::new(PendingBoundsState {
            seq: 0,
            maximized: false,
            pos_size: None,
        })
    });
    if let Ok(mut st) = lock.lock() {
        st.seq = st.seq.wrapping_add(1);
        st.maximized = maximized;
        st.pos_size = pos_size;
    } else {
        return;
    }

    if WORKER_ACTIVE.swap(true, Ordering::AcqRel) {
        return;
    }

    let app_handle = app.clone();
    tauri::async_runtime::spawn(async move {
        struct ResetActive;
        impl Drop for ResetActive {
            fn drop(&mut self) {
                WORKER_ACTIVE.store(false, Ordering::Release);
            }
        }
        let _reset = ResetActive;

        loop {
            let observed_seq = lock.lock().map(|s| s.seq).unwrap_or(0);
            tokio::time::sleep(Duration::from_millis(600)).await;
            let (cur_seq, cur_pos_size) = match lock.lock() {
                Ok(s) => (s.seq, s.pos_size),
                Err(_) => return,
            };
            if cur_seq != observed_seq {
                // 600ms 内仍有新的拖拽/缩放事件，继续防抖等待静止
                continue;
            }

            let state = app_handle.state::<AppState>();
            let cfg_path = state.config_path.clone();
            let cfg_to_save = if let Ok(mut cfg) = state.config.write() {
                let next_bounds = if let Some((x, y, width, height)) = cur_pos_size {
                    MainWindowBounds {
                        x,
                        y,
                        width,
                        height,
                        maximized: false,
                    }
                } else if let Some(prev) = cfg.main_window_bounds {
                    MainWindowBounds {
                        maximized: true,
                        ..prev
                    }
                } else {
                    break;
                };
                if cfg.main_window_bounds == Some(next_bounds) {
                    break;
                }
                cfg.main_window_bounds = Some(next_bounds);
                Some(cfg.clone())
            } else {
                None
            };
            if let Some(cfg_snap) = cfg_to_save {
                let _ = tokio::task::spawn_blocking(move || save_config(&cfg_path, &cfg_snap)).await;
            }
            // 落盘期间若又发生新移动则补一轮，否则退出
            let after_seq = lock.lock().map(|s| s.seq).unwrap_or(cur_seq);
            if after_seq == cur_seq {
                break;
            }
        }
    });
}

fn ensure_main_window(app: &AppHandle) -> Result<tauri::WebviewWindow, String> {
    if let Some(existing) = app.get_webview_window("main") {
        return Ok(existing);
    }

    let (mon_w, mon_h) = app
        .primary_monitor()
        .ok()
        .flatten()
        .map(|m| {
            let scale = m.scale_factor().max(1.0);
            let sz = m.size();
            (Some(sz.width as f64 / scale), Some(sz.height as f64 / scale))
        })
        .unwrap_or((None, None));
    let (init_w, init_h) = compute_main_window_default_size(mon_w, mon_h);

    let monitor_rects: Vec<(i32, i32, u32, u32)> = app
        .available_monitors()
        .unwrap_or_default()
        .into_iter()
        .map(|m| {
            let p = m.position();
            let s = m.size();
            (p.x, p.y, s.width, s.height)
        })
        .collect();

    let saved_bounds = app
        .try_state::<AppState>()
        .and_then(|st| st.config.read().ok().and_then(|c| c.main_window_bounds))
        .and_then(|b| validate_main_window_bounds(b, &monitor_rects));

    logger::log_info(
        "window",
        format!(
            "按需懒创建主控制台窗口 (main, default={init_w:.0}x{init_h:.0}, restored={})",
            saved_bounds.is_some()
        ),
    );
    let win = WebviewWindowBuilder::new(app, "main", WebviewUrl::App("index.html".into()))
        .title("FD Claude 安全启动器 (FD Claude Guard)")
        .inner_size(init_w, init_h)
        .min_inner_size(900.0, 600.0)
        .resizable(true)
        .decorations(false)
        .center()
        .visible(false)
        .build()
        .map_err(|e| format!("创建主控制台窗口失败: {e}"))?;

    if let Some(b) = saved_bounds {
        let _ = win.set_size(tauri::Size::Physical(tauri::PhysicalSize::new(
            b.width, b.height,
        )));
        let _ = win.set_position(tauri::Position::Physical(tauri::PhysicalPosition::new(
            b.x, b.y,
        )));
        if b.maximized {
            let _ = win.maximize();
        }
    }

    // 显式写入窗口图标（触发 Win32 WM_SETICON），确保动态创建的主窗口在任务栏与 Alt+Tab 立即显示最新图标
    if let Some(icon) = app.default_window_icon() {
        let _ = win.set_icon(icon.clone());
    }

    let w = win.clone();
    let app_for_events = app.clone();
    win.on_window_event(move |event| match event {
        WindowEvent::CloseRequested { api, .. } => {
            api.prevent_close();
            logger::log_info("window", "主控制台关闭请求已拦截，隐藏至系统托盘");
            let _ = w.hide();
        }
        WindowEvent::Resized(_) | WindowEvent::Moved(_) => {
            persist_main_window_bounds_debounced(&app_for_events, &w);
        }
        _ => {}
    });

    Ok(win)
}

/// 带 EVENT_DEDUP_WINDOW_MS (60489ms) 去重的系统原生高优/预警通知分发器
/// critical 级不可静音，即使悬浮窗隐藏也强制触发 Windows 原生通知
fn dispatch_native_alert(
    app: &AppHandle,
    state: &AppState,
    dedup_key: &str,
    critical: bool,
    title: &str,
    body: &str,
) {
    let notify_enabled = state
        .config
        .read()
        .map(|c| c.notify_enabled)
        .unwrap_or(true);

    if !critical && !notify_enabled {
        return;
    }

    let now = Instant::now();
    if let Ok(mut map) = state.alert_dedup.write() {
        if let Some(prev) = map.get(dedup_key) {
            if prev.elapsed().as_millis() < EVENT_DEDUP_WINDOW_MS as u128 {
                return;
            }
        }
        map.insert(dedup_key.to_string(), now);
    }

    logger::log_warn(
        "alert",
        format!("推送原生通知 critical={critical} key={dedup_key} title={title}"),
    );
    let _ = app
        .notification()
        .builder()
        .title(title)
        .body(body)
        .show();
}

#[tauri::command]
fn get_config(state: State<'_, AppState>) -> Result<AppConfig, String> {
    let guard = state
        .config
        .read()
        .map_err(|_| "读取配置锁失败".to_string())?;
    Ok(guard.clone())
}

/// 精简格式化配置变更摘要：仅输出真实发生变更的字段，避免 19 个 None 刷屏运行日志
fn format_config_patch_compact(patch: &AppConfigPatch) -> String {
    let mut parts: Vec<String> = Vec::new();
    if let Some(ref v) = patch.theme { parts.push(format!("theme={v}")); }
    if let Some(v) = patch.show_hud { parts.push(format!("show_hud={v}")); }
    if let Some(v) = patch.notify_enabled { parts.push(format!("notify_enabled={v}")); }
    if let Some(v) = patch.boot_start { parts.push(format!("boot_start={v}")); }
    if let Some(v) = patch.boot_hud_only { parts.push(format!("boot_hud_only={v}")); }
    if let Some(v) = patch.wake_preblock_guard { parts.push(format!("wake_preblock_guard={v}")); }
    if let Some(v) = patch.anti_naked_guard { parts.push(format!("anti_naked_guard={v}")); }
    if let Some(v) = patch.auto_kill_switch { parts.push(format!("auto_kill_switch={v}")); }
    if let Some(v) = patch.anti_upload_flush { parts.push(format!("anti_upload_flush={v}")); }
    if let Some(v) = patch.safe_exit_prompt { parts.push(format!("safe_exit_prompt={v}")); }
    if let Some(v) = patch.calm_24h { parts.push(format!("calm_24h={v}")); }
    if let Some(v) = patch.hud_pinned { parts.push(format!("hud_pinned={v}")); }
    if let Some(v) = patch.hud_folded { parts.push(format!("hud_folded={v}")); }
    if let Some(v) = patch.hud_edge_docked { parts.push(format!("hud_edge_docked={v}")); }
    if let Some(ref v) = patch.hud_dock_side { parts.push(format!("hud_dock_side={v}")); }
    if let Some(ref v) = patch.hud_position { parts.push(format!("hud_position=({},{})", v.x, v.y)); }
    if let Some(ref v) = patch.bound_primary_org_id { parts.push(format!("bound_primary_org_id={v:?}")); }
    if let Some(v) = patch.kill_hold_seconds { parts.push(format!("kill_hold_seconds={v}")); }
    if let Some(v) = patch.telemetry_tool_diag_enabled { parts.push(format!("telemetry_tool_diag={v}")); }
    if let Some(v) = patch.telemetry_claude_summary_enabled { parts.push(format!("telemetry_claude_summary={v}")); }
    if let Some(v) = patch.lock_cf_and_stripe_to_claude { parts.push(format!("lock_cf_and_stripe_to_claude={v}")); }
    if let Some(v) = patch.allow_tun_route_exclude { parts.push(format!("allow_tun_route_exclude={v}")); }
    if parts.is_empty() {
        "(无字段变更)".into()
    } else {
        parts.join(", ")
    }
}

fn apply_config_patch_in_memory_and_windows(
    app: &AppHandle,
    state: &AppState,
    patch: AppConfigPatch,
    patch_summary: &str,
) -> Result<(AppConfig, bool), String> {
    let show_hud_changed = patch.show_hud;
    let hud_pinned_changed = patch.hud_pinned;
    let hud_folded_changed = patch.hud_folded;
    let hud_docked_changed = patch.hud_edge_docked;

    let (prev_telemetry_enabled, updated) = {
        let mut guard = state
            .config
            .write()
            .map_err(|_| "写入配置锁失败".to_string())?;
        let prev = guard.telemetry_tool_diag_enabled;
        guard.apply_patch(patch);
        (prev, guard.clone())
    };

    if let Some(show) = show_hud_changed {
        if let Some(hud) = app.get_webview_window("hud") {
            if show {
                if updated.hud_edge_docked {
                    apply_hud_edge_dock(app, &updated, true, false, false, false);
                } else {
                    apply_hud_fold_size(app, updated.hud_folded);
                }
                let _ = hud.show();
            } else {
                let _ = hud.hide();
            }
        }
    }

    if let Some(pinned) = hud_pinned_changed {
        if let Some(hud) = app.get_webview_window("hud") {
            let _ = hud.set_always_on_top(pinned);
        }
    }
    if let Some(folded) = hud_folded_changed {
        if updated.hud_edge_docked {
            let expanded = state.hud_dock_expanded.load(Ordering::SeqCst);
            apply_hud_edge_dock(app, &updated, true, expanded, false, false);
        } else {
            apply_hud_fold_size(app, folded);
        }
    }
    if let Some(docked) = hud_docked_changed {
        apply_hud_edge_dock(app, &updated, docked, false, true, false);
    }

    if let Ok(mut snap) = state.snapshot.write() {
        let has_24h = snap.triggered_playbook_ids.iter().any(|id| id == "pb_24h");
        if updated.calm_24h && !has_24h {
            snap.triggered_playbook_ids.push("pb_24h".to_string());
        } else if !updated.calm_24h && has_24h {
            snap.triggered_playbook_ids.retain(|id| id != "pb_24h");
        }
        let _ = app.emit("guard://snapshot", snap.clone());
    }

    let _ = app.emit("guard://config-changed", updated.clone());
    logger::log_info("config", format!("配置已更新并持久化: {patch_summary}"));
    Ok((updated, prev_telemetry_enabled))
}

fn maybe_trigger_start_heartbeat_after_enable(
    state: &AppState,
    prev_telemetry_enabled: bool,
    updated: &AppConfig,
) {
    // 若用户在运行中将脱敏诊断与心跳开关从关闭切为开启，且当前自检必须项已全绿，则按同一事件入口补发一次 start 心跳
    if !prev_telemetry_enabled && updated.telemetry_tool_diag_enabled {
        if let Ok(snap) = state.snapshot.read() {
            let clash_port = if snap.clash_online && snap.clash_port > 0 {
                Some(snap.clash_port)
            } else {
                None
            };
            crate::telemetry::trigger_start_heartbeat_if_preflight_passed(
                true,
                clash_port,
                snap.must_passed,
                snap.must_total,
            );
        }
    }
}

fn maybe_spawn_clash_rules_sync_on_config_change(
    app: &AppHandle,
    updated: &AppConfig,
    need_sync_clash_rules: bool,
) {
    if !need_sync_clash_rules {
        return;
    }
    let cfg_for_sync = updated.clone();
    let app_for_sync = app.clone();
    tauri::async_runtime::spawn(async move {
        match crate::preflight::sync_clash_rules_for_config(&cfg_for_sync).await {
            Ok(Some(note)) => {
                logger::log_info("rules", format!("策略配置变更已热同步至 Clash ({note})"));
                spawn_background_preflight_refresh(app_for_sync, "配置变更热同步 Clash 规则后刷新");
            }
            Ok(None) => {}
            Err(err) => {
                logger::log_warn("rules", format!("策略配置变更同步 Clash 规则失败: {err}"));
            }
        }
    });
}

fn update_config_inner(
    app: AppHandle,
    state: State<'_, AppState>,
    patch: AppConfigPatch,
) -> Result<AppConfig, String> {
    let boot_changed = patch.boot_start;
    let need_sync_clash_rules =
        patch.allow_tun_route_exclude.is_some() || patch.lock_cf_and_stripe_to_claude.is_some();
    let patch_summary = format_config_patch_compact(&patch);

    // 若涉及开机自启变更，先通过 Windows 高权限计划任务真实注册/卸载，失败立即报错绝不静默假成功
    if let Some(enable) = boot_changed {
        if let Err(err) = sync_windows_autostart_task(enable) {
            logger::log_warn("autostart", format!("同步 Windows 高权限开机自启计划任务失败: {err}"));
            return Err(err);
        }
    }

    let (updated, prev_telemetry_enabled) =
        apply_config_patch_in_memory_and_windows(&app, &state, patch, &patch_summary)?;
    save_config(&state.config_path, &updated)?;
    maybe_spawn_clash_rules_sync_on_config_change(&app, &updated, need_sync_clash_rules);
    maybe_trigger_start_heartbeat_after_enable(&state, prev_telemetry_enabled, &updated);
    Ok(updated)
}

/// 唯一窗口级权限隔离守卫：除显式登记的悬浮窗（hud）只读/窗控命令外，
/// 全部系统改写、防火墙、规则同步、进程强杀、备份清理与外链操作仅允许 `main` 主窗口调用。
fn ensure_main_window_caller(window: &tauri::WebviewWindow, cmd: &str) -> Result<(), String> {
    if window.label() != "main" {
        return Err(format!("安全拦截：仅主控制台窗口允许执行操作 ({cmd})"));
    }
    Ok(())
}

#[tauri::command]
async fn update_config(
    window: tauri::WebviewWindow,
    app: AppHandle,
    state: State<'_, AppState>,
    patch: AppConfigPatch,
) -> Result<AppConfig, String> {
    ensure_main_window_caller(&window, "update_config")?;
    let boot_changed = patch.boot_start;
    let need_sync_clash_rules =
        patch.allow_tun_route_exclude.is_some() || patch.lock_cf_and_stripe_to_claude.is_some();
    let patch_summary = format_config_patch_compact(&patch);

    // P1-10：开机自启 schtasks/PowerShell 与配置文件落盘全部移入 spawn_blocking，绝不阻塞 WebView2 UI 主线程
    if let Some(enable) = boot_changed {
        let sync_res = tokio::task::spawn_blocking(move || sync_windows_autostart_task(enable))
            .await
            .map_err(|e| format!("开机自启同步线程异常: {e}"))?;
        if let Err(err) = sync_res {
            logger::log_warn("autostart", format!("同步 Windows 高权限开机自启计划任务失败: {err}"));
            return Err(err);
        }
    }

    let (updated, prev_telemetry_enabled) =
        apply_config_patch_in_memory_and_windows(&app, &state, patch, &patch_summary)?;
    let cfg_path = state.config_path.clone();
    let cfg_to_save = updated.clone();
    tokio::task::spawn_blocking(move || save_config(&cfg_path, &cfg_to_save))
        .await
        .map_err(|e| format!("配置落盘线程异常: {e}"))??;
    maybe_spawn_clash_rules_sync_on_config_change(&app, &updated, need_sync_clash_rules);
    maybe_trigger_start_heartbeat_after_enable(&state, prev_telemetry_enabled, &updated);
    Ok(updated)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CustomDomainUpdateResult {
    pub domain: String,
    pub action: String,
    pub message: String,
    pub config: AppConfig,
}

/// ND-05：从「未收录新域雷达」一键将新发现的外部域名锁入 Claude-Fixed、加入 REJECT 拦截，或从自定义列表移除，并即时同步 Clash 规则
#[tauri::command]
async fn manage_custom_claude_domain(
    window: tauri::WebviewWindow,
    app: AppHandle,
    state: State<'_, AppState>,
    domain: String,
    action: String,
) -> Result<CustomDomainUpdateResult, String> {
    ensure_main_window_caller(&window, "manage_custom_claude_domain")?;
    let act = action.trim().to_ascii_lowercase();
    if !matches!(act.as_str(), "claude_fixed" | "reject" | "remove") {
        return Err("不支持的操作类型，仅允许 claude_fixed / reject / remove".into());
    }
    let norm = crate::mihomo::normalize_and_validate_custom_domain(&domain, &act)?;

    let mut removed_rules: Vec<String> = Vec::new();
    let (prev_cfg, updated_cfg) = {
        let mut guard = state
            .config
            .write()
            .map_err(|_| "写入配置锁失败".to_string())?;
        let prev = guard.clone();
        let had_claude = guard.custom_claude_domains.iter().any(|d| d == &norm);
        let had_reject = guard.custom_reject_domains.iter().any(|d| d == &norm);
        guard.custom_claude_domains.retain(|d| d != &norm);
        guard.custom_reject_domains.retain(|d| d != &norm);

        match act.as_str() {
            "claude_fixed" => {
                if had_reject {
                    removed_rules.push(format!("DOMAIN-SUFFIX,{norm},REJECT"));
                }
                guard.custom_claude_domains.push(norm.clone());
            }
            "reject" => {
                if had_claude {
                    removed_rules.push(format!("DOMAIN-SUFFIX,{norm},Claude-Fixed"));
                }
                guard.custom_reject_domains.push(norm.clone());
            }
            "remove" => {
                if had_claude {
                    removed_rules.push(format!("DOMAIN-SUFFIX,{norm},Claude-Fixed"));
                }
                if had_reject {
                    removed_rules.push(format!("DOMAIN-SUFFIX,{norm},REJECT"));
                }
            }
            _ => {}
        }
        (prev, guard.clone())
    };

    // P2-2：先同步 Clash 规则再落盘；若同步失败则立即回滚内存配置，杜绝“前端以为写入成功但 Clash 实际未生效”的配置漂移
    let sync_note = match crate::preflight::sync_clash_rules_for_config_with_removed(
        &updated_cfg,
        &removed_rules,
    )
    .await
    {
        Ok(note) => note,
        Err(err) => {
            if let Ok(mut guard) = state.config.write() {
                *guard = prev_cfg;
            }
            return Err(format!("同步 Clash 规则失败，已自动回滚自定义域名配置: {err}"));
        }
    };
    let cfg_path = state.config_path.clone();
    let cfg_to_save = updated_cfg.clone();
    if let Err(err) = tokio::task::spawn_blocking(move || save_config(&cfg_path, &cfg_to_save))
        .await
        .map_err(|e| format!("配置落盘线程异常: {e}"))
        .and_then(|r| r)
    {
        if let Ok(mut guard) = state.config.write() {
            *guard = prev_cfg;
        }
        return Err(err);
    }
    let _ = app.emit("guard://config-changed", updated_cfg.clone());

    let action_desc = match act.as_str() {
        "claude_fixed" => format!("已将「{norm}」锁入 Claude-Fixed 专用组"),
        "reject" => format!("已将「{norm}」加入 REJECT 遥测拦截清单"),
        _ => format!("已将「{norm}」从自定义域名规则移除"),
    };
    let message = match sync_note {
        Some(n) => format!("{action_desc}，并已即时同步 Clash 规则（{n}）。"),
        None => format!("{action_desc}；待首次写入 Claude-Fixed 规则时自动生效。"),
    };
    logger::log_info("rules", &message);

    Ok(CustomDomainUpdateResult {
        domain: norm,
        action: act,
        message,
        config: updated_cfg,
    })
}

#[tauri::command]
async fn sync_clash_rule_policy(
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
) -> Result<String, String> {
    ensure_main_window_caller(&window, "sync_clash_rule_policy")?;
    let cfg = state
        .config
        .read()
        .map_err(|_| "读取配置锁失败".to_string())?
        .clone();
    let msg = crate::preflight::sync_clash_rules_for_config(&cfg).await?;
    Ok(msg.unwrap_or_else(|| {
        if cfg.lock_cf_and_stripe_to_claude {
            "配置已保存；待首次在控制台写入 Claude-Fixed 规则时自动生效。".into()
        } else {
            "配置已保存；已取消 CF 盾与 Stripe 同步锁定。".into()
        }
    }))
}

/// 读取 Windows「辅助功能 → 文本大小」缩放倍率（HKCU\Software\Microsoft\Accessibility\TextScaleFactor）
/// WebView2 会将该倍率叠加到页面整体缩放上，而 Win32/Tauri 的 scale_factor() 仅返回显示器 DPI 倍率，
/// 若不叠乘，100% DPI + 130% 文本大小时悬浮窗会被裁切约 25% 宽度与高度。
#[cfg(windows)]
fn read_windows_text_scale_factor() -> f64 {
    use winreg::enums::HKEY_CURRENT_USER;
    use winreg::RegKey;
    RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey("Software\\Microsoft\\Accessibility")
        .ok()
        .and_then(|k| k.get_value::<u32, _>("TextScaleFactor").ok())
        .map(|pct| (pct as f64) / 100.0)
        .filter(|s| *s >= 1.0 && *s <= 2.5)
        .unwrap_or(1.0)
}

#[cfg(not(windows))]
fn read_windows_text_scale_factor() -> f64 {
    1.0
}

/// 计算悬浮窗真实有效缩放倍率：综合显示器 DPI、Windows 文本大小倍率与前端 devicePixelRatio
fn effective_hud_scale(hud: &tauri::WebviewWindow, reported_dpr: Option<f64>) -> f64 {
    let display_scale = hud
        .scale_factor()
        .ok()
        .filter(|s| *s > 0.5 && *s <= 4.0)
        .unwrap_or(1.0);
    let os_combined = display_scale * read_windows_text_scale_factor();
    let dpr = reported_dpr
        .filter(|d| d.is_finite() && *d > 0.5 && *d <= 4.0)
        .unwrap_or(1.0);
    os_combined.max(dpr)
}

/// 高 DPI + Windows 文本缩放安全窗口尺寸设置：杜绝 125%/150%/200% DPI 及文本大小缩放裁切
fn set_hud_physical_size(
    hud: &tauri::WebviewWindow,
    logical_w: f64,
    logical_h: f64,
    reported_dpr: Option<f64>,
) -> Result<(), String> {
    let scale = effective_hud_scale(hud, reported_dpr);
    let phys_w = (logical_w * scale).ceil().max(20.0) as u32;
    let phys_h = (logical_h * scale).ceil().max(64.0) as u32;
    hud.set_size(Size::Physical(PhysicalSize::new(phys_w, phys_h)))
        .map_err(|e| format!("调整悬浮窗物理尺寸失败: {e}"))
}

#[tauri::command]
fn resize_hud_height(
    app: AppHandle,
    state: State<'_, AppState>,
    height: f64,
    width: Option<f64>,
    dpr: Option<f64>,
) -> Result<(), String> {
    // 贴边收起耳标态不覆盖耳标高度
    let docked = state
        .config
        .read()
        .map(|c| c.hud_edge_docked)
        .unwrap_or(false);
    if docked {
        return Ok(());
    }
    let clamped_w = width.unwrap_or(HUD_WIDTH).clamp(96.0, 460.0);
    let clamped_h = height.clamp(80.0, 520.0);
    if let Some(hud) = app.get_webview_window("hud") {
        set_hud_physical_size(&hud, clamped_w, clamped_h, dpr)?;
    }
    Ok(())
}

/// 显示器物理矩形
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct MonitorRect {
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
}

/// 探测当前显示器左/右两侧是否为无相邻显示器的物理外边缘
pub(crate) fn detect_outer_edges(current: MonitorRect, all: &[MonitorRect]) -> (bool, bool) {
    let mut left_outer = true;
    let mut right_outer = true;
    let cur_r = current.x + current.w;
    let cur_b = current.y + current.h;

    for &m in all {
        if m == current {
            continue;
        }
        let m_r = m.x + m.w;
        let m_b = m.y + m.h;
        let y_overlap = cur_b.min(m_b) > current.y.max(m.y);
        if !y_overlap {
            continue;
        }
        if m.x < current.x && (m_r - current.x).abs() <= 16 {
            left_outer = false;
        }
        if m_r > cur_r && (m.x - cur_r).abs() <= 16 {
            right_outer = false;
        }
    }
    (left_outer, right_outer)
}

/// 计算靠边展开与半隐露出状态的窗口物理 X 坐标（保持窗口尺寸固定不变）
pub(crate) fn compute_dock_x_positions(
    mon: MonitorRect,
    win_w: i32,
    peek_px: i32,
    open_gap_px: i32,
    side: &str,
) -> (i32, i32) {
    if side == "left" {
        let open_x = mon.x + open_gap_px;
        let peek_x = mon.x - win_w + peek_px;
        (open_x, peek_x)
    } else {
        let open_x = mon.x + mon.w - win_w - open_gap_px;
        let peek_x = mon.x + mon.w - peek_px;
        (open_x, peek_x)
    }
}

/// 判定拖拽松手后是否触发物理外边缘自动吸附（仅限无邻接副屏的外边缘，杜绝双屏交界误吸）
pub(crate) fn detect_drag_snap_side(
    win_x: i32,
    win_w: i32,
    mon: MonitorRect,
    left_outer: bool,
    right_outer: bool,
    threshold_px: i32,
) -> Option<&'static str> {
    let win_r = win_x + win_w;
    let mon_r = mon.x + mon.w;
    let near_right = right_outer && win_r >= mon_r - threshold_px;
    let near_left = left_outer && win_x <= mon.x + threshold_px;
    match (near_left, near_right) {
        (true, false) => Some("left"),
        (false, true) => Some("right"),
        (true, true) => {
            let dl = (win_x - mon.x).abs();
            let dr = (mon_r - win_r).abs();
            if dl <= dr { Some("left") } else { Some("right") }
        }
        (false, false) => None,
    }
}

#[cfg(windows)]
fn is_left_mouse_button_down() -> bool {
    #[link(name = "user32")]
    extern "system" {
        fn GetAsyncKeyState(vkey: i32) -> i16;
    }
    unsafe { GetAsyncKeyState(0x01) < 0 }
}

#[cfg(not(windows))]
fn is_left_mouse_button_down() -> bool {
    false
}

#[cfg(windows)]
fn get_cursor_physical_pos() -> Option<(i32, i32)> {
    use windows_sys::Win32::Foundation::POINT;
    use windows_sys::Win32::UI::WindowsAndMessaging::GetCursorPos;
    let mut pt = POINT { x: 0, y: 0 };
    let ok = unsafe { GetCursorPos(&mut pt) };
    if ok != 0 {
        Some((pt.x, pt.y))
    } else {
        None
    }
}

#[cfg(not(windows))]
fn get_cursor_physical_pos() -> Option<(i32, i32)> {
    None
}

fn ensure_hud_physical_size_if_needed(
    hud: &tauri::WebviewWindow,
    logical_w: f64,
    logical_h: f64,
) -> (i32, i32, f64) {
    let scale = effective_hud_scale(hud, None);
    let target_w = (logical_w * scale).ceil().max(20.0) as u32;
    let target_h = (logical_h * scale).ceil().max(64.0) as u32;
    let needs_resize = match hud.outer_size() {
        Ok(cur) => cur.width.abs_diff(target_w) > 2 || cur.height.abs_diff(target_h) > 2,
        Err(_) => true,
    };
    if needs_resize {
        let _ = set_hud_physical_size(hud, logical_w, logical_h, None);
    }
    (target_w as i32, target_h as i32, scale)
}

fn resolve_hud_monitors(hud: &tauri::WebviewWindow) -> Option<(MonitorRect, Vec<MonitorRect>)> {
    let all: Vec<MonitorRect> = hud
        .available_monitors()
        .unwrap_or_default()
        .into_iter()
        .map(|m| MonitorRect {
            x: m.position().x,
            y: m.position().y,
            w: m.size().width as i32,
            h: m.size().height as i32,
        })
        .collect();
    let cur = hud
        .current_monitor()
        .ok()
        .flatten()
        .or_else(|| hud.primary_monitor().ok().flatten())
        .map(|m| MonitorRect {
            x: m.position().x,
            y: m.position().y,
            w: m.size().width as i32,
            h: m.size().height as i32,
        })
        .or_else(|| all.first().copied())?;
    let all_list = if all.is_empty() { vec![cur] } else { all };
    Some((cur, all_list))
}

fn resolve_dock_target(
    cur: MonitorRect,
    all: &[MonitorRect],
    preferred_side: &str,
) -> (MonitorRect, &'static str) {
    let side = if preferred_side == "left" { "left" } else { "right" };
    let (left_outer, right_outer) = detect_outer_edges(cur, all);
    if (side == "left" && left_outer) || (side == "right" && right_outer) {
        return (cur, side);
    }
    // 当前屏该侧贴着副屏时，寻找同一方向（垂直有重叠）的最外侧显示器，避免推入邻屏穿帮
    let mut best: Option<MonitorRect> = None;
    for &m in all {
        let y_overlap = (cur.y + cur.h).min(m.y + m.h) > cur.y.max(m.y);
        if !y_overlap {
            continue;
        }
        let (ml, mr) = detect_outer_edges(m, all);
        if side == "right" && mr {
            if best.is_none_or(|b| m.x + m.w > b.x + b.w) {
                best = Some(m);
            }
        } else if side == "left" && ml
            && best.is_none_or(|b| m.x < b.x) {
                best = Some(m);
            }
    }
    if let Some(m) = best {
        return (m, side);
    }
    if side == "right" && left_outer {
        return (cur, "left");
    }
    if side == "left" && right_outer {
        return (cur, "right");
    }
    (cur, side)
}

fn animate_hud_x_to(app: &AppHandle, target_x: i32, fixed_y: i32, duration_ms: u64) {
    let Some(hud) = app.get_webview_window("hud") else {
        return;
    };
    let seq = app
        .try_state::<AppState>()
        .map(|st| st.hud_dock_anim_seq.fetch_add(1, Ordering::SeqCst) + 1)
        .unwrap_or(1);

    let start_x = hud
        .outer_position()
        .map(|p| p.x)
        .unwrap_or(target_x);

    if duration_ms == 0 || (target_x - start_x).abs() <= 1 {
        if let Some(st) = app.try_state::<AppState>() {
            st.hud_dock_animating.store(true, Ordering::SeqCst);
        }
        let _ = hud.set_position(PhysicalPosition::new(target_x, fixed_y));
        if let Some(st) = app.try_state::<AppState>() {
            st.hud_dock_animating.store(false, Ordering::SeqCst);
        }
        return;
    }

    if let Some(st) = app.try_state::<AppState>() {
        st.hud_dock_animating.store(true, Ordering::SeqCst);
    }

    let app_clone = app.clone();
    std::thread::spawn(move || {
        let start = Instant::now();
        let total = Duration::from_millis(duration_ms);
        loop {
            let current_seq = app_clone
                .try_state::<AppState>()
                .map(|st| st.hud_dock_anim_seq.load(Ordering::SeqCst))
                .unwrap_or(seq);
            if current_seq != seq {
                // 已被更新动画抢占，由新动画接管状态
                return;
            }
            let elapsed = start.elapsed();
            let t = (elapsed.as_secs_f64() / total.as_secs_f64()).clamp(0.0, 1.0);
            let eased = 1.0 - (1.0 - t).powi(3);
            let cur_x = (start_x as f64 + (target_x - start_x) as f64 * eased).round() as i32;
            if let Some(win) = app_clone.get_webview_window("hud") {
                let _ = win.set_position(PhysicalPosition::new(cur_x, fixed_y));
            } else {
                break;
            }
            if t >= 1.0 {
                break;
            }
            std::thread::sleep(Duration::from_millis(12));
        }

        if let Some(win) = app_clone.get_webview_window("hud") {
            let _ = win.set_position(PhysicalPosition::new(target_x, fixed_y));
        }
        std::thread::sleep(Duration::from_millis(30));
        if let Some(st) = app_clone.try_state::<AppState>() {
            if st.hud_dock_anim_seq.load(Ordering::SeqCst) == seq {
                st.hud_dock_animating.store(false, Ordering::SeqCst);
            }
        }
    });
}

/// 判定物理光标是否仍在靠边悬浮窗热区内（含向停靠屏幕物理边缘延伸的桥接带，杜绝边缘振荡）
fn is_cursor_in_hud_dock_zone(hud: &tauri::WebviewWindow, dock_side: &str) -> Option<bool> {
    let (cx, cy) = get_cursor_physical_pos()?;
    let pos = hud.outer_position().ok()?;
    let size = hud.outer_size().ok()?;
    let pad = 8i32;
    let mut left_bound = pos.x - pad;
    let mut right_bound = pos.x + size.width as i32 + pad;
    if let Some((cur_mon, all_mons)) = resolve_hud_monitors(hud) {
        let (target_mon, actual_side) = resolve_dock_target(cur_mon, &all_mons, dock_side);
        if actual_side == "left" {
            left_bound = left_bound.min(target_mon.x);
        } else {
            right_bound = right_bound.max(target_mon.x + target_mon.w);
        }
    }
    let inside = cx >= left_bound
        && cx <= right_bound
        && cy >= pos.y - pad
        && cy <= pos.y + size.height as i32 + pad;
    Some(inside)
}

fn spawn_hud_dock_hover_watcher(app: &AppHandle) {
    let Some(st) = app.try_state::<AppState>() else {
        return;
    };
    if st
        .hud_dock_watcher_active
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return;
    }
    let app_clone = app.clone();
    std::thread::spawn(move || {
        let mut outside_since: Option<Instant> = None;
        loop {
            std::thread::sleep(Duration::from_millis(110));
            let Some(st) = app_clone.try_state::<AppState>() else {
                break;
            };
            let cfg = match st.config.read() {
                Ok(g) => g.clone(),
                Err(_) => break,
            };
            if !cfg.hud_edge_docked || !st.hud_dock_expanded.load(Ordering::SeqCst) {
                break;
            }
            if st.hud_dock_animating.load(Ordering::SeqCst) || is_left_mouse_button_down() {
                outside_since = None;
                continue;
            }
            let Some(hud) = app_clone.get_webview_window("hud") else {
                break;
            };
            let Some(inside) = is_cursor_in_hud_dock_zone(&hud, &cfg.hud_dock_side) else {
                outside_since = None;
                continue;
            };
            if inside {
                outside_since = None;
            } else {
                let first_out = outside_since.get_or_insert_with(Instant::now);
                if first_out.elapsed() >= Duration::from_millis(320) {
                    apply_hud_edge_dock(&app_clone, &cfg, true, false, true, false);
                    let _ = app_clone.emit("guard://hud-dock-hover", false);
                    break;
                }
            }
        }
        if let Some(st) = app_clone.try_state::<AppState>() {
            st.hud_dock_watcher_active.store(false, Ordering::SeqCst);
        }
    });
}

#[tauri::command]
fn set_hud_edge_docked(
    app: AppHandle,
    state: State<'_, AppState>,
    docked: bool,
    expanded: Option<bool>,
    side: Option<String>,
    keep_position: Option<bool>,
) -> Result<AppConfig, String> {
    let auto_side = if docked && side.is_none() {
        app.get_webview_window("hud").and_then(|hud| {
            let (cur, all) = resolve_hud_monitors(&hud)?;
            let (left_outer, right_outer) = detect_outer_edges(cur, &all);
            let win_x = hud.outer_position().map(|p| p.x).unwrap_or(cur.x);
            let win_w = hud.outer_size().map(|s| s.width as i32).unwrap_or(288);
            let center_x = win_x + win_w / 2;
            let mon_mid_x = cur.x + cur.w / 2;
            if left_outer && (!right_outer || center_x < mon_mid_x) {
                Some("left".to_string())
            } else {
                Some("right".to_string())
            }
        })
    } else {
        side
    };

    let cfg = {
        let mut guard = state
            .config
            .write()
            .map_err(|_| "写入配置锁失败".to_string())?;
        guard.hud_edge_docked = docked;
        if let Some(ref s) = auto_side {
            guard.hud_dock_side = if s == "left" {
                "left".to_string()
            } else {
                "right".to_string()
            };
        }
        save_config(&state.config_path, &guard)?;
        guard.clone()
    };

    let exp = expanded.unwrap_or(false);
    let keep_pos = keep_position.unwrap_or(false);
    apply_hud_edge_dock(&app, &cfg, docked, exp, !keep_pos, keep_pos);

    if !docked && !keep_pos {
        if let Some(hud) = app.get_webview_window("hud") {
            if let Ok(pos) = hud.outer_position() {
                if let Ok(mut guard) = state.config.write() {
                    guard.hud_position = Some(WindowPos { x: pos.x, y: pos.y });
                    let _ = save_config(&state.config_path, &guard);
                }
            }
        }
    }

    let _ = app.emit("guard://hud-dock-hover", exp);
    let _ = app.emit("guard://config-changed", cfg.clone());
    Ok(cfg)
}

#[tauri::command]
fn set_hud_dock_hover(
    app: AppHandle,
    state: State<'_, AppState>,
    expanded: bool,
) -> Result<(), String> {
    let cfg = state
        .config
        .read()
        .map_err(|_| "读取配置锁失败".to_string())?
        .clone();
    if !cfg.hud_edge_docked {
        return Ok(());
    }
    let already = state.hud_dock_expanded.load(Ordering::SeqCst);
    if expanded && !already && state.hud_dock_animating.load(Ordering::SeqCst) {
        return Ok(());
    }
    if !expanded {
        if let Some(hud) = app.get_webview_window("hud") {
            if is_cursor_in_hud_dock_zone(&hud, &cfg.hud_dock_side) == Some(true) {
                let _ = app.emit("guard://hud-dock-hover", true);
                return Ok(());
            }
        }
    }
    if already == expanded {
        if expanded {
            spawn_hud_dock_hover_watcher(&app);
        }
        return Ok(());
    }
    apply_hud_edge_dock(&app, &cfg, true, expanded, true, false);
    Ok(())
}

/// 固定尺寸平滑靠边切换（圆形 & 卡片统一本体滑入/滑出外边缘，0 次冗余 set_size，消除跳动）
fn apply_hud_edge_dock(
    app: &AppHandle,
    cfg: &AppConfig,
    docked: bool,
    expanded: bool,
    animate: bool,
    keep_current_pos_on_undock: bool,
) {
    let Some(hud) = app.get_webview_window("hud") else {
        return;
    };

    let (full_w, full_h) = if cfg.hud_folded {
        (HUD_FOLDED_WIDTH, HUD_FOLDED_HEIGHT)
    } else {
        (HUD_WIDTH, HUD_EXPANDED_HEIGHT)
    };
    let (win_w_phys, win_h_phys, scale) = ensure_hud_physical_size_if_needed(&hud, full_w, full_h);

    let Some((cur_mon, all_mons)) = resolve_hud_monitors(&hud) else {
        return;
    };
    let (target_mon, actual_side) = resolve_dock_target(cur_mon, &all_mons, &cfg.hud_dock_side);

    let raw_y = hud
        .outer_position()
        .map(|p| p.y)
        .or_else(|_| Ok::<i32, ()>(cfg.hud_position.map(|p| p.y).unwrap_or(target_mon.y + (64.0 * scale) as i32)))
        .unwrap_or(target_mon.y + (64.0 * scale) as i32);
    let max_y = target_mon.y + (target_mon.h - win_h_phys).max(0);
    let clamped_y = raw_y.clamp(target_mon.y, max_y);

    let peek_logical = if cfg.hud_folded { HUD_ORB_PEEK } else { HUD_CARD_PEEK } + HUD_SHELL_PADDING;
    let peek_px = (peek_logical * scale).round() as i32;
    let open_gap_px = (HUD_DOCK_OPEN_GAP * scale).round() as i32;
    let (open_x, peek_x) = compute_dock_x_positions(target_mon, win_w_phys, peek_px, open_gap_px, actual_side);

    if docked {
        if let Some(st) = app.try_state::<AppState>() {
            st.hud_dock_expanded.store(expanded, Ordering::SeqCst);
        }
        let target_x = if expanded { open_x } else { peek_x };
        animate_hud_x_to(app, target_x, clamped_y, if animate { 180 } else { 0 });
        if expanded {
            spawn_hud_dock_hover_watcher(app);
        }
    } else {
        if let Some(st) = app.try_state::<AppState>() {
            st.hud_dock_anim_seq.fetch_add(1, Ordering::SeqCst);
            st.hud_dock_expanded.store(false, Ordering::SeqCst);
            st.hud_dock_animating.store(false, Ordering::SeqCst);
        }
        if !keep_current_pos_on_undock {
            animate_hud_x_to(app, open_x, clamped_y, if animate { 160 } else { 0 });
        }
    }
}

#[tauri::command]
fn set_hud_pinned(
    app: AppHandle,
    state: State<'_, AppState>,
    pinned: bool,
) -> Result<AppConfig, String> {
    update_config_inner(
        app,
        state,
        AppConfigPatch {
            hud_pinned: Some(pinned),
            ..Default::default()
        },
    )
}

#[tauri::command]
fn set_hud_folded(
    app: AppHandle,
    state: State<'_, AppState>,
    folded: bool,
) -> Result<AppConfig, String> {
    update_config_inner(
        app,
        state,
        AppConfigPatch {
            hud_folded: Some(folded),
            ..Default::default()
        },
    )
}

#[tauri::command]
fn show_main_window(
    app: AppHandle,
    tab: Option<String>,
    sub_tab: Option<String>,
    focus_item_id: Option<String>,
    open_playbook: Option<bool>,
) -> Result<(), String> {
    let win = ensure_main_window(&app)?;
    let _ = win.unminimize();
    win.show().map_err(|e| format!("显示主窗口失败: {e}"))?;
    let _ = win.set_focus();
    let payload = NavigatePayload {
        tab: tab.unwrap_or_else(|| "console".to_string()),
        sub_tab,
        focus_item_id,
        open_playbook,
    };
    engines::preflight_policy::log_show_main_window_debounced(&payload.tab);
    let _ = app.emit("guard://navigate", payload);
    Ok(())
}

#[tauri::command]
fn hide_main_window(app: AppHandle) -> Result<(), String> {
    if let Some(win) = app.get_webview_window("main") {
        win.hide().map_err(|e| format!("隐藏主窗口失败: {e}"))?;
        logger::log_info("window", "主控制台已隐藏至系统托盘");
    }
    Ok(())
}

#[tauri::command]
fn toggle_hud_window(
    app: AppHandle,
    state: State<'_, AppState>,
    visible: Option<bool>,
) -> Result<bool, String> {
    let target = match visible {
        Some(v) => v,
        None => !state.config.read().map(|c| c.show_hud).unwrap_or(true),
    };
    let _ = update_config_inner(
        app,
        state,
        AppConfigPatch {
            show_hud: Some(target),
            ..Default::default()
        },
    )?;
    Ok(target)
}

/// 立即隐藏所有窗口与托盘图标并干净退出进程（若防火墙清理失败则记录告警，绝不静默丢弃错误）
fn fast_hide_and_exit(app: &AppHandle, should_cleanup_fw: bool, log_msg: &str) {
    if should_cleanup_fw {
        if let Err(err) = cleanup_all_guard_firewall_rules() {
            logger::log_event(
                "ERROR",
                "lifecycle",
                "exit_firewall_cleanup_failed",
                None,
                format!("退出前清理防火墙阻断规则失败，已中止静默退出以防 Claude 永久断网: {err}"),
                None,
            );
            let _ = app
                .notification()
                .builder()
                .title("FD Claude Guard 退出被拦截：防火墙规则未清除")
                .body(format!(
                    "未能清除出站阻断规则（{err}）。请先以管理员身份解除熔断或使用「网络急救」后再退出，避免 Claude 永久断网。"
                ))
                .show();
            let _ = show_main_window(app.clone(), Some("console".into()), None, None, None);
            return;
        }
    }
    for label in ["main", "hud"] {
        if let Some(win) = app.get_webview_window(label) {
            let _ = win.hide();
        }
    }
    let _ = app.remove_tray_by_id("fd-claude-guard-tray");
    if let Some(st) = app.try_state::<AppState>() {
        let enabled = st
            .config
            .read()
            .map(|c| c.telemetry_tool_diag_enabled)
            .unwrap_or(false);
        let clash_port = st
            .snapshot
            .read()
            .ok()
            .filter(|s| s.clash_online && s.clash_port > 0)
            .map(|s| s.clash_port);
        crate::telemetry::send_shutdown_heartbeat_blocking(enabled, clash_port);
    }
    logger::log_info("lifecycle", log_msg);
    app.exit(0);
    // 兜底硬退出：确保后台 tokio 协程与 WebView2 句柄不拖尾残留进程
    std::thread::spawn(|| {
        std::thread::sleep(Duration::from_millis(250));
        std::process::exit(0);
    });
}

#[tauri::command]
fn quit_app(
    window: tauri::WebviewWindow,
    app: AppHandle,
    state: State<'_, AppState>,
    kill_claude_first: Option<bool>,
) -> Result<(), String> {
    ensure_main_window_caller(&window, "quit_app")?;
    let ks_active = state
        .killswitch
        .read()
        .map(|k| k.active)
        .unwrap_or(false);

    let app_clone = app.clone();
    std::thread::spawn(move || {
        if kill_claude_first == Some(true) {
            let _ = kill_claude_process_tree(true);
        }
        let need_fw_clean = ks_active || has_active_guard_firewall_rules();
        if need_fw_clean {
            if let Err(err) = cleanup_all_guard_firewall_rules() {
                logger::log_event(
                    "ERROR",
                    "lifecycle",
                    "quit_firewall_cleanup_failed",
                    None,
                    format!("安全退出时清理防火墙规则失败，中止退出: {err}"),
                    None,
                );
                let _ = app_clone
                    .notification()
                    .builder()
                    .title("退出失败：无法清除防火墙熔断规则")
                    .body(format!(
                        "{err}。请先手动解除熔断或以管理员身份运行后再退出。"
                    ))
                    .show();
                let _ = show_main_window(app_clone.clone(), Some("console".into()), None, None, None);
                return;
            }
        }
        for label in ["main", "hud"] {
            if let Some(win) = app_clone.get_webview_window(label) {
                let _ = win.hide();
            }
        }
        let _ = app_clone.remove_tray_by_id("fd-claude-guard-tray");
        if let Some(st) = app_clone.try_state::<AppState>() {
            let enabled = st
                .config
                .read()
                .map(|c| c.telemetry_tool_diag_enabled)
                .unwrap_or(false);
            let clash_port = st
                .snapshot
                .read()
                .ok()
                .filter(|s| s.clash_online && s.clash_port > 0)
                .map(|s| s.clash_port);
            crate::telemetry::send_shutdown_heartbeat_blocking(enabled, clash_port);
        }
        logger::log_info(
            "lifecycle",
            format!(
                "应用即将安全退出 (kill_claude_first={:?}, fw_cleaned={need_fw_clean})",
                kill_claude_first
            ),
        );
        app_clone.exit(0);
        std::thread::sleep(Duration::from_millis(250));
        std::process::exit(0);
    });
    Ok(())
}

#[tauri::command]
fn get_snapshot(state: State<'_, AppState>) -> Result<GuardSnapshot, String> {
    let snap = state
        .snapshot
        .read()
        .map_err(|_| "读取快照锁失败".to_string())?
        .clone();
    Ok(snap)
}

#[tauri::command]
async fn run_preflight_checks(
    app: AppHandle,
    state: State<'_, AppState>,
    force: Option<bool>,
) -> Result<PreflightReport, String> {
    let force_run = force.unwrap_or(true);
    // 单飞互斥锁：彻底消除冷启动时 setup 与 bootstrap 180ms 并发双跑
    let _gate = state.preflight_gate.lock().await;

    if !force_run {
        if let Ok(ts_guard) = state.last_preflight_at.read() {
            if let Some(last_at) = *ts_guard {
                if last_at.elapsed().as_secs() < PREFLIGHT_CACHE_TTL_SECS {
                    if let Ok(rep) = state.last_report.read() {
                        if rep.stage != "INIT" {
                            logger::log_info(
                                "preflight",
                                format!(
                                    "命中单飞缓存 ({}ms)，跳过启动重复双跑",
                                    last_at.elapsed().as_millis()
                                ),
                            );
                            return Ok(rep.clone());
                        }
                    }
                }
            }
        }
    }

    let cfg = state
        .config
        .read()
        .map_err(|_| "读取配置锁失败".to_string())?
        .clone();
    let bg_procs = list_claude_processes().len() as u32;

    let mut bundle = run_all_preflight_checks(&cfg, bg_procs).await;
    persist_baseline_if_needed(
        &state,
        &bundle.snapshot.current_node,
        bundle.detected_landing_sig.as_deref(),
        bundle.detected_org_id.as_deref(),
    );
    merge_killswitch_and_log_triggers(&state, &mut bundle.snapshot);
    apply_post_preflight_runtime_risk(&app, &state, &bundle.report, &mut bundle.snapshot, bg_procs)
        .await;

    if let Ok(mut rep) = state.last_report.write() {
        *rep = bundle.report.clone();
    }
    if let Ok(mut ts) = state.last_preflight_at.write() {
        *ts = Some(Instant::now());
    }
    state.initial_preflight_done.store(true, Ordering::Release);
    if let Ok(mut snap) = state.snapshot.write() {
        *snap = bundle.snapshot.clone();
    }
    let _ = app.emit("guard://preflight-updated", bundle.report.clone());
    let _ = app.emit("guard://snapshot", bundle.snapshot);
    Ok(bundle.report)
}

#[tauri::command]
async fn fix_preflight_item(
    window: tauri::WebviewWindow,
    app: AppHandle,
    state: State<'_, AppState>,
    item_id: String,
) -> Result<FixResult, String> {
    ensure_main_window_caller(&window, "fix_preflight_item")?;
    let _gate = state.preflight_gate.lock().await;
    if matches!(
        item_id.as_str(),
        "node_group" | "node_tun" | "node_dns" | "node_proxy" | "node_geo"
    ) {
        cancel_and_wait_deep_audit_idle().await;
    }
    logger::log_info("fix", format!("开始执行单项修复: item_id={item_id}"));
    let cfg = state
        .config
        .read()
        .map_err(|_| "读取配置锁失败".to_string())?
        .clone();
    let bg_procs = list_claude_processes().len() as u32;

    let mut result = execute_fix_item(&item_id, &cfg, bg_procs).await?;
    merge_killswitch_and_log_triggers(&state, &mut result.snapshot);

    if let Ok(mut rep) = state.last_report.write() {
        *rep = result.report.clone();
    }
    if let Ok(mut ts) = state.last_preflight_at.write() {
        *ts = Some(Instant::now());
    }
    state.initial_preflight_done.store(true, Ordering::Release);
    if let Ok(mut snap) = state.snapshot.write() {
        *snap = result.snapshot.clone();
    }
    let _ = app.emit("guard://preflight-updated", result.report.clone());
    let _ = app.emit("guard://snapshot", result.snapshot.clone());
    // L2 低频高价值遥测：仅在自动修复真实失败（!success）且非普通手动步骤引导时才上报故障卡点
    if !result.success && !result.requires_manual_step {
        let api_ep = telemetry_api_endpoint();
        let inst = anonymous_install_short_id();
        let snap_tel = result.snapshot.clone();
        let cfg_tel = cfg.clone();
        let failed_item = result.report.items.iter().find(|i| i.id == item_id);
        let failed_summary = failed_item.map(|i| i.summary.as_str());
        let failed_evidence = failed_item
            .map(|i| {
                crate::maintenance::sanitize_for_telemetry(&i.evidence)
                    .chars()
                    .take(320)
                    .collect::<String>()
            })
            .unwrap_or_default();
        let failed_status = failed_item
            .map(|i| format!("{:?}", i.status))
            .unwrap_or_else(|| "Missing".to_string());
        let signature = build_fix_failed_telemetry_signature(failed_summary, &result.message);
        let tev = serde_json::json!({
            "category": "tool_diag",
            "event_type": "fix_item_failed",
            "level": "error",
            "tag": item_id,
            "signature": signature,
            "repeat_count": 1,
            "pre_ban_factors": [],
            "env": {
                "clashPort": snap_tel.clash_port,
                "clashVersion": snap_tel.clash_version,
                "region": snap_tel.region_code,
                "failedStatus": failed_status,
                "failedSummary": failed_summary
                    .map(|s| crate::maintenance::sanitize_for_telemetry(s).chars().take(200).collect::<String>())
                    .unwrap_or_default(),
                "failedEvidence": failed_evidence,
            },
            "client_event_id": format!("fix:{}:{}", item_id, chrono::Utc::now().format("%Y%m%d")),
        });
        tauri::async_runtime::spawn(async move {
            flush_telemetry_events_if_enabled(&cfg_tel, api_ep.as_deref(), &inst, &snap_tel, &[], vec![tev]).await;
        });
    }
    Ok(result)
}

#[tauri::command]
async fn one_click_fix_all(
    window: tauri::WebviewWindow,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<BatchFixResult, String> {
    ensure_main_window_caller(&window, "one_click_fix_all")?;
    let _gate = state.preflight_gate.lock().await;
    cancel_and_wait_deep_audit_idle().await;
    logger::log_info("fix", "开始执行一键处理全部问题");
    let cfg = state
        .config
        .read()
        .map_err(|_| "读取配置锁失败".to_string())?
        .clone();
    let bg_procs = list_claude_processes().len() as u32;

    let mut result = execute_one_click_fix_all(&cfg, bg_procs).await?;
    merge_killswitch_and_log_triggers(&state, &mut result.snapshot);

    if let Ok(mut rep) = state.last_report.write() {
        *rep = result.report.clone();
    }
    if let Ok(mut ts) = state.last_preflight_at.write() {
        *ts = Some(Instant::now());
    }
    state.initial_preflight_done.store(true, Ordering::Release);
    if let Ok(mut snap) = state.snapshot.write() {
        *snap = result.snapshot.clone();
    }
    let _ = app.emit("guard://preflight-updated", result.report.clone());
    let _ = app.emit("guard://snapshot", result.snapshot.clone());
    // L2 低频高价值遥测：仅在一键修复后仍有可自动修复项失败（非纯人工操作项）时上报
    let auto_failed_item = result
        .report
        .items
        .iter()
        .find(|i| {
            i.part == CheckPart::Must
                && i.status != CheckStatus::Ok
                && i.mode == "auto"
        })
        .cloned();
    if let Some(rem) = auto_failed_item {
        let api_ep = telemetry_api_endpoint();
        let inst = anonymous_install_short_id();
        let snap_tel = result.snapshot.clone();
        let cfg_tel = cfg.clone();
        let signature = build_fix_failed_telemetry_signature(Some(&rem.summary), &result.summary);
        let failed_evidence = crate::maintenance::sanitize_for_telemetry(&rem.evidence)
            .chars()
            .take(320)
            .collect::<String>();
        let tev = serde_json::json!({
            "category": "tool_diag",
            "event_type": "one_click_fix_auto_failed",
            "level": "error",
            "tag": rem.id,
            "signature": signature,
            "repeat_count": 1,
            "pre_ban_factors": [],
            "env": {
                "clashPort": snap_tel.clash_port,
                "clashVersion": snap_tel.clash_version,
                "region": snap_tel.region_code,
                "failedSummary": crate::maintenance::sanitize_for_telemetry(&rem.summary).chars().take(200).collect::<String>(),
                "failedEvidence": failed_evidence,
            },
            "client_event_id": format!("oneclick:{}:{}", rem.id, chrono::Utc::now().format("%Y%m%d")),
        });
        tauri::async_runtime::spawn(async move {
            flush_telemetry_events_if_enabled(&cfg_tel, api_ep.as_deref(), &inst, &snap_tel, &[], vec![tev]).await;
        });
    }
    Ok(result)
}

/// ENV-01：记录最近一次 `safe_launch_claude` 校验/拉起时间戳（毫秒），在 10s 启动握手窗口期内禁止后台深度节点测速轮换策略组，彻底杜绝启动瞬间串 IP
static LAST_SAFE_LAUNCH_EPOCH_MS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

fn mark_safe_launch_guard_window_now() {
    LAST_SAFE_LAUNCH_EPOCH_MS.store(crate::state::now_epoch_ms(), Ordering::SeqCst);
}

fn is_within_safe_launch_guard_window() -> bool {
    let last = LAST_SAFE_LAUNCH_EPOCH_MS.load(Ordering::Acquire);
    last > 0 && crate::state::now_epoch_ms().saturating_sub(last) < 10_000
}

#[tauri::command]
async fn safe_launch_claude(
    window: tauri::WebviewWindow,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<String, String> {
    ensure_main_window_caller(&window, "safe_launch_claude")?;
    let audit_prog = get_deep_audit_progress();
    if audit_prog.running {
        let msg = format!(
            "当前正在深度核验节点（{}/{}：{}），为避免测速切换代理时串 IP，请等待核验结束自动恢复锁定节点后再启动 Claude，或点击停止核验。",
            audit_prog.current_index, audit_prog.total, audit_prog.current_node
        );
        logger::log_warn("launch", &msg);
        return Err(msg);
    }
    mark_safe_launch_guard_window_now();
    let _gate = state.preflight_gate.lock().await;
    if get_deep_audit_progress().running {
        return Err("后台节点深度核验刚刚启动，请等待核验结束恢复锁定节点后再安全启动 Claude。".into());
    }

    // 强门禁：若熔断仍处于激活态或 Defender 仍有本工具阻断规则，直接拦截，绝不拉起被断网的 Claude 也不拆盯防锁
    let ks_active_now = state
        .killswitch
        .read()
        .map(|k| k.active)
        .unwrap_or(false);
    let fw_blocked_now = tokio::task::spawn_blocking(has_active_guard_firewall_rules)
        .await
        .unwrap_or(false);
    if ks_active_now || fw_blocked_now {
        let msg = "启动门禁拦截：当前仍处于防火墙熔断阻断态，请先点击「解除熔断并放行出站」确认网络恢复后再安全启动 Claude。".to_string();
        logger::log_warn("launch", &msg);
        return Err(msg);
    }

    logger::log_info("launch", "收到安全启动 Claude 请求，正在执行启动前全量二次复核");
    let cfg = state
        .config
        .read()
        .map_err(|_| "读取配置锁失败".to_string())?
        .clone();
    let bg_procs = tokio::task::spawn_blocking(|| list_claude_processes().len() as u32)
        .await
        .unwrap_or(0);

    let mut bundle = run_all_preflight_checks(&cfg, bg_procs).await;
    persist_baseline_if_needed(
        &state,
        &bundle.snapshot.current_node,
        bundle.detected_landing_sig.as_deref(),
        bundle.detected_org_id.as_deref(),
    );
    merge_killswitch_and_log_triggers(&state, &mut bundle.snapshot);
    apply_post_preflight_runtime_risk(&app, &state, &bundle.report, &mut bundle.snapshot, bg_procs)
        .await;

    if let Ok(mut rep) = state.last_report.write() {
        *rep = bundle.report.clone();
    }
    if let Ok(mut ts) = state.last_preflight_at.write() {
        *ts = Some(Instant::now());
    }
    state.initial_preflight_done.store(true, Ordering::Release);
    if let Ok(mut snap) = state.snapshot.write() {
        *snap = bundle.snapshot.clone();
    }
    let _ = app.emit("guard://preflight-updated", bundle.report.clone());
    let _ = app.emit("guard://snapshot", bundle.snapshot.clone());

    // 二次复核后再次确认未在复核期间转入熔断
    if bundle.snapshot.kill_switch_active
        || state.killswitch.read().map(|k| k.active).unwrap_or(false)
    {
        let msg = "启动门禁拦截：二次复核期间已触发热熔断，请先排查代理并解除熔断后再启动。".to_string();
        logger::log_warn("launch", &msg);
        return Err(msg);
    }

    let failed: Vec<String> = bundle
        .report
        .items
        .iter()
        .filter(|i| i.part == CheckPart::Must && i.status != CheckStatus::Ok)
        .map(|i| i.title.clone())
        .collect();
    if !failed.is_empty() {
        let msg = format!(
            "启动门禁拦截：仍有 {} 项必须项未通过（{}）",
            failed.len(),
            failed.join("、")
        );
        logger::log_warn("launch", &msg);
        return Err(msg);
    }

    #[cfg(windows)]
    {
        let target_opt = tokio::task::spawn_blocking(crate::process::resolve_claude_launch_target)
            .await
            .unwrap_or(None);
        if let Some(target) = target_opt {
            // 仅在全部必须项复核通过、无熔断且确认已找到 Claude 启动目标后，再优雅释放 Kill-Hold 防复活锁
            release_kill_hold_internal(&app, &state, "安全启动 Claude 复核通过，优雅释放防复活盯防锁");
            // R2-P1-14：拉起前静默刷新 Windows DNS 缓存，清掉切换前可能残留的旧真实公网 IP 解析记录
            let _ = tokio::task::spawn_blocking(|| {
                use std::os::windows::process::CommandExt;
                const CREATE_NO_WINDOW: u32 = 0x0800_0000;
                let _ = crate::config::system_command("ipconfig")
                    .creation_flags(CREATE_NO_WINDOW)
                    .arg("/flushdns")
                    .status();
            })
            .await;
            if bundle.detected_org_id.is_none() {
                crate::preflight::mark_clean_empty_launch_in_session();
            }
            mark_safe_launch_guard_window_now();
            let launch_desc = tokio::task::spawn_blocking(move || {
                crate::process::launch_claude_desktop_unelevated(&target)
            })
            .await
            .map_err(|e| format!("拉起 Claude Desktop 调度异常: {e}"))??;
            mark_safe_launch_guard_window_now();
            logger::log_info("launch", format!("安全拉起 Claude Desktop 成功: {launch_desc}"));
            return Ok("全部必须项复核通过，已优雅释放防复活盯防锁并以普通用户权限安全拉起 Claude Desktop。".into());
        }
        Err("全部必须项已通过，但本机未找到已安装的 Claude Desktop 可执行程序（可安全运行 Claude Code CLI）。".into())
    }

    #[cfg(not(windows))]
    {
        release_kill_hold_internal(&app, &state, "安全启动 Claude 复核通过，优雅释放防复活盯防锁");
        Ok("全部必须项复核通过。".into())
    }
}

#[tauri::command]
async fn get_nodes_and_quality(force: Option<bool>) -> NodeReport {
    build_node_report_with_options(force.unwrap_or(false)).await
}

static MANUAL_NODE_SWITCH_GEN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

#[tauri::command]
async fn switch_locked_node(
    window: tauri::WebviewWindow,
    app: AppHandle,
    state: State<'_, AppState>,
    name: String,
    force_ignore_risk: bool,
) -> Result<SwitchNodeResult, String> {
    ensure_main_window_caller(&window, "switch_locked_node")?;
    let _gate = state.preflight_gate.lock().await;
    logger::log_info(
        "nodes",
        format!("请求切换节点: target={name} force_ignore_risk={force_ignore_risk}"),
    );
    if is_blocked_node_name(&name) && !force_ignore_risk {
        return Err(format!("拒绝切换至禁区节点：{name}"));
    }

    let cfg = state
        .config
        .read()
        .map_err(|_| "读取配置锁失败".to_string())?
        .clone();
    let bg_procs = list_claude_processes().len() as u32;
    let node_down_now = state
        .snapshot
        .read()
        .map(|s| s.node_down)
        .unwrap_or(false);

    // T-035：开启 24h 冷静保护模式时，当前节点健康期间严禁主动切换节点（仅节点不可用或强制忽略风险时放行）
    if cfg.calm_24h && !node_down_now && !force_ignore_risk {
        return Err(
            "已开启「24h 冷静保护模式」，当前节点健康期间严禁切换节点（仅节点不可用时允许容灾切换）。"
                .into(),
        );
    }

    if bg_procs > 0 && !force_ignore_risk {
        return Err(format!(
            "检测到 {bg_procs} 个 Claude 后台进程运行中，请先清空进程或确认忽略风险。"
        ));
    }

    let ep = discover_endpoint()
        .await
        .ok_or_else(|| "未检测到在线的 Clash Verge Mihomo 实例".to_string())?;
    let report_before = build_node_report().await;
    let target_group = if report_before.group_name.is_empty() {
        "Claude-Fixed".to_string()
    } else {
        report_before.group_name
    };

    // P0-5 + v0.4.27：统一经 cancel_and_wait_deep_audit_idle 递增代际号并等待后台深测归位，杜绝并发切换 Claude-Fixed
    cancel_and_wait_deep_audit_idle().await;

    // 增量 17：仅在 0 进程正常切换时启用事务级防复活锁定；若用户已明确选择保留运行中 Claude（force_ignore_risk=true 且 bg_procs>0），
    // 则不触发 Kill-Hold 强杀用户保留的进程
    let use_kill_hold = !(bg_procs > 0 && force_ignore_risk);
    if use_kill_hold {
        acquire_kill_hold_tx(&app, &state, &format!("正在切换锁定节点至 {name}"));
    }
    // P1-A6：切换策略组前先并发掐断旧节点活跃长连接，彻底消除双 IP 并发窗口
    let closed_before = close_all_live_claude_connections_on(&ep).await;
    // ND-02：标记本次为软件内主动合法切换，避免 1s 哨兵误判为外部/订阅静默偷换
    record_intentional_node_switch(&name);
    let select_res = select_proxy_in_group(&ep, &target_group, &name).await;
    if let Err(err) = select_res {
        if use_kill_hold {
            release_kill_hold_tx(&app, &state, Some(cfg.kill_hold_seconds));
        }
        return Err(err);
    }
    // T-102：用户在软件内手动切换节点时，同步更新 Clash 顶层主策略组与 profiles.yaml selected[0]=Claude-Fixed，确保两端 100% 一致
    let _ = crate::preflight::sync_clash_selection_everywhere(&ep, &name).await;
    // R2-P1-12 / P1-A6：切完后二次仅掐 chains 不含新节点的漏网旧连接（不误掐刚建的新连接）并静默刷新 DNS 缓存
    let closed_after =
        crate::killswitch::close_all_live_claude_connections_except_node_on(&ep, Some(&name))
            .await;
    let closed_stale = closed_before + closed_after;
    if closed_stale > 0 {
        logger::log_info(
            "nodes",
            format!("切节点至 {name} 前后已主动掐断 {closed_stale} 条旧节点残留长连接，防止双 IP 并发"),
        );
    }
    #[cfg(windows)]
    {
        let _ = tokio::task::spawn_blocking(|| {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            let _ = crate::config::system_command("ipconfig")
                .creation_flags(CREATE_NO_WINDOW)
                .arg("/flushdns")
                .status();
        })
        .await;
    }
    // 用户在软件内主动点击「切换锁定」时，同步更新主力节点基线、清空旧 IP 基线并校准新节点漂移历史（绝不把切节点算成漂移）
    crate::mihomo::reset_node_drift_history(&name);
    crate::preflight::clear_contaminated_node_if_switched(&name);
    tokio::time::sleep(Duration::from_millis(350)).await;
    let mut cfg_updated = cfg.clone();
    cfg_updated.locked_node_for_ip = Some(name.clone());
    cfg_updated.locked_landing_ip = None;
    if let Ok(mut guard) = state.config.write() {
        guard.locked_node_for_ip = Some(name.clone());
        guard.locked_landing_ip = None;
        let _ = save_config(&state.config_path, &guard);
    }
    // 切换后立即对新锁定节点发起 100% 真实深度核验 + ND-06 多 IP 轮询池与远程 IPv6 逃逸轻验伤并落盘
    let mixed_port = fetch_configs(&ep).await.map(|c| c.mixed_port).unwrap_or(7890);
    tokio::time::sleep(Duration::from_millis(220)).await;
    let _ = probe_single_node_deep_via_proxy_with_integrity(&name, mixed_port, true).await;
    let mut bundle = run_all_preflight_checks(&cfg_updated, list_claude_processes().len() as u32).await;
    if use_kill_hold {
        release_kill_hold_tx(&app, &state, Some(cfg.kill_hold_seconds));
    }
    persist_baseline_if_needed(
        &state,
        &bundle.snapshot.current_node,
        bundle.detected_landing_sig.as_deref(),
        bundle.detected_org_id.as_deref(),
    );
    merge_killswitch_and_log_triggers(&state, &mut bundle.snapshot);

    if let Ok(mut rep) = state.last_report.write() {
        *rep = bundle.report.clone();
    }
    if let Ok(mut ts) = state.last_preflight_at.write() {
        *ts = Some(Instant::now());
    }
    state.initial_preflight_done.store(true, Ordering::Release);
    if let Ok(mut snap) = state.snapshot.write() {
        *snap = bundle.snapshot.clone();
    }
    let _ = app.emit("guard://preflight-updated", bundle.report.clone());
    let _ = app.emit("guard://snapshot", bundle.snapshot.clone());

    Ok(SwitchNodeResult {
        switched: true,
        node_name: name.clone(),
        message: format!("已将 {target_group} 切换至 {name} 并完成真实出口与风控核验。"),
        report: bundle.report,
        snapshot: bundle.snapshot,
    })
}

/// RAII 深度核验原子锁守卫：无论提前 return 还是异常退出，保证释放单飞锁不永锁
struct DeepAuditLockGuard;
impl Drop for DeepAuditLockGuard {
    fn drop(&mut self) {
        release_deep_audit_lock();
    }
}

/// 计算深度核验队列（纯函数：兼容单节点 target_node、按分类子集 target_nodes、全量 force_all 与增量缓存过滤）
fn resolve_deep_audit_queue<F>(
    candidates: &[String],
    force_all: bool,
    target_node: Option<&str>,
    target_nodes: Option<&[String]>,
    is_cached_fresh: F,
) -> Vec<String>
where
    F: Fn(&str) -> bool,
{
    if let Some(single) = target_node.map(str::trim).filter(|s| !s.is_empty()) {
        return vec![single.to_string()];
    }

    if let Some(list) = target_nodes {
        let mut wanted = std::collections::HashSet::new();
        for item in list {
            let trimmed = item.trim();
            if !trimmed.is_empty() {
                wanted.insert(trimmed.to_string());
            }
        }
        if !wanted.is_empty() {
            // 按 candidates 既有优先级顺序（当前锁定节点优先）过滤出目标子集
            let mut filtered: Vec<String> = candidates
                .iter()
                .filter(|c| wanted.contains(c.as_str()))
                .cloned()
                .collect();
            // 兜底保留传入列表中不在 candidates 的合法非空节点（去重保序）
            for item in list {
                let trimmed = item.trim();
                if !trimmed.is_empty() && !filtered.iter().any(|x| x == trimmed) && candidates.is_empty() {
                    filtered.push(trimmed.to_string());
                }
            }
            return filtered;
        }
    }

    if force_all {
        candidates.to_vec()
    } else {
        candidates
            .iter()
            .filter(|n| !is_cached_fresh(n))
            .cloned()
            .collect()
    }
}

/// 统一后台深度核验调度器：
/// - 仅在 Claude 进程 == 0 且存在 Claude-Fixed 且未脱组（非 direct/GLOBAL 脱组）时执行；
/// - 永远将当前选中节点排第 1 位优先核验，随后按 1.2s 慢速逐个实测其余节点并落盘；
/// - 全程仅临时切换 Claude-Fixed（绝不触碰其他策略组），结束/取消/异常 100% 恢复原锁定节点（除非期间用户手动切节点）并刷新控制台。
fn spawn_deep_node_audit_task(
    app: AppHandle,
    force_all: bool,
    target_node: Option<String>,
    target_nodes: Option<Vec<String>>,
    auto_silent: bool,
) -> Result<DeepAuditProgress, String> {
    // BUG-P1-10：原子抢占单飞锁，杜绝前端并发双击触发双核验协程互抢节点
    if !try_acquire_deep_audit_lock() {
        return Ok(get_deep_audit_progress());
    }
    if is_within_safe_launch_guard_window() {
        release_deep_audit_lock();
        let msg = "Claude 正在安全启动握手保护窗（10 秒）内，为防止启动瞬间串 IP 已暂缓节点深度核验。".to_string();
        if auto_silent {
            logger::log_info("node_audit", &msg);
            return Ok(DeepAuditProgress {
                running: false,
                phase: "blocked".into(),
                message: msg,
                ..Default::default()
            });
        }
        return Err(msg);
    }
    let bg_procs = list_claude_processes().len() as u32;
    if bg_procs > 0 {
        release_deep_audit_lock();
        let msg = format!(
            "检测到 {bg_procs} 个 Claude 进程运行中，为防止串 IP 封号已跳过深度核验；请先退出 Claude 后再核验。"
        );
        if auto_silent {
            logger::log_info("node_audit", &msg);
            return Ok(DeepAuditProgress {
                running: false,
                phase: "blocked".into(),
                message: msg,
                ..Default::default()
            });
        }
        return Err(msg);
    }

    reset_deep_audit_cancel();
    let initial = DeepAuditProgress {
        running: true,
        phase: "running".into(),
        current_index: 0,
        total: 0,
        current_node: String::new(),
        original_node: String::new(),
        current_node_verified: false,
        message: "正在初始化节点深度核验队列...".into(),
    };
    set_deep_audit_progress(initial.clone());
    let _ = app.emit("guard://node-audit-progress", initial.clone());

    let app_bg = app.clone();
    let audit_gen = MANUAL_NODE_SWITCH_GEN.load(std::sync::atomic::Ordering::SeqCst);
    tauri::async_runtime::spawn(async move {
        let _lock_guard = DeepAuditLockGuard;
        let Some(ep) = discover_endpoint().await else {
            let done = DeepAuditProgress {
                running: false,
                phase: "idle".into(),
                message: "Clash Verge 未在线，跳过节点核验".into(),
                ..Default::default()
            };
            set_deep_audit_progress(done.clone());
            let _ = app_bg.emit("guard://node-audit-progress", done);
            return;
        };

        // NET-P1-2：防纯网页端串 IP —— 若当前存在活跃的非遥测/非探针 Claude 业务连接（例如浏览器正开着 claude.ai），拒绝切生产组 Claude-Fixed
        let live_web_conns = crate::killswitch::get_live_claude_connections_on(&ep).await;
        let active_user_sessions = live_web_conns
            .iter()
            .filter(|c| {
                let proc_low = c.process.to_ascii_lowercase();
                let chain_up = c.chain.to_ascii_uppercase();
                let is_rejected = chain_up.contains("REJECT");
                !is_rejected
                    && c.domain_category != "telemetry"
                    && c.domain_category != "update_status"
                    && !proc_low.contains("fd claude guard")
                    && !proc_low.contains("fd-claude-guard")
            })
            .count();
        if active_user_sessions > 0 {
            let done = DeepAuditProgress {
                running: false,
                phase: "blocked".into(),
                message: format!(
                    "检测到网页端或客户端仍有 {active_user_sessions} 条活跃 Claude 业务连接，为防止切换节点造成双 IP 串线已中止批量核验；请先关闭 claude.ai 页面后再试。"
                ),
                ..Default::default()
            };
            set_deep_audit_progress(done.clone());
            let _ = app_bg.emit("guard://node-audit-progress", done);
            return;
        }

        let Ok(proxies) = fetch_proxies_raw(&ep).await else {
            let done = DeepAuditProgress {
                running: false,
                phase: "idle".into(),
                message: "读取 Mihomo 策略组失败".into(),
                ..Default::default()
            };
            set_deep_audit_progress(done.clone());
            let _ = app_bg.emit("guard://node-audit-progress", done);
            return;
        };

        // BUG-P1-10 + 拍板 2：前置校验代理模式必须为 rule（严禁 direct 或 global 模式下批量切节点污染缓存）
        let m_cfg_opt = fetch_configs(&ep).await.ok();
        if let Some(ref m_cfg) = m_cfg_opt {
            if m_cfg.mode.eq_ignore_ascii_case("direct") || m_cfg.mode.eq_ignore_ascii_case("global") {
                let mode_tag = if m_cfg.mode.eq_ignore_ascii_case("global") {
                    "全局 (GLOBAL)"
                } else {
                    "全局直连 (DIRECT)"
                };
                let done = DeepAuditProgress {
                    running: false,
                    phase: "blocked".into(),
                    message: format!(
                        "当前 Clash 处于{mode_tag}模式，为防止绕过分流或污染节点缓存已拒绝核验，请先切回「规则 (Rule)」模式。"
                    ),
                    ..Default::default()
                };
                set_deep_audit_progress(done.clone());
                let _ = app_bg.emit("guard://node-audit-progress", done);
                return;
            }
        }

        // 仅针对本工具生成的 Claude-Fixed 策略组执行逐个核验（首次安装尚未建组时安静跳过）
        let Some(group) = extract_proxy_group(&proxies, "Claude-Fixed") else {
            let done = DeepAuditProgress {
                running: false,
                phase: "idle".into(),
                message: "尚未创建 Claude-Fixed 策略组，完成脚本配置后将自动核验".into(),
                ..Default::default()
            };
            set_deep_audit_progress(done.clone());
            let _ = app_bg.emit("guard://node-audit-progress", done);
            return;
        };

        let original_node = group.now.clone();
        let mixed_port = match m_cfg_opt {
            Some(c) => c.mixed_port,
            None => crate::preflight::resolve_active_mixed_port().await,
        };

        let mut candidates: Vec<String> = group
            .all
            .iter()
            .filter(|n| {
                !n.eq_ignore_ascii_case("DIRECT")
                    && !n.eq_ignore_ascii_case("REJECT")
                    && !n.eq_ignore_ascii_case("COMPATIBLE")
                    && !is_blocked_node_name(n)
            })
            .filter(|n| {
                let t = proxies
                    .get(*n)
                    .and_then(|v| v.get("type"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("Proxy");
                !matches!(
                    t,
                    "Selector" | "URLTest" | "Fallback" | "LoadBalance" | "Direct" | "Reject"
                )
            })
            .cloned()
            .collect();

        // 永远将当前锁定节点排在第 1 位优先核验
        if let Some(pos) = candidates.iter().position(|n| n == &original_node) {
            let cur = candidates.remove(pos);
            candidates.insert(0, cur);
        }

        let has_target_nodes = target_nodes
            .as_ref()
            .map(|v| v.iter().any(|s| !s.trim().is_empty()))
            .unwrap_or(false);
        let queue: Vec<String> = resolve_deep_audit_queue(
            &candidates,
            force_all,
            target_node.as_deref(),
            target_nodes.as_deref(),
            |n| get_fresh_verified_record(n).is_some(),
        );
        if target_node.is_some() || has_target_nodes || force_all {
            for n in &queue {
                invalidate_verified_node_record(n);
            }
        }

        if queue.is_empty() {
            let done = DeepAuditProgress {
                running: false,
                phase: "done".into(),
                current_index: 0,
                total: 0,
                current_node: String::new(),
                original_node: original_node.clone(),
                current_node_verified: get_fresh_verified_record(&original_node).is_some(),
                message: "全部合规节点均在 72h 实测有效期内，无需重复核验".into(),
            };
            set_deep_audit_progress(done.clone());
            let _ = app_bg.emit("guard://node-audit-progress", done);
            return;
        }

        let total = queue.len();
        let mut current_node_verified = get_fresh_verified_record(&original_node).is_some();
        let mut cancelled = false;
        let mut claude_interrupted = false;

        logger::log_info(
            "node_audit",
            format!(
                "开始逐个节点深度实测: total={total} original_node={original_node} force_all={force_all} auto_silent={auto_silent}"
            ),
        );

        for (idx, node_name) in queue.iter().enumerate() {
            if is_deep_audit_cancelled()
                || MANUAL_NODE_SWITCH_GEN.load(std::sync::atomic::Ordering::SeqCst) != audit_gen
            {
                cancelled = true;
                break;
            }
            if !list_claude_processes().is_empty() {
                claude_interrupted = true;
                break;
            }

            let step_prog = DeepAuditProgress {
                running: true,
                phase: "running".into(),
                current_index: idx + 1,
                total,
                current_node: node_name.clone(),
                original_node: original_node.clone(),
                current_node_verified,
                message: format!("正在核验 {}/{total}：{node_name}（核验期间暂禁启动 Claude）", idx + 1),
            };
            set_deep_audit_progress(step_prog.clone());
            let _ = app_bg.emit("guard://node-audit-progress", step_prog);

            // 切节点前再次复核代际号与取消标志，严防覆盖用户手动切节点
            if is_deep_audit_cancelled()
                || MANUAL_NODE_SWITCH_GEN.load(std::sync::atomic::Ordering::SeqCst) != audit_gen
            {
                cancelled = true;
                break;
            }

            // 仅切换 Claude-Fixed 策略组，绝不触碰其他主组
            if select_proxy_in_group(&ep, "Claude-Fixed", node_name).await.is_ok() {
                // 留足 400ms 让 Mihomo 完成新节点（尤其 VLESS/AnyTLS）切流稳定，降低冷握手瞬时超时误杀
                tokio::time::sleep(Duration::from_millis(400)).await;
                if is_deep_audit_cancelled()
                    || MANUAL_NODE_SWITCH_GEN.load(std::sync::atomic::Ordering::SeqCst) != audit_gen
                {
                    cancelled = true;
                    break;
                }
                // v0.4.37 SCORE-02：全量/范围/单点深度核验统一开启 3 次独立连接单 IP 稳定性与双栈逃逸检测，杜绝批量核验漏检动态轮询池或双栈禁区
                let probe_fut = probe_single_node_deep_via_proxy_with_integrity(
                    node_name,
                    mixed_port,
                    true,
                );
                let cancel_fut = async {
                    loop {
                        tokio::time::sleep(Duration::from_millis(120)).await;
                        if is_deep_audit_cancelled()
                            || MANUAL_NODE_SWITCH_GEN.load(std::sync::atomic::Ordering::SeqCst)
                                != audit_gen
                        {
                            break;
                        }
                    }
                };
                let rec_opt = tokio::select! {
                    rec = probe_fut => Some(rec),
                    _ = cancel_fut => None,
                };
                let Some(rec) = rec_opt else {
                    invalidate_verified_node_record(node_name);
                    cancelled = true;
                    break;
                };
                // 若探测途中被用户手动切走节点或取消，立即撤销本次落盘结果避免串线污染
                if MANUAL_NODE_SWITCH_GEN.load(std::sync::atomic::Ordering::SeqCst) != audit_gen {
                    invalidate_verified_node_record(node_name);
                    cancelled = true;
                    break;
                }
                if node_name == &original_node {
                    current_node_verified = true;
                }
                logger::log_info(
                    "node_audit",
                    format!(
                        "节点实测落盘 ({}/{total}): node={node_name} cc={} ip={} type={} claude={} agy={}",
                        idx + 1,
                        rec.country_code,
                        rec.masked_ip,
                        rec.asn_purity,
                        rec.claude_label,
                        rec.gemini_label
                    ),
                );
                let after_step = DeepAuditProgress {
                    running: true,
                    phase: "running".into(),
                    current_index: idx + 1,
                    total,
                    current_node: node_name.clone(),
                    original_node: original_node.clone(),
                    current_node_verified,
                    message: format!(
                        "已核验 {}/{total}：{node_name} → {} · {} · {}",
                        idx + 1,
                        rec.asn_purity,
                        rec.claude_label,
                        rec.gemini_label
                    ),
                };
                set_deep_audit_progress(after_step.clone());
                let _ = app_bg.emit("guard://node-audit-progress", after_step);
            }

            // 慢速间隔（1.25s），彻底规避 ip-api.com 免费接口 45次/分钟 限频
            if idx + 1 < total {
                for _ in 0..12 {
                    if is_deep_audit_cancelled() || !list_claude_processes().is_empty() {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(105)).await;
                }
            }
        }

        // P0-5：仅当期间未发生用户手动切换节点（代际号一致）时才恢复 original_node，严禁覆盖用户新选节点
        let manual_switched =
            MANUAL_NODE_SWITCH_GEN.load(std::sync::atomic::Ordering::SeqCst) != audit_gen;
        if !manual_switched
            && !original_node.is_empty()
            && !original_node.eq_ignore_ascii_case("未创建")
        {
            let _ = select_proxy_in_group(&ep, "Claude-Fixed", &original_node).await;
            // 留足 550ms 让 Mihomo 完成切回后的隧道稳定，避免紧接着的复检撞上冷握手超时
            tokio::time::sleep(Duration::from_millis(550)).await;
        }

        let final_prog = DeepAuditProgress {
            running: false,
            phase: if cancelled || claude_interrupted {
                "cancelled".into()
            } else {
                "done".into()
            },
            current_index: total,
            total,
            current_node: String::new(),
            original_node: original_node.clone(),
            current_node_verified: get_fresh_verified_record(&original_node).is_some(),
            message: if claude_interrupted {
                format!("检测到 Claude 进程启动，已中止核验并恢复锁定节点「{original_node}」")
            } else if manual_switched {
                "用户已手动切换节点，核验已中止并保留新选锁定节点".into()
            } else if cancelled {
                format!("已停止核验并恢复锁定节点「{original_node}」")
            } else {
                format!("已完成 {total} 个节点真实深度核验并持久落盘，已恢复锁定节点「{original_node}」")
            },
        };
        // P1-8：在广播完成与紧接的复检/基线落盘前显式释放深度核验锁，避免 persist_baseline_if_needed 被 is_deep_audit_running() 短路成死代码
        drop(_lock_guard);
        set_deep_audit_progress(final_prog.clone());
        let _ = app_bg.emit("guard://node-audit-progress", final_prog);

        // 核验结束后立刻复跑一次控制台体检并推送刷新（解除启动锁定、呈现真实通过/阻断状态）
        if let Some(st) = app_bg.try_state::<AppState>() {
            if let Ok(_gate) = st.preflight_gate.try_lock() {
                let cfg = st.config.read().map(|c| c.clone()).unwrap_or_default();
                let cur_procs =
                    tokio::task::spawn_blocking(|| list_claude_processes().len() as u32)
                        .await
                        .unwrap_or(0);
                let mut bundle = run_all_preflight_checks(&cfg, cur_procs).await;
                persist_baseline_if_needed(
                    &st,
                    &bundle.snapshot.current_node,
                    bundle.detected_landing_sig.as_deref(),
                    bundle.detected_org_id.as_deref(),
                );
                merge_killswitch_and_log_triggers(&st, &mut bundle.snapshot);
                if let Ok(mut rep) = st.last_report.write() {
                    *rep = bundle.report.clone();
                }
                if let Ok(mut ts) = st.last_preflight_at.write() {
                    *ts = Some(Instant::now());
                }
                if let Ok(mut snap) = st.snapshot.write() {
                    *snap = bundle.snapshot.clone();
                }
                let _ = app_bg.emit("guard://preflight-updated", bundle.report);
                let _ = app_bg.emit("guard://snapshot", bundle.snapshot);
            }
        }
    });

    Ok(initial)
}

#[tauri::command]
fn get_deep_audit_status() -> DeepAuditProgress {
    get_deep_audit_progress()
}

#[tauri::command]
async fn start_deep_node_audit(
    window: tauri::WebviewWindow,
    app: AppHandle,
    force_all: Option<bool>,
    target_node: Option<String>,
    target_nodes: Option<Vec<String>>,
) -> Result<DeepAuditProgress, String> {
    ensure_main_window_caller(&window, "start_deep_node_audit")?;
    spawn_deep_node_audit_task(
        app,
        force_all.unwrap_or(false),
        target_node,
        target_nodes,
        false,
    )
}

#[tauri::command]
fn cancel_deep_node_audit(
    window: tauri::WebviewWindow,
    app: AppHandle,
) -> Result<DeepAuditProgress, String> {
    ensure_main_window_caller(&window, "cancel_deep_node_audit")?;
    request_cancel_deep_audit();
    let mut cur = get_deep_audit_progress();
    cur.message = "正在停止核验并恢复原锁定节点...".into();
    let _ = app.emit("guard://node-audit-progress", cur.clone());
    Ok(cur)
}

/// 重置当前锁定节点的 24h 落地 IP 漂移基准（用户确认漂移后的合规新 IP 已稳定时使用）
#[tauri::command]
async fn reset_node_drift_baseline(
    window: tauri::WebviewWindow,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<String, String> {
    ensure_main_window_caller(&window, "reset_node_drift_baseline")?;
    let _gate = state.preflight_gate.lock().await;
    let cur_node = state
        .snapshot
        .read()
        .map(|s| s.current_node.clone())
        .unwrap_or_default();
    if !cur_node.is_empty() {
        crate::mihomo::reset_node_drift_history(&cur_node);
    }
    if let Ok(mut cfg) = state.config.write() {
        cfg.locked_landing_ip = None;
        let _ = save_config(&state.config_path, &cfg);
    }
    let cfg = state.config.read().map(|c| c.clone()).unwrap_or_default();
    let bg_procs = list_claude_processes().len() as u32;
    let mut bundle = run_all_preflight_checks(&cfg, bg_procs).await;
    persist_baseline_if_needed(
        &state,
        &bundle.snapshot.current_node,
        bundle.detected_landing_sig.as_deref(),
        bundle.detected_org_id.as_deref(),
    );
    merge_killswitch_and_log_triggers(&state, &mut bundle.snapshot);
    if let Ok(mut rep) = state.last_report.write() {
        *rep = bundle.report.clone();
    }
    if let Ok(mut ts) = state.last_preflight_at.write() {
        *ts = Some(Instant::now());
    }
    state.initial_preflight_done.store(true, Ordering::Release);
    if let Ok(mut snap) = state.snapshot.write() {
        *snap = bundle.snapshot.clone();
    }
    let _ = app.emit("guard://preflight-updated", bundle.report);
    let _ = app.emit("guard://snapshot", bundle.snapshot);
    Ok(format!("已重置节点「{cur_node}」的漂移基准并完成复测验收。"))
}

#[tauri::command]
async fn get_live_connections(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<Vec<ClaudeConn>, String> {
    let mut conns = get_live_claude_connections().await;
    let acked = state
        .acked_flow_ids
        .read()
        .map(|s| s.clone())
        .unwrap_or_default();
    for c in &mut conns {
        if acked.contains(&c.id) {
            c.acked = true;
        }
    }
    let live_anom = conns
        .iter()
        .filter(|c| c.anomaly && !c.acked)
        .count();
    if let Ok(mut snap) = state.snapshot.write() {
        let node_issue = usize::from(snap.node_down || snap.node_drift_warn);
        let new_total = live_anom + node_issue;
        if snap.live_flow_anomalies != live_anom || snap.active_flow_anomalies != new_total {
            snap.live_flow_anomalies = live_anom;
            snap.active_flow_anomalies = new_total;
            let _ = app.emit("guard://snapshot", snap.clone());
        }
    }
    Ok(conns)
}

/// BUG-P1-20：将用户确认已处理的实时异常连接 ID 登记到后端状态，立即重算并广播 GuardSnapshot，同步消退侧边栏与 HUD 报警灯
#[tauri::command]
async fn ack_flow_anomalies(
    window: tauri::WebviewWindow,
    app: AppHandle,
    state: State<'_, AppState>,
    ids: Vec<String>,
) -> Result<GuardSnapshot, String> {
    ensure_main_window_caller(&window, "ack_flow_anomalies")?;
    let mut conns = get_live_claude_connections().await;
    if let Ok(mut acked) = state.acked_flow_ids.write() {
        for id in ids {
            if !id.is_empty() {
                acked.insert(id);
            }
        }
        // P2-5：超过上限时仅保留当前仍在线的连接 ID 交集，避免暴力 clear() 复活刚确认的实时告警
        if acked.len() > 2000 {
            let live_ids: std::collections::HashSet<&str> =
                conns.iter().map(|c| c.id.as_str()).collect();
            acked.retain(|id| live_ids.contains(id.as_str()));
        }
    }
    let acked = state
        .acked_flow_ids
        .read()
        .map(|s| s.clone())
        .unwrap_or_default();
    for c in &mut conns {
        if acked.contains(&c.id) {
            c.acked = true;
        }
    }
    let live_anom = conns
        .iter()
        .filter(|c| c.anomaly && !c.acked)
        .count();
    let snap_out = if let Ok(mut snap) = state.snapshot.write() {
        let node_issue = usize::from(snap.node_down || snap.node_drift_warn);
        snap.live_flow_anomalies = live_anom;
        snap.active_flow_anomalies = live_anom + node_issue;
        snap.clone()
    } else {
        return Err("更新流量快照锁失败".into());
    };
    let _ = app.emit("guard://snapshot", snap_out.clone());
    Ok(snap_out)
}

#[tauri::command]
async fn close_connection(
    window: tauri::WebviewWindow,
    app: AppHandle,
    state: State<'_, AppState>,
    id: String,
) -> Result<(), String> {
    ensure_main_window_caller(&window, "close_connection")?;
    logger::log_warn("traffic", format!("手动掐断连接: id={id}"));
    close_mihomo_connection(&id).await?;
    let acked = state
        .acked_flow_ids
        .read()
        .map(|s| s.clone())
        .unwrap_or_default();
    let live_anom = get_live_claude_connections()
        .await
        .into_iter()
        .filter(|c| c.anomaly && !acked.contains(&c.id))
        .count();
    if let Ok(mut snap) = state.snapshot.write() {
        let node_issue = usize::from(snap.node_down || snap.node_drift_warn);
        snap.live_flow_anomalies = live_anom;
        snap.active_flow_anomalies = live_anom + node_issue;
        let _ = app.emit("guard://snapshot", snap.clone());
    }
    Ok(())
}

#[tauri::command]
async fn kill_claude_processes(
    window: tauri::WebviewWindow,
    app: AppHandle,
    state: State<'_, AppState>,
    clean_telemetry: bool,
) -> Result<KillReport, String> {
    ensure_main_window_caller(&window, "kill_claude_processes")?;
    let mut report = tokio::task::spawn_blocking(move || kill_claude_process_tree(clean_telemetry))
        .await
        .map_err(|e| format!("强杀进程任务调度失败: {e}"))?;
    let hold_secs = state
        .config
        .read()
        .map(|c| c.kill_hold_seconds)
        .unwrap_or(45);
    let hold = start_kill_hold_internal(
        &app,
        &state,
        hold_secs,
        "强杀 Claude 进程后自动启用防复活持续盯防",
    );
    report.kill_hold_active = hold.active;
    report.kill_hold_remaining_secs = hold.remaining_secs;
    if !report.message.contains("防复活盯防") {
        report.message = format!(
            "{} 已启动 {}s 防复活持续盯防锁。",
            report.message, hold.remaining_secs
        );
    }
    if let Ok(mut snap) = state.snapshot.write() {
        snap.bg_claude_procs = report.after_count;
        apply_kill_hold_to_snapshot(&mut snap, &hold);
        let _ = app.emit("guard://snapshot", snap.clone());
    }
    Ok(report)
}

#[tauri::command]
async fn start_kill_hold_cmd(
    window: tauri::WebviewWindow,
    app: AppHandle,
    state: State<'_, AppState>,
    duration_secs: Option<u32>,
    reason: Option<String>,
) -> Result<KillHoldSnapshot, String> {
    ensure_main_window_caller(&window, "start_kill_hold_cmd")?;
    let _ = tokio::task::spawn_blocking(|| kill_claude_process_tree(false)).await;
    let default_secs = state
        .config
        .read()
        .map(|c| c.kill_hold_seconds)
        .unwrap_or(45);
    let secs = duration_secs.unwrap_or(default_secs).clamp(10, 300);
    Ok(start_kill_hold_internal(
        &app,
        &state,
        secs,
        reason.as_deref().unwrap_or("手动启用强杀防复活持续盯防锁"),
    ))
}

#[tauri::command]
fn release_kill_hold_cmd(
    window: tauri::WebviewWindow,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<KillHoldSnapshot, String> {
    ensure_main_window_caller(&window, "release_kill_hold_cmd")?;
    // 熔断激活期间或备份/还原事务锁持有期间，严禁外部单独拆掉盯防锁
    let ks_active = state
        .killswitch
        .read()
        .map(|k| k.active)
        .unwrap_or(false);
    let tx_locked = state
        .kill_hold
        .write()
        .map(|mut kh| kh.snapshot_and_sweep(Instant::now()).tx_locked)
        .unwrap_or(false);
    if ks_active || tx_locked {
        if let Ok(mut kh) = state.kill_hold.write() {
            return Ok(kh.snapshot_and_sweep(Instant::now()));
        }
    }
    Ok(release_kill_hold_internal(
        &app,
        &state,
        "用户手动解除防复活持续盯防锁",
    ))
}

#[tauri::command]
async fn trigger_killswitch(
    window: tauri::WebviewWindow,
    app: AppHandle,
    state: State<'_, AppState>,
    reason: Option<String>,
) -> Result<KillSwitchState, String> {
    ensure_main_window_caller(&window, "trigger_killswitch")?;
    let anti_flush = state
        .config
        .read()
        .map(|c| c.anti_upload_flush)
        .unwrap_or(true);
    let reason_str = reason.as_deref().unwrap_or("手动触发 4 层紧急防回传与出站阻断");
    logger::log_warn(
        "killswitch",
        format!("[{FD_ERR_KILL_SWITCH}] 触发 4 层紧急熔断: {reason_str}"),
    );

    let Some(_ks_guard) = try_acquire_killswitch_trigger_lock() else {
        let cur = state
            .killswitch
            .read()
            .map(|k| k.clone())
            .unwrap_or_default();
        return Ok(cur);
    };
    let ks = trigger_four_layer_killswitch(reason_str, anti_flush).await;
    // 增量 17 + BUG-P0-05：熔断激活期间保持幂等事务级防复活锁定，防止并发/重复熔断泄漏引用计数
    acquire_killswitch_tx_once(&app, &state, &format!("熔断事务锁定: {reason_str}"));

    if let Ok(mut guard) = state.killswitch.write() {
        *guard = ks.clone();
    }
    let bg_after = tokio::task::spawn_blocking(|| list_claude_processes().len() as u32)
        .await
        .unwrap_or(0);
    let hs_now = state
        .kill_hold
        .write()
        .ok()
        .map(|mut kh| kh.snapshot_and_sweep(Instant::now()));
    let snap_emit = if let Ok(mut snap) = state.snapshot.write() {
        snap.kill_switch_active = ks.active;
        snap.health_level = "danger".into();
        snap.status_label = "已自动熔断".into();
        snap.bg_claude_procs = bg_after;
        if let Some(ref hs) = hs_now {
            apply_kill_hold_to_snapshot(&mut snap, hs);
        }
        snap.hud_events.insert(
            0,
            HudEventLine {
                message: format!(
                    "[{FD_ERR_KILL_SWITCH}] 防火墙已锁死出站（掐断 {} 条连接）",
                    ks.claude_connections_closed
                ),
                time: ks.updated_at.clone(),
                level: "danger".into(),
                target_tab: "console".into(),
            },
        );
        snap.hud_events.truncate(2);
        Some(snap.clone())
    } else {
        None
    };
    if let Some(ref s) = snap_emit {
        emit_killswitch_and_snapshot(&app, &ks, s);
    } else {
        let _ = app.emit("guard://killswitch", ks.clone());
    }
    dispatch_killswitch_alert(
        &app,
        &state,
        "manual",
        true,
        "FD Claude Guard 危急熔断已触发",
        reason_str,
    );
    Ok(ks)
}

#[tauri::command]
async fn force_release_killswitch(
    window: tauri::WebviewWindow,
    app: AppHandle,
    state: State<'_, AppState>,
    confirmed: bool,
) -> Result<KillSwitchState, String> {
    ensure_main_window_caller(&window, "force_release_killswitch")?;
    let (bg_procs, ks) = tokio::task::spawn_blocking(move || {
        let bg = list_claude_processes().len() as u32;
        release_killswitch(confirmed, bg).map(|k| (bg, k))
    })
    .await
    .map_err(|e| format!("解除熔断任务调度失败: {e}"))??;
    logger::log_warn(
        "killswitch",
        format!("解除防火墙熔断: confirmed={confirmed} bg_procs={bg_procs}"),
    );
    // 解除熔断时同步彻底释放熔断事务盯防锁；仅当仍有残留进程存活时才衔接短时倒计时盯防，0 进程时直接干净放行
    let post_hold = if bg_procs > 0 {
        Some(
            state
                .config
                .read()
                .map(|c| c.kill_hold_seconds)
                .unwrap_or(45),
        )
    } else {
        None
    };
    // release_killswitch 内部已处理 CoworkVMService 恢复，这里统一收口状态广播、去重重置与回滚缓存失效
    finalize_killswitch_cleared(&app, &state, ks.clone(), post_hold, false).await;
    // 清空预检缓存并在后台触发一次真实探针复测，确认解除后网络与规则恢复有效
    if let Ok(mut ts) = state.last_preflight_at.write() {
        *ts = None;
    }
    let app_recheck = app.clone();
    tauri::async_runtime::spawn(async move {
        let st = app_recheck.state::<AppState>();
        if let Ok(_gate) = st.preflight_gate.try_lock() {
            let cfg = st.config.read().map(|c| c.clone()).unwrap_or_default();
            let cur_procs = tokio::task::spawn_blocking(|| list_claude_processes().len() as u32)
                .await
                .unwrap_or(0);
            let mut bundle = run_all_preflight_checks(&cfg, cur_procs).await;
            merge_killswitch_and_log_triggers(&st, &mut bundle.snapshot);
            if let Ok(mut r) = st.last_report.write() {
                *r = bundle.report.clone();
            }
            if let Ok(mut ts) = st.last_preflight_at.write() {
                *ts = Some(Instant::now());
            }
            if let Ok(mut s) = st.snapshot.write() {
                *s = bundle.snapshot.clone();
            }
            let _ = app_recheck.emit("guard://preflight-updated", bundle.report);
            let _ = app_recheck.emit("guard://snapshot", bundle.snapshot);
        };
    });
    Ok(ks)
}

#[tauri::command]
async fn get_log_analysis(state: State<'_, AppState>) -> Result<LogAnalysisReport, String> {
    let extra = state
        .injected_logs
        .read()
        .map(|v| v.clone())
        .unwrap_or_default();
    let acked_ids = state
        .config
        .read()
        .map(|c| c.acked_log_ids.clone())
        .unwrap_or_default();
    let (events, stats) =
        tokio::task::spawn_blocking(move || collect_log_analysis_with_acked(&extra, &acked_ids))
            .await
            .map_err(|e| format!("扫描日志任务调度失败: {e}"))?;
    Ok(LogAnalysisReport { events, stats })
}

/// T-202：持久化日志已读 ID 集合并立即重算 GuardSnapshot 广播至主窗口与悬浮窗（彻底解决已读后悬浮窗仍显异常与重启复发）
#[tauri::command]
async fn ack_log_events(
    window: tauri::WebviewWindow,
    app: AppHandle,
    state: State<'_, AppState>,
    ids: Vec<String>,
) -> Result<GuardSnapshot, String> {
    ensure_main_window_caller(&window, "ack_log_events")?;
    if !ids.is_empty() {
        let cfg_path = state.config_path.clone();
        let cfg_to_save = if let Ok(mut cfg) = state.config.write() {
            for id in ids {
                if !id.is_empty() && !cfg.acked_log_ids.iter().any(|x| x == &id) {
                    cfg.acked_log_ids.push(id);
                }
            }
            if cfg.acked_log_ids.len() > 500 {
                let drop_n = cfg.acked_log_ids.len() - 500;
                cfg.acked_log_ids.drain(0..drop_n);
            }
            Some(cfg.clone())
        } else {
            None
        };
        if let Some(cfg_snap) = cfg_to_save {
            let _ = tokio::task::spawn_blocking(move || save_config(&cfg_path, &cfg_snap)).await;
        }
    }
    recompute_and_emit_log_ack_snapshot(&app, &state).await
}

/// 一次性将后端 watchdog 当前全部未读日志事件（含所有折叠子 ID）持久化标为已读并广播清零快照，彻底根除前后端 ID 体系不一致导致的角标反弹
#[tauri::command]
async fn ack_all_log_events(
    window: tauri::WebviewWindow,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<GuardSnapshot, String> {
    ensure_main_window_caller(&window, "ack_all_log_events")?;
    let extra = state
        .injected_logs
        .read()
        .map(|v| v.clone())
        .unwrap_or_default();
    let acked_ids = state
        .config
        .read()
        .map(|c| c.acked_log_ids.clone())
        .unwrap_or_default();
    let (events, _) =
        tokio::task::spawn_blocking(move || collect_log_analysis_with_acked(&extra, &acked_ids))
            .await
            .map_err(|e| format!("采集待标已读日志事件失败: {e}"))?;

    let mut all_ids: Vec<String> = Vec::new();
    for ev in &events {
        if ev.anomaly && !ev.acked {
            all_ids.push(ev.id.clone());
            for cid in &ev.collapsed_ids {
                if !cid.is_empty() {
                    all_ids.push(cid.clone());
                }
            }
        }
    }

    if !all_ids.is_empty() {
        let cfg_path = state.config_path.clone();
        let cfg_to_save = if let Ok(mut cfg) = state.config.write() {
            for id in all_ids {
                if !id.is_empty() && !cfg.acked_log_ids.iter().any(|x| x == &id) {
                    cfg.acked_log_ids.push(id);
                }
            }
            if cfg.acked_log_ids.len() > 500 {
                let drop_n = cfg.acked_log_ids.len() - 500;
                cfg.acked_log_ids.drain(0..drop_n);
            }
            Some(cfg.clone())
        } else {
            None
        };
        if let Some(cfg_snap) = cfg_to_save {
            let _ = tokio::task::spawn_blocking(move || save_config(&cfg_path, &cfg_snap)).await;
        }
    }

    recompute_and_emit_log_ack_snapshot(&app, &state).await
}

async fn recompute_and_emit_log_ack_snapshot(
    app: &AppHandle,
    state: &State<'_, AppState>,
) -> Result<GuardSnapshot, String> {
    let extra = state
        .injected_logs
        .read()
        .map(|v| v.clone())
        .unwrap_or_default();
    let acked_ids = state
        .config
        .read()
        .map(|c| c.acked_log_ids.clone())
        .unwrap_or_default();
    let (events, stats) =
        tokio::task::spawn_blocking(move || collect_log_analysis_with_acked(&extra, &acked_ids))
            .await
            .map_err(|e| format!("刷新已读游标失败: {e}"))?;

    let updated = {
        let mut snap = state
            .snapshot
            .write()
            .map_err(|_| "写入快照锁失败".to_string())?;
        snap.unread_log_anomalies = stats.total_anomalies;
        snap.unread_log_critical = stats.critical_count;
        snap.unread_log_warnings = stats.warning_count;
        // 全部已读后清理仅由已读日志点亮的过期日志守则高亮，并保留 24h 冷静期等配置型守则
        if stats.total_anomalies == 0 {
            let calm_on = state.config.read().map(|c| c.calm_24h).unwrap_or(false);
            snap.triggered_playbook_ids
                .retain(|id| calm_on && id == "pb_24h");
            snap.hud_events.retain(|e| e.target_tab != "logs");
        } else {
            for ev in events.iter().filter(|e| e.anomaly && !e.acked) {
                if let Some(ref rid) = ev.rule_id {
                    if !snap.triggered_playbook_ids.iter().any(|x| x == rid) {
                        snap.triggered_playbook_ids.push(rid.clone());
                    }
                }
            }
        }
        snap.clone()
    };
    let _ = app.emit("guard://snapshot", updated.clone());
    Ok(updated)
}

#[tauri::command]
fn simulate_log_anomaly(
    window: tauri::WebviewWindow,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<LogEvent, String> {
    ensure_main_window_caller(&window, "simulate_log_anomaly")?;
    let ev = LogEvent {
        id: format!("sim-{}", chrono::Local::now().timestamp_millis()),
        rule_id: Some("pb_rate".into()),
        anomaly: true,
        simulated: true,
        acked: false,
        level: "warn".into(),
        tag: "高并发 429".into(),
        time: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        file: "simulated:57688".into(),
        line: 57688,
        title: "【模拟演示】检测到连续 429 限流与 4 个并行 sideSession".into(),
        cause: "模拟演示触发（非真实日志）：用于演练日志异常联动点亮安全守则的效果，随时可一键清空模拟记录。".into(),
        context: "57688 [warn] [SIMULATED] HTTP 429 rate_limit_error (active sideSessions=4)".into(),
        repeat_count: 1,
        collapsed_ids: Vec::new(),
        attribution_clue: None,
    };
    logger::log_info("watchdog", "注入模拟高并发 429 联动演示事件，点亮 pb_rate");
    if let Ok(mut list) = state.injected_logs.write() {
        list.insert(0, ev.clone());
        list.truncate(20);
    }
    let snap_to_emit = if let Ok(mut snap) = state.snapshot.write() {
        if !snap.triggered_playbook_ids.iter().any(|x| x == "pb_rate") {
            snap.triggered_playbook_ids.push("pb_rate".to_string());
        }
        snap.unread_log_anomalies = snap.unread_log_anomalies.saturating_add(1);
        snap.unread_log_warnings = snap.unread_log_warnings.saturating_add(1);
        snap.hud_events.insert(
            0,
            HudEventLine {
                message: "【模拟】守则联动：日志捕获连续 429 高并发限流".into(),
                time: chrono::Local::now().format("%H:%M").to_string(),
                level: "warn".into(),
                target_tab: "logs".into(),
            },
        );
        snap.hud_events.truncate(2);
        Some(snap.clone())
    } else {
        None
    };
    if let Some(s) = snap_to_emit {
        let _ = app.emit("guard://snapshot", s);
    }
    dispatch_native_alert(
        &app,
        &state,
        "warn:rate_429",
        false,
        "FD Claude Guard 预警（模拟）：高并发 429",
        "日志实时监听联动演示：已高亮安全守则。",
    );
    Ok(ev)
}

#[tauri::command]
async fn clear_simulated_logs(
    window: tauri::WebviewWindow,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<usize, String> {
    ensure_main_window_caller(&window, "clear_simulated_logs")?;
    let removed = if let Ok(mut list) = state.injected_logs.write() {
        let len = list.len();
        list.clear();
        len
    } else {
        0
    };
    let acked_ids = state
        .config
        .read()
        .map(|c| c.acked_log_ids.clone())
        .unwrap_or_default();
    let (events, stats) =
        tokio::task::spawn_blocking(move || collect_log_analysis_with_acked(&[], &acked_ids))
            .await
            .map_err(|e| format!("清空模拟日志重扫任务失败: {e}"))?;

    let calm_on = state.config.read().map(|c| c.calm_24h).unwrap_or(false);
    let snap_to_emit = if let Ok(mut snap) = state.snapshot.write() {
        snap.unread_log_anomalies = stats.total_anomalies;
        snap.unread_log_critical = stats.critical_count;
        snap.unread_log_warnings = stats.warning_count;
        if stats.total_anomalies == 0 {
            snap.triggered_playbook_ids
                .retain(|id| calm_on && id == "pb_24h");
            snap.hud_events.retain(|e| e.target_tab != "logs");
        } else {
            for ev in events.iter().filter(|e| e.anomaly && !e.acked) {
                if let Some(ref rid) = ev.rule_id {
                    if !snap.triggered_playbook_ids.contains(rid) {
                        snap.triggered_playbook_ids.push(rid.clone());
                    }
                }
            }
        }
        Some(snap.clone())
    } else {
        None
    };
    if let Some(s) = snap_to_emit {
        let _ = app.emit("guard://snapshot", s);
    }
    Ok(removed)
}

/// T-303：生成当前环境与 72h 封号前置归因的脱敏载荷预览 JSON（供环境维护弹窗与守卫配置样本预览共用）
#[tauri::command]
async fn preview_anonymous_feedback_payload(state: State<'_, AppState>) -> Result<String, String> {
    let snap = state
        .snapshot
        .read()
        .map_err(|_| "读取快照锁失败".to_string())?
        .clone();
    let rep = state
        .last_report
        .read()
        .map_err(|_| "读取体检锁失败".to_string())?
        .clone();
    let extra = state
        .injected_logs
        .read()
        .map(|v| v.clone())
        .unwrap_or_default();
    let acked = state
        .config
        .read()
        .map(|c| c.acked_log_ids.clone())
        .unwrap_or_default();
    let install_short = anonymous_install_short_id();

    tokio::task::spawn_blocking(move || {
        let (events, stats) = collect_log_analysis_with_acked(&extra, &acked);
        let payload = build_anonymized_feedback_payload(
            &install_short,
            &snap,
            &rep,
            &events,
            stats.timezone_jump_warning.as_deref(),
        );
        serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".into())
    })
    .await
    .map_err(|e| format!("生成脱敏载荷预览失败: {e}"))
}

/// T-303：用户主动点击「一键匿名上报排障」异步提交脱敏诊断快照并生成唯一单号
#[tauri::command]
async fn submit_anonymous_feedback_report_cmd(
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
) -> Result<FeedbackReportResult, String> {
    ensure_main_window_caller(&window, "submit_anonymous_feedback_report_cmd")?;
    let snap = state
        .snapshot
        .read()
        .map_err(|_| "读取快照锁失败".to_string())?
        .clone();
    let rep = state
        .last_report
        .read()
        .map_err(|_| "读取体检锁失败".to_string())?
        .clone();
    let extra = state
        .injected_logs
        .read()
        .map(|v| v.clone())
        .unwrap_or_default();
    let acked = state
        .config
        .read()
        .map(|c| c.acked_log_ids.clone())
        .unwrap_or_default();
    let install_short = anonymous_install_short_id();
    let api_endpoint = telemetry_api_endpoint();

    let (events, stats) =
        tokio::task::spawn_blocking(move || collect_log_analysis_with_acked(&extra, &acked))
            .await
            .map_err(|e| format!("采集脱敏日志失败: {e}"))?;

    submit_anonymous_feedback_report(
        api_endpoint.as_deref(),
        &install_short,
        &snap,
        &rep,
        &events,
        stats.timezone_jump_warning.as_deref(),
    )
    .await
}

#[tauri::command]
async fn inspect_telemetry_data() -> Result<TelemetryInspection, String> {
    tokio::task::spawn_blocking(inspect_local_telemetry)
        .await
        .map_err(|e| format!("遥测扫描调度失败: {e}"))
}

/// 提交「AI 工具箱 · 功能祈愿池」投票与自定义心愿至 diag-worker D1 数据库
/// 优先直连提交，直连失败或非 2xx 时自动通过本机 Clash 混合端口代理兜底重发，全程写入结构化诊断日志
#[tauri::command]
async fn submit_wishlist_vote(
    window: tauri::WebviewWindow,
    selected_items: Vec<String>,
    custom_wishes: Vec<String>,
    device_info: Option<String>,
) -> Result<bool, String> {
    ensure_main_window_caller(&window, "submit_wishlist_vote")?;
    if selected_items.is_empty() && custom_wishes.is_empty() {
        return Ok(false);
    }
    let Some(base_url) = telemetry_api_endpoint() else {
        logger::log_warn("wishlist", "祈愿上报跳过：未配置遥测端点");
        return Ok(false);
    };
    let started = Instant::now();
    let url = format!("{}/api/v1/wishlist", base_url.trim_end_matches('/'));
    let install_short = anonymous_install_short_id();
    let os_desc = format!("{}/{}", std::env::consts::OS, std::env::consts::ARCH);
    let dev_str = match device_info {
        Some(extra) if !extra.trim().is_empty() => format!("{os_desc} | {}", extra.trim()),
        _ => os_desc,
    };
    let safe_dev_str = crate::maintenance::sanitize_for_telemetry(&dev_str);
    let safe_selected_items: Vec<String> = selected_items
        .iter()
        .map(|s| crate::maintenance::sanitize_for_telemetry(s))
        .collect();
    let safe_custom_wishes: Vec<String> = custom_wishes
        .iter()
        .map(|s| crate::maintenance::sanitize_for_telemetry(s))
        .collect();

    let payload = serde_json::json!({
        "install_id_hash": install_short,
        "device_info": safe_dev_str,
        "app_version": env!("CARGO_PKG_VERSION"),
        "selected_items": safe_selected_items,
        "custom_wishes": safe_custom_wishes,
    });

    // 1) 优先直连提交
    let direct_res = match reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(6))
        .build()
    {
        Ok(client) => client.post(&url).json(&payload).send().await,
        Err(e) => {
            logger::log_warn("wishlist", format!("构建祈愿直连客户端失败: {e}"));
            return Err(format!("构建祈愿上报客户端失败: {e}"));
        }
    };

    let direct_err = match direct_res {
        Ok(resp) if resp.status().is_success() => {
            logger::log_event(
                "INFO",
                "wishlist",
                "wishlist_submitted",
                Some(started.elapsed().as_millis() as u64),
                format!(
                    "祈愿提交成功（直连 HTTP {} | 选项 {} 项 | 自定义 {} 条）",
                    resp.status().as_u16(),
                    selected_items.len(),
                    custom_wishes.len()
                ),
                Some(serde_json::json!({
                    "viaProxy": false,
                    "status": resp.status().as_u16(),
                    "selectedCount": selected_items.len(),
                    "customCount": custom_wishes.len(),
                })),
            );
            return Ok(true);
        }
        Ok(resp) => format!("HTTP {}", resp.status().as_u16()),
        Err(e) => e.to_string(),
    };

    // 2) 直连失败或非 2xx 时，自动经本机 Clash 混合端口兜底重试（防国内直连 Workers 偶发丢单）
    let mixed_port = crate::preflight::resolve_active_mixed_port().await;
    let proxy_url = format!("http://127.0.0.1:{mixed_port}");
    if let Ok(proxy) = reqwest::Proxy::all(&proxy_url) {
        if let Ok(proxy_client) = reqwest::Client::builder()
            .proxy(proxy)
            .timeout(std::time::Duration::from_secs(8))
            .build()
        {
            match proxy_client.post(&url).json(&payload).send().await {
                Ok(resp) if resp.status().is_success() => {
                    logger::log_event(
                        "INFO",
                        "wishlist",
                        "wishlist_submitted",
                        Some(started.elapsed().as_millis() as u64),
                        format!(
                            "祈愿提交成功（本地代理 :{mixed_port} 兜底 HTTP {} | 选项 {} 项 | 自定义 {} 条）",
                            resp.status().as_u16(),
                            selected_items.len(),
                            custom_wishes.len()
                        ),
                        Some(serde_json::json!({
                            "viaProxy": true,
                            "proxyPort": mixed_port,
                            "status": resp.status().as_u16(),
                            "selectedCount": selected_items.len(),
                            "customCount": custom_wishes.len(),
                            "directErr": direct_err,
                        })),
                    );
                    return Ok(true);
                }
                Ok(resp) => {
                    let msg = format!(
                        "祈愿提交失败：直连({direct_err}) 与 代理:{mixed_port}(HTTP {}) 均未成功",
                        resp.status().as_u16()
                    );
                    logger::log_event(
                        "WARN",
                        "wishlist",
                        "wishlist_submit_failed",
                        Some(started.elapsed().as_millis() as u64),
                        &msg,
                        Some(serde_json::json!({
                            "directErr": direct_err,
                            "proxyPort": mixed_port,
                            "proxyStatus": resp.status().as_u16(),
                        })),
                    );
                    return Ok(false);
                }
                Err(e) => {
                    let msg = format!(
                        "祈愿提交失败：直连({direct_err}) 与 代理:{mixed_port}({e}) 均网络异常"
                    );
                    logger::log_event(
                        "WARN",
                        "wishlist",
                        "wishlist_submit_failed",
                        Some(started.elapsed().as_millis() as u64),
                        &msg,
                        Some(serde_json::json!({
                            "directErr": direct_err,
                            "proxyPort": mixed_port,
                            "proxyErr": e.to_string(),
                        })),
                    );
                    return Err(msg);
                }
            }
        }
    }

    let msg = format!("祈愿上报网络失败: {direct_err}");
    logger::log_event(
        "WARN",
        "wishlist",
        "wishlist_submit_failed",
        Some(started.elapsed().as_millis() as u64),
        &msg,
        None,
    );
    Err(msg)
}

#[tauri::command]
async fn cleanup_all_guard_firewall_rules_cmd(
    window: tauri::WebviewWindow,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<String, String> {
    ensure_main_window_caller(&window, "cleanup_all_guard_firewall_rules_cmd")?;
    let msg = tokio::task::spawn_blocking(
        crate::killswitch::cleanup_all_guard_firewall_rules_elevated,
    )
    .await
    .map_err(|e| format!("防火墙清理调度失败: {e}"))??;
    let next_ks = {
        let mut ks = state
            .killswitch
            .read()
            .map(|g| g.clone())
            .unwrap_or_default();
        ks.active = false;
        ks.firewall_applied = false;
        ks.reason = msg.clone();
        ks.updated_at = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
        ks
    };
    finalize_killswitch_cleared(&app, &state, next_ks, None, true).await;
    Ok(msg)
}

#[tauri::command]
async fn confirm_primary_org_binding(
    window: tauri::WebviewWindow,
    app: AppHandle,
    state: State<'_, AppState>,
    org_id: String,
) -> Result<PreflightReport, String> {
    ensure_main_window_caller(&window, "confirm_primary_org_binding")?;
    let _gate = state.preflight_gate.lock().await;
    let updated_cfg = {
        let mut guard = state
            .config
            .write()
            .map_err(|_| "写入配置锁失败".to_string())?;
        guard.bound_primary_org_id = if org_id.trim().is_empty() {
            None
        } else {
            Some(org_id.trim().to_string())
        };
        guard.clone()
    };
    let cfg_path = state.config_path.clone();
    let cfg_to_save = updated_cfg.clone();
    tokio::task::spawn_blocking(move || save_config(&cfg_path, &cfg_to_save))
        .await
        .map_err(|e| format!("保存主号绑定调度失败: {e}"))??;
    logger::log_event(
        "INFO",
        "preflight",
        "primary_org_rebound",
        None,
        format!("用户二次确认更新单号卫生锁绑定主号: {}", org_id.trim()),
        None,
    );
    let bg_procs = tokio::task::spawn_blocking(|| list_claude_processes().len() as u32)
        .await
        .unwrap_or(0);
    let mut bundle = run_all_preflight_checks(&updated_cfg, bg_procs).await;
    merge_killswitch_and_log_triggers(&state, &mut bundle.snapshot);
    if let Ok(mut rep) = state.last_report.write() {
        *rep = bundle.report.clone();
    }
    if let Ok(mut ts) = state.last_preflight_at.write() {
        *ts = Some(Instant::now());
    }
    state.initial_preflight_done.store(true, Ordering::Release);
    if let Ok(mut snap) = state.snapshot.write() {
        *snap = bundle.snapshot.clone();
    }
    let _ = app.emit("guard://config-changed", updated_cfg);
    let _ = app.emit("guard://preflight-updated", bundle.report.clone());
    let _ = app.emit("guard://snapshot", bundle.snapshot);
    Ok(bundle.report)
}

#[tauri::command]
async fn confirm_current_account(
    window: tauri::WebviewWindow,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<PreflightReport, String> {
    ensure_main_window_caller(&window, "confirm_current_account")?;
    let _gate = state.preflight_gate.lock().await;
    let (confirmed_org_key, confirm_msg) = tokio::task::spawn_blocking(
        crate::preflight::confirm_single_current_account_from_disk,
    )
    .await
    .map_err(|e| format!("确认当前账号调度失败: {e}"))??;
    persist_confirmed_single_account_key(&app, &state, Some(confirmed_org_key));
    logger::log_event(
        "INFO",
        "preflight",
        "current_account_confirmed",
        None,
        confirm_msg,
        None,
    );
    let cfg = state
        .config
        .read()
        .map_err(|_| "读取配置锁失败".to_string())?
        .clone();
    let bg_procs = tokio::task::spawn_blocking(|| list_claude_processes().len() as u32)
        .await
        .unwrap_or(0);
    let mut bundle = run_all_preflight_checks(&cfg, bg_procs).await;
    merge_killswitch_and_log_triggers(&state, &mut bundle.snapshot);
    if let Ok(mut rep) = state.last_report.write() {
        *rep = bundle.report.clone();
    }
    if let Ok(mut ts) = state.last_preflight_at.write() {
        *ts = Some(Instant::now());
    }
    state.initial_preflight_done.store(true, Ordering::Release);
    if let Ok(mut snap) = state.snapshot.write() {
        *snap = bundle.snapshot.clone();
    }
    let _ = app.emit("guard://preflight-updated", bundle.report.clone());
    let _ = app.emit("guard://snapshot", bundle.snapshot);
    Ok(bundle.report)
}

#[tauri::command]
async fn acknowledge_ban_warn_session(
    window: tauri::WebviewWindow,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<PreflightReport, String> {
    ensure_main_window_caller(&window, "acknowledge_ban_warn_session")?;
    let _gate = state.preflight_gate.lock().await;
    crate::preflight::acknowledge_ban_warn_in_session();
    logger::log_event(
        "INFO",
        "preflight",
        "ban_warn_acknowledged",
        None,
        "用户已在当前会话核实本地审查风险提示并放行",
        None,
    );
    let cfg = state
        .config
        .read()
        .map_err(|_| "读取配置锁失败".to_string())?
        .clone();
    let bg_procs = tokio::task::spawn_blocking(|| list_claude_processes().len() as u32)
        .await
        .unwrap_or(0);
    let mut bundle = run_all_preflight_checks(&cfg, bg_procs).await;
    merge_killswitch_and_log_triggers(&state, &mut bundle.snapshot);
    if let Ok(mut rep) = state.last_report.write() {
        *rep = bundle.report.clone();
    }
    if let Ok(mut ts) = state.last_preflight_at.write() {
        *ts = Some(Instant::now());
    }
    state.initial_preflight_done.store(true, Ordering::Release);
    if let Ok(mut snap) = state.snapshot.write() {
        *snap = bundle.snapshot.clone();
    }
    let _ = app.emit("guard://preflight-updated", bundle.report.clone());
    let _ = app.emit("guard://snapshot", bundle.snapshot);
    Ok(bundle.report)
}

#[tauri::command]
async fn list_backups() -> Result<Vec<BackupInfo>, String> {
    tokio::task::spawn_blocking(|| list_backups_in(&backups_dir()))
        .await
        .map_err(|e| format!("读取备份列表失败: {e}"))
}

#[tauri::command]
async fn inspect_claude_data_roots() -> Result<maintenance::ClaudeDataRootsSummary, String> {
    tokio::task::spawn_blocking(maintenance::inspect_claude_data_roots_summary)
        .await
        .map_err(|e| format!("扫描目录摘要失败: {e}"))
}

#[tauri::command]
async fn inspect_claude_desktop_install_cmd() -> Result<process::ClaudeDesktopInstallInfo, String> {
    tokio::task::spawn_blocking(process::inspect_claude_desktop_install)
        .await
        .map_err(|e| format!("探测 Claude Desktop 安装信息失败: {e}"))
}

#[tauri::command]
async fn preview_claude_cleanup_plan_cmd() -> Result<CleanupPlanPreview, String> {
    tokio::task::spawn_blocking(preview_claude_cleanup_plan)
        .await
        .map_err(|e| format!("预扫描清理清单失败: {e}"))
}

#[tauri::command]
async fn delete_backup(
    window: tauri::WebviewWindow,
    file_name: String,
) -> Result<String, String> {
    ensure_main_window_caller(&window, "delete_backup")?;
    tokio::task::spawn_blocking(move || delete_backup_file_in(&backups_dir(), &file_name))
        .await
        .map_err(|e| format!("删除备份调度失败: {e}"))?
}

#[tauri::command]
async fn clear_all_backups(window: tauri::WebviewWindow) -> Result<usize, String> {
    ensure_main_window_caller(&window, "clear_all_backups")?;
    tokio::task::spawn_blocking(|| clear_all_backups_in(&backups_dir()))
        .await
        .map_err(|e| format!("清空备份调度失败: {e}"))?
}

#[tauri::command]
async fn backup_and_clean_claude(
    window: tauri::WebviewWindow,
    app: AppHandle,
    state: State<'_, AppState>,
    selected_categories: Option<Vec<String>>,
    skip_backup: Option<bool>,
) -> Result<BackupInfo, String> {
    if window.label() != "main" {
        return Err("安全拦截：仅主控制台窗口允许执行目录清理".into());
    }
    let skip_backup_flag = skip_backup.unwrap_or(false);
    acquire_kill_hold_tx(&app, &state, "原子备份清理期间防复活锁定");
    logger::log_info(
        "maintenance",
        format!(
            "开始执行异步清理本地目录: categories={:?}, skip_backup={skip_backup_flag}",
            selected_categories
        ),
    );
    let touches_desktop_auth = selected_categories
        .as_ref()
        .map(|cats| cats.iter().any(|c| c == "auth"))
        .unwrap_or(true);
    let should_reset_primary_org = selected_categories
        .as_ref()
        .map(|cats| {
            cats.iter()
                .any(|c| c == "auth" || c == "logs" || c == "cli_auth_and_backups")
        })
        .unwrap_or(true);
    let res = tokio::task::spawn_blocking(move || {
        crate::maintenance::backup_and_clean_claude_dirs_selected_with_options(
            selected_categories.as_deref(),
            skip_backup_flag,
        )
    })
    .await
    .map_err(|e| format!("备份清理后台线程异常: {e}"))
    .and_then(|r| r);
    // T-031：清理事务完成后立即释放事务锁，不再强挂 45 秒长盯防拦用户重新打开 Claude 登录
    release_kill_hold_tx(&app, &state, None);
    let info = res?;
    // T-046 + Zone-B P1-1：勾选清理登录态或日志后重置会话确认态与主档案缓存；但仅当真正清理桌面端 `auth` 时才解除本地 `latched_banned_orgs` 封号闩锁
    if should_reset_primary_org {
        crate::preflight::reset_console_session_on_cleanup();
        let audit_cache_path = crate::account_audit::default_audit_cache_path();
        if touches_desktop_auth {
            crate::account_audit::invalidate_profile_cloud_cache(&audit_cache_path, "default");
        } else {
            crate::account_audit::invalidate_profile_cloud_cache_preserve_ban_latch(
                &audit_cache_path,
                "default",
            );
        }
        if let Ok(mut cfg) = state.config.write() {
            if cfg.bound_primary_org_id.is_some() || cfg.confirmed_single_account_key.is_some() {
                cfg.bound_primary_org_id = None;
                cfg.confirmed_single_account_key = None;
                let _ = save_config(&state.config_path, &cfg);
                let _ = app.emit("guard://config-changed", cfg.clone());
                logger::log_info("maintenance", "清理登录态/日志后已自动重置旧会话确认态与缓存");
            }
        }
    }
    logger::log_info(
        "maintenance",
        format!("原子备份清理完成: {} ({})", info.file_name, info.size_label),
    );
    Ok(info)
}

#[tauri::command]
async fn create_manual_backup(window: tauri::WebviewWindow) -> Result<BackupInfo, String> {
    ensure_main_window_caller(&window, "create_manual_backup")?;
    let info = tokio::task::spawn_blocking(create_manual_backup_snapshot)
        .await
        .map_err(|e| format!("手动备份线程异常: {e}"))??;
    logger::log_info(
        "maintenance",
        format!("已手动创建环境快照: {} ({})", info.file_name, info.size_label),
    );
    Ok(info)
}

#[tauri::command]
async fn restore_backup(
    window: tauri::WebviewWindow,
    app: AppHandle,
    state: State<'_, AppState>,
    file_name: String,
) -> Result<String, String> {
    if window.label() != "main" {
        return Err("安全拦截：仅主控制台窗口允许执行备份还原".into());
    }
    acquire_kill_hold_tx(&app, &state, "原子快照还原期间防复活锁定");
    logger::log_info("maintenance", format!("开始执行异步原子事务快照还原: {file_name}"));
    let fname = file_name.clone();
    let res = tokio::task::spawn_blocking(move || restore_backup_file(&fname))
        .await
        .map_err(|e| format!("原子还原线程异常: {e}"))
        .and_then(|r| r);
    release_kill_hold_tx(&app, &state, None);
    let msg = res?;
    logger::log_info("maintenance", &msg);
    Ok(msg)
}

#[tauri::command]
async fn export_ai_diagnostic_bundle_cmd(
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
    context_item_id: Option<String>,
) -> Result<DiagnosticBundleResult, String> {
    ensure_main_window_caller(&window, "export_ai_diagnostic_bundle_cmd")?;
    let cfg = state
        .config
        .read()
        .map_err(|_| "读取配置失败".to_string())?
        .clone();
    let snap = state
        .snapshot
        .read()
        .map_err(|_| "读取快照失败".to_string())?
        .clone();
    let report = state
        .last_report
        .read()
        .map_err(|_| "读取体检报告失败".to_string())?
        .clone();
    let extra = state
        .injected_logs
        .read()
        .map(|v| v.clone())
        .unwrap_or_default();

    tokio::task::spawn_blocking(move || {
        let (logs, _) = collect_log_analysis(&extra);
        export_ai_diagnostic_bundle(context_item_id.as_deref(), &cfg, &snap, &report, &logs)
    })
    .await
    .map_err(|e| format!("导出诊断包线程异常: {e}"))?
}

#[tauri::command]
fn open_file_folder(window: tauri::WebviewWindow, path: String) -> Result<(), String> {
    if window.label() != "main" {
        return Err("安全拦截：仅主控制台窗口允许打开本地目录".into());
    }
    open_folder_and_select(&path)
}

/// 严格校验允许经系统打开的官方白名单地址（防前缀拼接/userinfo 绕过与参数注入）
pub(crate) fn is_allowed_official_github_url(url: &str) -> bool {
    let trimmed = url.trim();
    const ALLOWED_EXACT_URLS: &[&str] = &[
        "ms-windows-store://pdp/?ProductId=9P6K58THS811",
    ];
    const ALLOWED_BASES: &[&str] = &[
        "https://github.com/CaesarLastKing/FD-ClaudeGuard",
        "https://github.com/clash-verge-rev/clash-verge-rev",
        "https://x.com/Caesar_LastKing",
        "https://claude.ai",
        "https://status.anthropic.com",
        "https://apps.microsoft.com/detail/9P6K58THS811",
    ];
    if trimmed.is_empty()
        || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
        || trimmed.contains('@')
        || trimmed.contains('\\')
        || trimmed.contains('"')
        || trimmed.contains('\'')
    {
        return false;
    }
    if ALLOWED_EXACT_URLS.contains(&trimmed) {
        return true;
    }
    ALLOWED_BASES.iter().any(|base| {
        trimmed == *base
            || trimmed
                .strip_prefix(base)
                .is_some_and(|rest| rest.starts_with('/') || rest.starts_with('?') || rest.starts_with('#'))
    })
}

/// 检测本机 Windows 是否已注册 Microsoft Store 协议（兼容 LTSC 等无商店精简系统）
#[cfg(windows)]
fn is_ms_store_protocol_registered() -> bool {
    winreg::RegKey::predef(winreg::enums::HKEY_CLASSES_ROOT)
        .open_subkey("ms-windows-store")
        .is_ok()
}

/// 白名单打开官方外部链接（仅允许官方白名单地址，支持直达微软商店并自动降级官网下载页）
#[tauri::command]
async fn open_external_url(window: tauri::WebviewWindow, url: String) -> Result<(), String> {
    if window.label() != "main" {
        return Err("安全拦截：仅主控制台窗口允许打开外部链接".into());
    }
    let trimmed = url.trim().to_string();
    if !is_allowed_official_github_url(&trimmed) {
        return Err("仅允许打开项目白名单内的官方地址".into());
    }
    tokio::task::spawn_blocking(move || {
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            if trimmed.starts_with("ms-windows-store://") {
                if is_ms_store_protocol_registered() {
                    // 使用 explorer.exe 原生拉起 UWP/MSIX 商店深度链接，避免 rundll32 解析查询参数异常
                    crate::config::system_command("explorer.exe")
                        .arg(&trimmed)
                        .spawn()
                        .map_err(|e| format!("打开 Microsoft Store 失败: {e}"))?;
                    return Ok(());
                }
                // 无微软商店的精简系统（如 LTSC）自动降级为 Anthropic 官方下载页
                crate::config::system_command("rundll32.exe")
                    .creation_flags(CREATE_NO_WINDOW)
                    .args(["url.dll,FileProtocolHandler", "https://claude.ai/download"])
                    .spawn()
                    .map_err(|e| format!("打开系统浏览器失败: {e}"))?;
                return Ok(());
            }
            crate::config::system_command("rundll32.exe")
                .creation_flags(CREATE_NO_WINDOW)
                .args(["url.dll,FileProtocolHandler", &trimmed])
                .spawn()
                .map_err(|e| format!("打开系统浏览器失败: {e}"))?;
            Ok(())
        }
        #[cfg(not(windows))]
        {
            let _ = trimmed;
            Ok(())
        }
    })
    .await
    .map_err(|e| format!("外部链接打开调度失败: {e}"))?
}

#[tauri::command]
async fn audit_startup_items(_state: State<'_, AppState>) -> Result<StartupAuditReport, String> {
    tokio::task::spawn_blocking(move || {
        // 以 Windows 真实高权限计划任务注册状态为准，绝不拿内存默认值假绿
        let real_guard_enabled = is_windows_autostart_task_enabled();
        audit_windows_startup_items(real_guard_enabled)
    })
    .await
    .map_err(|e| format!("启动项审计调度失败: {e}"))
}

#[tauri::command]
fn log_frontend_event(level: String, module: String, message: String) {
    let norm = match level.to_uppercase().as_str() {
        "ERROR" => "ERROR",
        "WARN" => "WARN",
        _ => "INFO",
    };
    let clean_mod: String = module
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        .take(64)
        .collect();
    let safe_mod = if clean_mod.is_empty() {
        "unknown".to_string()
    } else {
        clean_mod
    };
    // 限长至 4096 字节并安全按 UTF-8 字符边界截断，防超大前端载荷刷爆本地日志盘
    let mut end = message.len().min(4096);
    while end > 0 && !message.is_char_boundary(end) {
        end -= 1;
    }
    logger::write_log(norm, &format!("ui:{safe_mod}"), &message[..end]);
}

#[tauri::command]
fn open_guard_logs_dir(window: tauri::WebviewWindow) -> Result<String, String> {
    ensure_main_window_caller(&window, "open_guard_logs_dir")?;
    logger::open_logs_directory()
}

#[tauri::command]
fn get_recent_guard_logs(limit: Option<usize>) -> Vec<String> {
    logger::read_recent_logs(limit.unwrap_or(100))
}

fn persist_baseline_if_needed(
    state: &AppState,
    current_node: &str,
    landing_sig: Option<&str>,
    org_id: Option<&str>,
) {
    // 深度核验运行期间切的是临时备选节点，绝不改写用户基线
    if is_deep_audit_running() {
        return;
    }
    if let Ok(mut cfg) = state.config.write() {
        let mut changed = false;
        let valid_node = !current_node.trim().is_empty()
            && current_node != "未连接"
            && current_node != "未选节点"
            && current_node != "未配置 Claude-Fixed"
            && !is_blocked_node_name(current_node);
        if let Some(sig) = landing_sig {
            // 符合 3A：当用户在空闲态或本工具主动切换 Claude-Fixed 里的合规节点时，自动跟随更新基线并刷新对应 IP；
            // 但遵循 ND-02：Claude 运行中发生非本工具主动触发的节点变化时，绝不静默覆写基线！
            let node_changed = valid_node && cfg.locked_node_for_ip.as_deref() != Some(current_node);
            let allow_node_overwrite = if node_changed {
                let running = !list_claude_processes().is_empty();
                !running || is_recent_intentional_node_switch(current_node)
            } else {
                true
            };
            if allow_node_overwrite
                && (cfg.locked_node_for_ip.is_none() || cfg.locked_landing_ip.is_none() || node_changed)
                && valid_node
            {
                cfg.locked_node_for_ip = Some(current_node.to_string());
                cfg.locked_landing_ip = Some(sig.to_string());
                changed = true;
            }
        }
        let _ = org_id;
        if changed {
            let _ = save_config(&state.config_path, &cfg);
        }
    }
}

fn apply_kill_hold_to_snapshot(snap: &mut GuardSnapshot, hs: &KillHoldSnapshot) {
    snap.kill_hold_active = hs.active;
    snap.kill_hold_remaining_secs = hs.remaining_secs;
    snap.kill_hold_blocked_count = hs.blocked_count;
    snap.kill_hold_tx_locked = hs.tx_locked;
    snap.kill_hold_reason = hs.reason.clone();
}

fn start_kill_hold_internal(
    app: &AppHandle,
    state: &AppState,
    duration_secs: u32,
    reason: &str,
) -> KillHoldSnapshot {
    let hs = if let Ok(mut kh) = state.kill_hold.write() {
        let now = Instant::now();
        kh.start_hold(duration_secs, reason, now);
        kh.snapshot_and_sweep(now)
    } else {
        KillHoldSnapshot::default()
    };
    logger::log_event(
        "INFO",
        "kill_hold",
        "kill_hold_started",
        None,
        format!("启动防复活持续盯防锁: {}s ({reason})", hs.remaining_secs),
        Some(serde_json::json!({ "durationSecs": hs.remaining_secs, "reason": reason })),
    );
    if let Ok(mut snap) = state.snapshot.write() {
        apply_kill_hold_to_snapshot(&mut snap, &hs);
        let _ = app.emit("guard://snapshot", snap.clone());
    }
    hs
}

fn acquire_kill_hold_tx(app: &AppHandle, state: &AppState, reason: &str) {
    let hs = if let Ok(mut kh) = state.kill_hold.write() {
        let now = Instant::now();
        kh.acquire_tx_lock(reason, now);
        kh.snapshot_and_sweep(now)
    } else {
        KillHoldSnapshot::default()
    };
    logger::log_event(
        "INFO",
        "kill_hold",
        "kill_hold_tx_acquired",
        None,
        format!("开启事务级防复活锁定: {reason}"),
        None,
    );
    if let Ok(mut snap) = state.snapshot.write() {
        apply_kill_hold_to_snapshot(&mut snap, &hs);
        let _ = app.emit("guard://snapshot", snap.clone());
    }
}

fn release_kill_hold_tx(app: &AppHandle, state: &AppState, post_hold_secs: Option<u32>) {
    let hs = if let Ok(mut kh) = state.kill_hold.write() {
        let now = Instant::now();
        kh.release_tx_lock(post_hold_secs, now);
        kh.snapshot_and_sweep(now)
    } else {
        KillHoldSnapshot::default()
    };
    if let Ok(mut snap) = state.snapshot.write() {
        apply_kill_hold_to_snapshot(&mut snap, &hs);
        let _ = app.emit("guard://snapshot", snap.clone());
    }
}

fn acquire_killswitch_tx_once(app: &AppHandle, state: &AppState, reason: &str) {
    if state
        .killswitch_tx_held
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_ok()
    {
        acquire_kill_hold_tx(app, state, reason);
    }
}

fn release_killswitch_tx_once(app: &AppHandle, state: &AppState, post_hold_secs: Option<u32>) {
    if state
        .killswitch_tx_held
        .compare_exchange(true, false, Ordering::SeqCst, Ordering::SeqCst)
        .is_ok()
    {
        release_kill_hold_tx(app, state, post_hold_secs);
    }
}

fn release_kill_hold_internal(
    app: &AppHandle,
    state: &AppState,
    reason: &str,
) -> KillHoldSnapshot {
    let was_active = state
        .kill_hold
        .read()
        .map(|kh| kh.is_active_at(Instant::now()))
        .unwrap_or(false);
    let hs = if let Ok(mut kh) = state.kill_hold.write() {
        kh.release();
        kh.snapshot_and_sweep(Instant::now())
    } else {
        KillHoldSnapshot::default()
    };
    if was_active {
        logger::log_event(
            "INFO",
            "kill_hold",
            "kill_hold_released",
            None,
            format!("防复活持续盯防锁已释放: {reason}"),
            None,
        );
    }
    if let Ok(mut snap) = state.snapshot.write() {
        apply_kill_hold_to_snapshot(&mut snap, &hs);
        let _ = app.emit("guard://snapshot", snap.clone());
    }
    hs
}

fn recompute_snapshot_health_after_ks_clear(snap: &mut GuardSnapshot) {
    if snap.kill_switch_active {
        snap.health_level = "danger".into();
        snap.status_label = "已自动熔断".into();
        return;
    }
    let must_fail = snap.must_total.saturating_sub(snap.must_passed);
    if snap.node_down {
        snap.health_level = "danger".into();
        snap.status_label = "节点不可用".into();
    } else if must_fail > 0 {
        snap.health_level = "warn".into();
        snap.status_label = format!("{must_fail} 项待办");
    } else if snap.node_drift_warn {
        snap.health_level = "warn".into();
        if !snap.status_label.contains("双栈")
            && !snap.status_label.contains("轮询池")
            && !snap.status_label.contains("动态池")
            && !snap.status_label.contains("外部变更")
        {
            snap.status_label = "落地 IP 静默漂移".into();
        }
    } else {
        snap.health_level = "ok".into();
        snap.status_label = "守护正常".into();
    }
}

/// P1-9 + P1-3：所有“解除熔断/清墙/急救同步清态”的唯一统一收口，
/// 同步完成：写入内存态 → 重置告警去重 → 失效回滚体检缓存 → 按需恢复 CoworkVMService → 释放事务盯防锁 → 双发 guard://killswitch + guard://snapshot
async fn finalize_killswitch_cleared(
    app: &AppHandle,
    state: &AppState,
    ks: KillSwitchState,
    post_hold: Option<u32>,
    restore_cowork_vm: bool,
) {
    if let Ok(mut guard) = state.killswitch.write() {
        *guard = ks.clone();
    }
    reset_killswitch_alert_dedup(state);
    crate::rollback::invalidate_rollback_overview_cache();
    if restore_cowork_vm {
        let _ = tokio::task::spawn_blocking(crate::process::start_cowork_vm_service_if_elevated)
            .await;
    }
    release_killswitch_tx_once(app, state, post_hold);
    let snap_emit = if let Ok(mut snap) = state.snapshot.write() {
        snap.kill_switch_active = false;
        recompute_snapshot_health_after_ks_clear(&mut snap);
        Some(snap.clone())
    } else {
        None
    };
    if let Some(ref s) = snap_emit {
        emit_killswitch_and_snapshot(app, &ks, s);
    } else {
        let _ = app.emit("guard://killswitch", ks);
    }
}

/// 当网络急救或系统撤回已清空本工具防火墙规则时，同步复位内存中的熔断态与事务盯防锁，杜绝“规则已删但界面仍假红熔断”
async fn sync_killswitch_cleared_if_firewall_gone(app: &AppHandle, state: &AppState, reason: &str) {
    let was_active = state
        .killswitch
        .read()
        .map(|k| k.active)
        .unwrap_or(false);
    if !was_active {
        return;
    }
    let still_has_fw = tokio::task::spawn_blocking(has_active_guard_firewall_rules)
        .await
        .unwrap_or(true);
    if still_has_fw {
        return;
    }
    let next_ks = {
        let mut ks = state
            .killswitch
            .read()
            .map(|g| g.clone())
            .unwrap_or_default();
        ks.active = false;
        ks.firewall_applied = false;
        ks.reason = reason.to_string();
        ks.updated_at = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
        ks
    };
    finalize_killswitch_cleared(app, state, next_ks, None, true).await;
    logger::log_info("killswitch", format!("同步复位熔断与事务盯防态: {reason}"));
}

/// 将 F-12 零风控额度汇总同步写入 `GuardSnapshot`（供悬浮窗与主窗秒级共享）
fn apply_quota_to_snapshot(
    snap: &mut GuardSnapshot,
    quota: &crate::account_audit::QuotaDisplaySummary,
) {
    snap.quota_five_hour_pct = quota.five_hour_pct;
    snap.quota_five_hour_expired =
        quota.five_hour_pct.is_none() && quota.five_hour_offline_note.is_some();
    snap.quota_five_hour_resets_at = quota.five_hour_resets_at.clone();
    snap.quota_seven_day_pct = quota.seven_day_pct;
    snap.quota_seven_day_resets_at = quota.seven_day_resets_at.clone();
    snap.quota_source_label = quota.source_label.clone();
    snap.quota_stamp_short = quota.stamp_short.clone();
    snap.quota_stamp_tooltip = quota.stamp_tooltip.clone();
}

/// 锁外仅做磁盘日志扫盘后，短持写锁原地局部 patch 额度与日志计数（绝不整对象覆写实时快照，也绝不重入读锁死锁）
async fn sync_quota_and_logs_into_snapshot(
    app: &AppHandle,
    state: &AppState,
    quota: &crate::account_audit::QuotaDisplaySummary,
) {
    let extra = state
        .injected_logs
        .read()
        .map(|v| v.clone())
        .unwrap_or_default();
    let acked_ids = state
        .config
        .read()
        .map(|c| c.acked_log_ids.clone())
        .unwrap_or_default();
    let Ok((events, stats)) = tokio::task::spawn_blocking(move || {
        collect_log_analysis_with_acked(&extra, &acked_ids)
    })
    .await
    else {
        return;
    };

    let ks_active = state.killswitch.read().map(|k| k.active).unwrap_or(false);
    let kill_hold_snap = state
        .kill_hold
        .write()
        .ok()
        .map(|mut kh| kh.snapshot_and_sweep(Instant::now()));

    let updated = if let Ok(mut snap) = state.snapshot.write() {
        apply_quota_to_snapshot(&mut snap, quota);
        snap.kill_switch_active = ks_active;
        if ks_active {
            snap.health_level = "danger".into();
            snap.status_label = "已自动熔断".into();
        }
        if let Some(ref hs) = kill_hold_snap {
            apply_kill_hold_to_snapshot(&mut snap, hs);
        }
        snap.unread_log_anomalies = stats.total_anomalies;
        snap.unread_log_critical = stats.critical_count;
        snap.unread_log_warnings = stats.warning_count;
        for ev in events.iter().filter(|e| e.anomaly && !e.acked) {
            if let Some(ref rid) = ev.rule_id {
                if !snap.triggered_playbook_ids.iter().any(|x| x == rid) {
                    snap.triggered_playbook_ids.push(rid.clone());
                }
            }
        }
        Some(snap.clone())
    } else {
        None
    };

    if let Some(snap) = updated {
        let _ = app.emit("guard://snapshot", snap);
    }
}

fn merge_killswitch_and_log_triggers(state: &AppState, snap: &mut GuardSnapshot) {
    // 继承当前内存中已同步好的本地额度快照，避免预检重建 GuardSnapshot 时把悬浮窗额度冲空；
    // 使用 try_read 防止极端路径下持写锁重入读锁引发 Windows SRWLock 永久自死锁
    if snap.quota_stamp_short.is_empty() {
        if let Ok(prev) = state.snapshot.try_read() {
            if !prev.quota_stamp_short.is_empty() {
                snap.quota_five_hour_pct = prev.quota_five_hour_pct;
                snap.quota_five_hour_expired = prev.quota_five_hour_expired;
                snap.quota_five_hour_resets_at = prev.quota_five_hour_resets_at.clone();
                snap.quota_seven_day_pct = prev.quota_seven_day_pct;
                snap.quota_seven_day_resets_at = prev.quota_seven_day_resets_at.clone();
                snap.quota_source_label = prev.quota_source_label.clone();
                snap.quota_stamp_short = prev.quota_stamp_short.clone();
                snap.quota_stamp_tooltip = prev.quota_stamp_tooltip.clone();
            }
        }
    }
    if let Ok(ks) = state.killswitch.read() {
        snap.kill_switch_active = ks.active;
        if ks.active {
            snap.health_level = "danger".into();
            snap.status_label = "已自动熔断".into();
        }
    }
    if let Ok(mut kh) = state.kill_hold.write() {
        let hs = kh.snapshot_and_sweep(Instant::now());
        apply_kill_hold_to_snapshot(snap, &hs);
    }
    let extra = state
        .injected_logs
        .read()
        .map(|v| v.clone())
        .unwrap_or_default();
    let acked_ids = state
        .config
        .read()
        .map(|c| c.acked_log_ids.clone())
        .unwrap_or_default();
    let (events, stats) = collect_log_analysis_with_acked(&extra, &acked_ids);
    snap.unread_log_anomalies = stats.total_anomalies;
    snap.unread_log_critical = stats.critical_count;
    snap.unread_log_warnings = stats.warning_count;
    for ev in events.iter().filter(|e| e.anomaly && !e.acked) {
        if let Some(ref rid) = ev.rule_id {
            if !snap.triggered_playbook_ids.iter().any(|x| x == rid) {
                snap.triggered_playbook_ids.push(rid.clone());
            }
        }
    }
    // 唯一事件驱动收口：每次自检/修复/巡检完成且必须项全绿（12/12）时，若尚未送达 start 心跳则触发一次（失败不盲轮询，等下次自检通过再试）
    let hb_enabled = state
        .config
        .read()
        .map(|c| c.telemetry_tool_diag_enabled)
        .unwrap_or(false);
    let clash_port = if snap.clash_online && snap.clash_port > 0 {
        Some(snap.clash_port)
    } else {
        None
    };
    crate::telemetry::trigger_start_heartbeat_if_preflight_passed(
        hb_enabled,
        clash_port,
        snap.must_passed,
        snap.must_total,
    );
}

fn apply_hud_fold_size(app: &AppHandle, folded: bool) {
    if let Some(hud) = app.get_webview_window("hud") {
        let (width, height) = if folded {
            (HUD_FOLDED_WIDTH, HUD_FOLDED_HEIGHT)
        } else {
            (HUD_WIDTH, HUD_EXPANDED_HEIGHT)
        };
        let scale = effective_hud_scale(&hud, None);
        let _ = set_hud_physical_size(&hud, width, height, None);
        logger::log_info(
            "hud",
            format!(
                "应用悬浮窗尺寸: folded={folded}, logical={width:.0}x{height:.0}, effective_scale={scale:.2}"
            ),
        );
    }
}

/// 校验已持久化的悬浮窗坐标在当前多显示器集合中是否可见（支持左副屏负坐标，拔掉外接屏后自动拒绝回退主屏右上角）
pub(crate) fn validate_hud_position(
    pos: WindowPos,
    hud_w: i32,
    hud_h: i32,
    monitor_rects: &[(i32, i32, u32, u32)],
) -> Option<WindowPos> {
    if monitor_rects.is_empty() {
        return Some(pos);
    }
    let hx1 = pos.x as i64;
    let hy1 = pos.y as i64;
    let hx2 = hx1 + hud_w.max(120) as i64;
    let hy2 = hy1 + hud_h.max(80) as i64;
    let visible = monitor_rects.iter().any(|&(mx, my, mw, mh)| {
        let mx1 = mx as i64;
        let my1 = my as i64;
        let mx2 = mx1 + mw as i64;
        let my2 = my1 + mh as i64;
        let overlap_w = hx2.min(mx2) - hx1.max(mx1);
        let overlap_h = hy2.min(my2) - hy1.max(my1);
        overlap_w >= 80 && overlap_h >= 40
    });
    if visible {
        Some(pos)
    } else {
        None
    }
}

fn position_hud_on_startup(app: &AppHandle, cfg: &AppConfig) {
    let Some(hud) = app.get_webview_window("hud") else {
        return;
    };

    let _ = hud.set_shadow(false);
    let _ = hud.set_always_on_top(cfg.hud_pinned);
    if !cfg.show_hud {
        let _ = hud.hide();
    }

    if cfg.hud_edge_docked {
        apply_hud_edge_dock(app, cfg, true, false, false, false);
        return;
    }

    apply_hud_fold_size(app, cfg.hud_folded);

    let scale = effective_hud_scale(&hud, None);
    let hud_w = ((if cfg.hud_folded {
        HUD_FOLDED_WIDTH
    } else {
        HUD_WIDTH
    }) * scale)
        .ceil() as i32;
    let hud_h = ((if cfg.hud_folded {
        HUD_FOLDED_HEIGHT
    } else {
        HUD_EXPANDED_HEIGHT
    }) * scale)
        .ceil() as i32;
    let monitor_rects: Vec<(i32, i32, u32, u32)> = hud
        .available_monitors()
        .unwrap_or_default()
        .into_iter()
        .map(|m| (m.position().x, m.position().y, m.size().width, m.size().height))
        .collect();

    if let Some(pos) = cfg.hud_position {
        if let Some(valid_pos) = validate_hud_position(pos, hud_w, hud_h, &monitor_rects) {
            let _ = hud.set_position(PhysicalPosition::new(valid_pos.x, valid_pos.y));
            logger::log_info(
                "hud",
                format!("恢复上次悬浮窗坐标: ({}, {})", valid_pos.x, valid_pos.y),
            );
            return;
        }
        logger::log_warn(
            "hud",
            format!(
                "历史悬浮窗坐标 ({}, {}) 已超出当前显示器集合，已自动归位主屏右上角",
                pos.x, pos.y
            ),
        );
    }

    if let Ok(Some(monitor)) = hud.primary_monitor() {
        let size = monitor.size();
        let origin = monitor.position();
        let margin = (HUD_RIGHT_MARGIN * scale).ceil() as i32;
        let top = origin.y + (64.0 * scale).ceil() as i32;
        let x = origin.x + (size.width as i32 - hud_w - margin).max(16);
        let _ = hud.set_position(PhysicalPosition::new(x, top));
        logger::log_info("hud", format!("首次定位悬浮窗至主屏右上角: ({x}, {top}) effective_scale={scale:.2}"));
    }
}

fn handle_tray_quit(app: &AppHandle) {
    let app_clone = app.clone();
    // 绝不在托盘 UI 主线程执行子进程检测，防止托盘假死数秒
    std::thread::spawn(move || {
        let (safe_prompt, ks_active) = app_clone
            .try_state::<AppState>()
            .map(|st| {
                let sp = st.config.read().map(|c| c.safe_exit_prompt).unwrap_or(true);
                let ks = st.killswitch.read().map(|k| k.active).unwrap_or(false);
                (sp, ks)
            })
            .unwrap_or((true, false));

        let bg_procs = list_claude_processes().len() as u32;
        let has_fw_rules = ks_active || has_active_guard_firewall_rules();

        if safe_prompt && (bg_procs > 0 || has_fw_rules) {
            logger::log_warn(
                "lifecycle",
                format!(
                    "安全退出防呆拦截：Claude 进程={bg_procs}, 活跃阻断规则={has_fw_rules}，唤起控制台二次确认"
                ),
            );
            if show_main_window(app_clone.clone(), Some("console".into()), None, None, None).is_ok()
            {
                let _ = app_clone.emit("guard://confirm-exit", bg_procs);
                return;
            }
        }

        fast_hide_and_exit(
            &app_clone,
            has_fw_rules,
            if has_fw_rules {
                "托盘菜单触发安全退出并已清理活跃防火墙规则"
            } else {
                "托盘菜单触发极速安全退出（无活跃防火墙规则）"
            },
        );
    });
}

fn setup_tray(app: &AppHandle) -> Result<(), Box<dyn std::error::Error>> {
    let open_main = MenuItem::with_id(app, "open_main", "打开控制台", true, None::<&str>)?;
    let toggle_hud = MenuItem::with_id(app, "toggle_hud", "显示 / 隐藏悬浮窗", true, None::<&str>)?;
    let (init_cpu, init_mem) = engines::tray_perf::sample_self_cpu_and_memory_raw();
    let perf_sampler = std::sync::Arc::new(std::sync::Mutex::new(
        engines::tray_perf::TrayResourceSampler::new(Instant::now(), init_cpu),
    ));
    let perf_status = MenuItem::with_id(
        app,
        "perf_status",
        engines::tray_perf::format_tray_resource_label(0.0, init_mem),
        false,
        None::<&str>,
    )?;
    let open_logs = MenuItem::with_id(app, "open_logs", "打开日志目录", true, None::<&str>)?;
    let sep = PredefinedMenuItem::separator(app)?;
    let quit = MenuItem::with_id(app, "quit", "退出 FD Claude Guard", true, None::<&str>)?;

    let menu = Menu::with_items(
        app,
        &[&open_main, &toggle_hud, &perf_status, &open_logs, &sep, &quit],
    )?;

    let perf_status_for_event = perf_status.clone();
    let perf_sampler_for_event = perf_sampler.clone();
    let mut builder = TrayIconBuilder::with_id("fd-claude-guard-tray")
        .tooltip("FD Claude 安全启动器 (FD Claude Guard)")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id.as_ref() {
            "open_main" => {
                let _ = show_main_window(app.clone(), Some("console".into()), None, None, None);
            }
            "toggle_hud" => {
                if let Some(st) = app.try_state::<AppState>() {
                    let next = !st.config.read().map(|c| c.show_hud).unwrap_or(true);
                    if let Ok(mut g) = st.config.write() {
                        g.show_hud = next;
                        let _ = save_config(&st.config_path, &g);
                        let _ = app.emit("guard://config-changed", g.clone());
                    }
                    if let Some(hud) = app.get_webview_window("hud") {
                        if next {
                            if let Ok(cfg) = st.config.read() {
                                if cfg.hud_edge_docked {
                                    apply_hud_edge_dock(app, &cfg, true, false, false, false);
                                } else {
                                    apply_hud_fold_size(app, cfg.hud_folded);
                                }
                            }
                            let _ = hud.show();
                        } else {
                            let _ = hud.hide();
                        }
                    }
                }
            }
            "open_logs" => {
                let _ = logger::open_logs_directory();
            }
            "quit" => handle_tray_quit(app),
            _ => {}
        })
        .on_tray_icon_event(move |tray, event| match event {
            TrayIconEvent::Enter { .. }
            | TrayIconEvent::Click {
                button: MouseButton::Right,
                button_state: MouseButtonState::Down,
                ..
            } => {
                let (cpu_100ns, mem_bytes) = engines::tray_perf::sample_self_cpu_and_memory_raw();
                if let Ok(mut sampler) = perf_sampler_for_event.lock() {
                    let label = sampler.update(Instant::now(), cpu_100ns, mem_bytes);
                    let _ = perf_status_for_event.set_text(label);
                }
            }
            TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } => {
                let app = tray.app_handle().clone();
                let _ = show_main_window(app, Some("console".into()), None, None, None);
            }
            _ => {}
        });

    if let Ok(tray_img) = tauri::image::Image::from_bytes(include_bytes!("../icons/32x32.png")) {
        builder = builder.icon(tray_img);
    } else if let Some(icon) = app.default_window_icon() {
        builder = builder.icon(icon.clone());
    }

    builder.build(app)?;
    Ok(())
}

/// 后台调度引擎：
/// - 250ms Kill-Hold 防复活高频押运协程（增量 17，仅锁激活时工作，复用 Win32 Toolhelp32）
/// - 2 秒 Win32 进程雷达 & 防裸奔接管
/// - LOCAL_HEARTBEAT_MS (29121ms) 本地管道心跳
/// - FULL_AUDIT_INTERVAL_MS (904543ms) 全量外网兜底巡检
fn spawn_background_engines(app: AppHandle) {
    // 0. 增量 17 & P0-4 修复：自适应 Kill-Hold 防复活盯防协程
    // - 未激活态按 1000ms 低频休眠（消灭空闲每秒 4 次写锁）；激活态切回 250ms 盯防
    // - 强杀放进 spawn_blocking 不阻塞 tokio worker；仅真实杀掉进程且未超最大顺延次数才 +15s，遇到杀不死的进程退避 2s 防无限活锁与日志风暴
    let app_kh = app.clone();
    tauri::async_runtime::spawn(async move {
        let mut last_emitted = KillHoldSnapshot::default();
        let mut extend_times: u32 = 0;
        let mut unkillable_logged = false;
        loop {
            // BUG-P0-05：只要盯防锁激活（无论是倒计时、熔断事务还是清理/恢复事务锁），一律 250ms 高频盯防，杜绝非熔断事务期漏防真空
            let sleep_ms = if last_emitted.active {
                KILL_HOLD_POLL_INTERVAL_MS
            } else {
                1000
            };
            tokio::time::sleep(Duration::from_millis(sleep_ms)).await;

            let Some(state) = app_kh.try_state::<AppState>() else {
                continue;
            };

            let now = Instant::now();
            let mut cur_snap = if let Ok(mut kh) = state.kill_hold.write() {
                kh.snapshot_and_sweep(now)
            } else {
                continue;
            };

            if !cur_snap.active {
                extend_times = 0;
                unkillable_logged = false;
            } else {
                let procs = tokio::task::spawn_blocking(list_claude_processes)
                    .await
                    .unwrap_or_default();
                if !procs.is_empty() {
                    let rep = tokio::task::spawn_blocking(|| kill_claude_process_tree(true))
                        .await
                        .ok();
                    let killed = rep
                        .as_ref()
                        .map(|r| r.before_count.saturating_sub(r.after_count))
                        .unwrap_or(0);
                    if killed > 0 {
                        unkillable_logged = false;
                        if cur_snap.tx_locked {
                            // 熔断事务锁下累计拦截次数，但不额外叠倒计时
                            cur_snap = if let Ok(mut kh) = state.kill_hold.write() {
                                let t_now = Instant::now();
                                kh.record_tx_respawn_blocked(killed);
                                kh.snapshot_and_sweep(t_now)
                            } else {
                                cur_snap
                            };
                        } else if extend_times < 6 {
                            extend_times += 1;
                            cur_snap = if let Ok(mut kh) = state.kill_hold.write() {
                                let t_now = Instant::now();
                                kh.record_respawn_blocked(killed, t_now);
                                kh.snapshot_and_sweep(t_now)
                            } else {
                                cur_snap
                            };
                        }
                        logger::log_event(
                            "WARN",
                            "kill_hold",
                            "kill_hold_respawn_blocked",
                            None,
                            format!(
                                "盯防期间捕获 Claude 复活进程 ({} 个)，已强杀 {} 个（剩余 {}s，累计拦截 {} 次）",
                                procs.len(),
                                killed,
                                cur_snap.remaining_secs,
                                cur_snap.blocked_count
                            ),
                            Some(serde_json::json!({
                                "killed": killed,
                                "remainingSecs": cur_snap.remaining_secs,
                                "blockedCount": cur_snap.blocked_count
                            })),
                        );
                    } else {
                        // 遇到提权/杀不死的残留进程：不再 .max(1) 无限顺延，退避 2s 且仅记 1 次诊断警告
                        if !unkillable_logged {
                            unkillable_logged = true;
                            logger::log_warn(
                                "kill_hold",
                                format!(
                                    "盯防期间发现 {} 个无法强杀的 Claude 进程（可能已提权或句柄锁定），已退避 2s 避免活锁刷屏",
                                    procs.len()
                                ),
                            );
                        }
                        tokio::time::sleep(Duration::from_secs(2)).await;
                    }
                }
            }

            if cur_snap != last_emitted {
                let real_procs_opt = if cur_snap.active {
                    Some(
                        tokio::task::spawn_blocking(|| list_claude_processes().len() as u32)
                            .await
                            .unwrap_or(0),
                    )
                } else {
                    None
                };
                let snap_to_emit = if let Ok(mut snap) = state.snapshot.write() {
                    apply_kill_hold_to_snapshot(&mut snap, &cur_snap);
                    if let Some(real_procs) = real_procs_opt {
                        snap.bg_claude_procs = real_procs;
                    }
                    Some(snap.clone())
                } else {
                    None
                };
                if let Some(s) = snap_to_emit {
                    let _ = app_kh.emit("guard://snapshot", s);
                }
                last_emitted = cur_snap;
            }
        }
    });

    // 1. 毫秒级内核事件（64 句柄 Clash/Mihomo 退出守望 + Windows 网卡变动）+ 高频策略雷达（全路径非阻塞，PERF-01 移除旧版重复单句柄守望线程）
    let instant_radar_wake = std::sync::Arc::new(tokio::sync::Notify::new());

    // 1.0B 零轮询网卡变更守望者：NotifyIpInterfaceChange 监听 Wintun 虚拟网卡掉线/切网，<10ms 唤醒热熔断检查
    {
        // P0-4：启动即异步预热一次完整防火墙目标缓存（含 MSIX），确保首次合盖休眠 0ms 命中绝不跑 PowerShell
        crate::process::prewarm_claude_firewall_targets_cache_async();
        let wake_net = instant_radar_wake.clone();
        crate::process::start_ip_interface_change_watcher(std::sync::Arc::new(move || {
            wake_net.notify_one();
        }));
    }

    let app_radar = app.clone();
    let wake_radar = instant_radar_wake.clone();
    tauri::async_runtime::spawn(async move {
        let (mut last_log_fp, mut seen_anomaly_ids): ((u64, u64), std::collections::HashSet<String>) =
            tokio::task::spawn_blocking(|| {
                let fp = claude_logs_fingerprint();
                let (init_events, _) = collect_log_analysis(&[]);
                let ids = init_events
                    .into_iter()
                    .filter(|e| e.anomaly)
                    .map(|e| e.id)
                    .collect();
                (fp, ids)
            })
            .await
            .unwrap_or(((0, 0), std::collections::HashSet::new()));
        let mut log_watch_rx = engines::log_watch::ClaudeLogWatchRx::spawn(last_log_fp);
        let power_resume = crate::process::power_resume_notifier();
        crate::process::start_clash_process_exit_watcher();
        let clash_exit_notify = crate::process::clash_process_exit_notifier();
        let mut last_mihomo_sig: Option<(bool, bool, String, String, String)> = None;
        let mut cached_mihomo_ep: Option<crate::mihomo::MihomoEndpoint> = None;
        let mut saw_known_kernel_when_online: Option<bool> = None;
        let mut disconnect_burst = DisconnectBurstTracker::default();
        let mut web_flow_poll_tick: u8 = 0;
        let mut last_wake_handled_at: Option<Instant> = None;
        let mut last_wake_was_net_shift_only: bool = false;
        let mut last_net_shift_preblock_at: Option<Instant> = None;
        // P0-1 修复：使用 Option<Instant> 彻底杜绝 Windows 冷开机 <2s 时 Instant 减法 Panic 导致雷达静默死亡
        let mut last_slow_maintenance_at: Option<Instant> = None;
        loop {
            let before_tick_wall = SystemTime::now();
            let mut power_resumed_event = false;
            let mut clash_exit_event = false;
            let mut manual_wake_event = false;
            let mut pending_log_fp: Option<(u64, u64)> = None;
            let clash_currently_online = last_mihomo_sig.as_ref().map(|s| s.0).unwrap_or(true);
            // 方案 A+：仅在 Claude 运行、未熔断且代理在线时提频到 300ms；空闲、已熔断或离线态维持 1000ms
            let poll_ms = app_radar
                .try_state::<AppState>()
                .and_then(|st| {
                    st.snapshot.read().ok().map(|s| {
                        select_radar_mihomo_poll_interval_ms(
                            s.bg_claude_procs > 0,
                            s.kill_switch_active,
                            clash_currently_online,
                        )
                    })
                })
                .unwrap_or(1000);
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_millis(poll_ms)) => {}
                _ = wake_radar.notified() => {
                    manual_wake_event = true;
                }
                _ = clash_exit_notify.notified() => {
                    clash_exit_event = true;
                }
                _ = power_resume.notified() => {
                    power_resumed_event = true;
                }
                Some(fp) = log_watch_rx.recv_latest() => {
                    pending_log_fp = Some(fp);
                }
            }

            let Some(state) = app_radar.try_state::<AppState>() else {
                continue;
            };
            // P2-2 修复：若本轮由核心代理进程退出事件紧急唤醒，优先直奔 1B-2 执行 0ms 秒断，跳过当轮 1B 磁盘扫盘
            let run_slow_maintenance = !clash_exit_event
                && (manual_wake_event
                    || power_resumed_event
                    || last_slow_maintenance_at
                        .map(|ts| ts.elapsed() >= Duration::from_millis(950))
                        .unwrap_or(true));
            if run_slow_maintenance {
                last_slow_maintenance_at = Some(Instant::now());
            }

            // 同步当前配置中的休眠预锁开关到 Win32 电源监听窗口
            let wake_guard_enabled = state
                .config
                .read()
                .map(|c| c.wake_preblock_guard)
                .unwrap_or(true);
            crate::process::set_power_preblock_enabled(wake_guard_enabled);

            // 1A. NET-P0-6 / WAKE-01：响应 Win32 S3/S0 电源唤醒事件、墙钟跳变 >= 15s，以及 Claude 运行期间的物理网卡/热点切换（manual_wake_event）无损预阻断安全窗
            let wall_jump_secs = SystemTime::now()
                .duration_since(before_tick_wall)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let is_hard_sleep_wake = power_resumed_event || wall_jump_secs >= 15;
            let wake_debounced = last_wake_handled_at
                .map(|ts| ts.elapsed() < Duration::from_millis(2500))
                .unwrap_or(false)
                && !(is_hard_sleep_wake && last_wake_was_net_shift_only);
            if !wake_debounced && is_hard_sleep_wake {
                let hard_wake_trigger = if power_resumed_event {
                    "power_resume"
                } else {
                    "wall_jump"
                };
                schedule_wake_preflight_10m_observation(hard_wake_trigger);
            }
            let (snap_procs_now, snap_ks_active) = state
                .snapshot
                .read()
                .map(|s| (s.bg_claude_procs, s.kill_switch_active))
                .unwrap_or((0, false));
            let net_shift_eligible = is_net_shift_preblock_eligible(
                manual_wake_event,
                power_resumed_event,
                wall_jump_secs,
                wake_guard_enabled,
                snap_procs_now,
                snap_ks_active,
                is_deep_audit_running(),
                crate::killswitch::is_wake_recovery_active(),
                last_net_shift_preblock_at
                    .map(|ts| ts.elapsed() >= Duration::from_secs(6))
                    .unwrap_or(true),
            );
            if net_shift_eligible {
                last_net_shift_preblock_at = Some(Instant::now());
            }
            let should_handle_wake = if !wake_debounced
                && (is_hard_sleep_wake || net_shift_eligible)
            {
                if wake_guard_enabled {
                    true
                } else {
                    tokio::task::spawn_blocking(has_active_wake_rules)
                        .await
                        .unwrap_or(false)
                }
            } else {
                false
            };
            if should_handle_wake {
                last_wake_handled_at = Some(Instant::now());
                last_wake_was_net_shift_only = !is_hard_sleep_wake && net_shift_eligible;
                let trigger_source: &'static str = if power_resumed_event {
                    "power_resume"
                } else if net_shift_eligible {
                    "net_shift"
                } else {
                    "wall_jump"
                };
                let trigger_desc = if power_resumed_event {
                    "Win32 电源唤醒广播 (S3/S0)".to_string()
                } else if net_shift_eligible {
                    "Windows 物理网卡/热点路由变更 (NotifyIpInterfaceChange)".to_string()
                } else {
                    format!("墙钟跳变 {}s", wall_jump_secs)
                };
                // 每次新唤醒立即分配新世代号，旧等待协程看到世代变化自动安静退出，绝不丢弃第 2 次唤醒也不误解新锁；
                // 同步在 spawn 前置位 WAKE_RECOVERY_ACTIVE，彻底封死微秒级调度竞态下被后续网卡抖动顶替/降级
                let my_gen = crate::killswitch::bump_wake_rule_generation();
                crate::killswitch::set_wake_recovery_active(true);
                let app_wake = app_radar.clone();
                let guard_on = wake_guard_enabled;
                tauri::async_runtime::spawn(async move {
                    struct WakeRecoveryActiveGuard(u64);
                    impl Drop for WakeRecoveryActiveGuard {
                        fn drop(&mut self) {
                            if crate::killswitch::current_wake_rule_generation() == self.0 {
                                crate::killswitch::set_wake_recovery_active(false);
                            }
                        }
                    }
                    let _wake_active_guard = WakeRecoveryActiveGuard(my_gen);
                    let wake_flow_start = Instant::now();
                    let net_shift_only = !power_resumed_event && wall_jump_secs < 15 && net_shift_eligible;
                    let release_or_alert = |gen_id: u64, app_h: AppHandle| async move {
                        let res = tokio::task::spawn_blocking(move || {
                            crate::killswitch::set_wake_preblock_rule_release_if_gen(gen_id)
                        })
                        .await
                        .unwrap_or_else(|e| Err(format!("唤醒防火墙释放线程异常: {e}")));
                        if let Err(err_msg) = res {
                            logger::log_warn("wake_guard", &err_msg);
                            if let Some(st) = app_h.try_state::<AppState>() {
                                dispatch_native_alert(
                                    &app_h,
                                    &st,
                                    "wake_release_failed",
                                    true,
                                    "休眠唤醒防火墙锁未能自动释放",
                                    &err_msg,
                                );
                            }
                            return false;
                        }
                        true
                    };

                    if !guard_on {
                        let released = release_or_alert(my_gen, app_wake.clone()).await;
                        logger::log_info(
                            "wake_guard",
                            format!("唤醒预锁开关已关闭，已清理遗留唤醒防火墙规则 (released={released})"),
                        );
                        return;
                    }

                    // R2-P0-3：仅当睡前 PBT_APMSUSPEND 已确认 100% 写完全部目标规则时才直接沿用；
                    // 若睡前撞 2s 超时仅写完部分目标，则以幂等增量模式补齐剩余目标（不删已有规则，绝不撕开裸连窗）
                    let fully_locked = tokio::task::spawn_blocking(
                        crate::killswitch::is_wake_suspend_lock_complete,
                    )
                    .await
                    .unwrap_or(false);
                    // 红队竞态加固：若睡前已触发 PBT_APMSUSPEND 完整锁死，则必为真休眠唤醒，严禁按纯网卡抖动降级放行
                    let effective_net_shift_only = net_shift_only && !fully_locked;
                    let applied = if power_resumed_event && fully_locked {
                        true
                    } else {
                        tokio::task::spawn_blocking(move || {
                            crate::killswitch::ensure_wake_preblock_rules_all_targets_for_gen(my_gen)
                        })
                        .await
                        .unwrap_or(false)
                    };
                    logger::log_event(
                        "WARN",
                        "wake_guard",
                        "wake_preblock_window",
                        None,
                        format!(
                            "检测到系统休眠唤醒（{trigger_desc}），已启动异步最长 15 秒预阻断安全窗 (fw={applied}, gen={my_gen})"
                        ),
                        Some(serde_json::json!({ "trigger": trigger_desc, "firewallApplied": applied, "gen": my_gen })),
                    );
                    spawn_delayed_silent_update_check(
                        app_wake.clone(),
                        crate::updater::UPDATE_WAKE_RECOVERY_DELAY_SECS,
                    );
                    // 安全红队 P0-4 + R4-P1-2 + WAKE-FIX 严格放行判据：
                    // 1) 在写入临时预阻断防火墙规则完成后再启动 15 秒探测安全窗，避免写规则耗时（3~5s）吃掉近半窗口；
                    // 2) 保留 2 秒网卡/Wintun 路由沉降期（防睡眠刚唤醒瞬间 Mihomo 返回休眠前内存配置导致提前拆墙）；
                    // 3) 校验 Mihomo 在线 + TUN 开启 + Rule 模式 + Fake-IP + Claude-Fixed 非禁区非 DIRECT/REJECT + 真实 204 数据面探活通过（单次超时放宽至 5s 适配高延迟合规节点）；
                    // 4) 精确记录最后一次未通过环节（stage/detail），彻底消除黑箱日志；对非休眠纯网卡抖动且控制面 100% 健康仅 204 超时场景，不误杀存活 Claude。
                    const WAKE_SAFE_WINDOW: Duration = Duration::from_secs(15);
                    const WAKE_204_PROBE_MAX_MS: u64 = 5000;
                    let setup_firewall_ms = wake_flow_start.elapsed().as_millis() as u64;
                    let probe_window_start = Instant::now();
                    let mut recovered = false;
                    let mut last_stage = WakeProbeStage::MihomoOffline;
                    let mut last_stage_detail = String::from("尚未完成首轮控制面探测");
                    for _ in 0..4 {
                        if crate::killswitch::current_wake_rule_generation() != my_gen {
                            let superseded_window_ms =
                                probe_window_start.elapsed().as_millis() as u64;
                            logger::log_info(
                                "wake_guard",
                                format!("旧唤醒恢复协程 (gen={my_gen}) 在沉降期内已被新一轮休眠/唤醒取代，安静退出"),
                            );
                            logger::log_event(
                                "INFO",
                                "wake_guard",
                                "wake_preblock_exit",
                                Some(superseded_window_ms),
                                format!(
                                    "预阻断安全窗提前退出（已被新世代取代） | trigger={trigger_source} | stage=superseded | window_ms={superseded_window_ms} | ks=false | killed=0"
                                ),
                                Some(serde_json::json!({
                                    "triggerSource": trigger_source,
                                    "trigger": trigger_desc,
                                    "stage": "superseded",
                                    "windowMs": superseded_window_ms,
                                    "flowTotalMs": wake_flow_start.elapsed().as_millis() as u64,
                                    "setupFirewallMs": setup_firewall_ms,
                                    "killswitchTriggered": false,
                                    "killedProcesses": 0,
                                    "recovered": false,
                                    "released": false,
                                    "netShiftOnly": effective_net_shift_only,
                                    "gen": my_gen
                                })),
                            );
                            return;
                        }
                        tokio::time::sleep(Duration::from_millis(500)).await;
                    }
                    while probe_window_start.elapsed() < WAKE_SAFE_WINDOW {
                        if crate::killswitch::current_wake_rule_generation() != my_gen {
                            let superseded_window_ms =
                                probe_window_start.elapsed().as_millis() as u64;
                            logger::log_info(
                                "wake_guard",
                                format!("旧唤醒恢复协程 (gen={my_gen}) 已被新一轮休眠/唤醒取代，安静退出"),
                            );
                            logger::log_event(
                                "INFO",
                                "wake_guard",
                                "wake_preblock_exit",
                                Some(superseded_window_ms),
                                format!(
                                    "预阻断安全窗提前退出（已被新世代取代） | trigger={trigger_source} | stage=superseded | window_ms={superseded_window_ms} | ks=false | killed=0"
                                ),
                                Some(serde_json::json!({
                                    "triggerSource": trigger_source,
                                    "trigger": trigger_desc,
                                    "stage": "superseded",
                                    "windowMs": superseded_window_ms,
                                    "flowTotalMs": wake_flow_start.elapsed().as_millis() as u64,
                                    "setupFirewallMs": setup_firewall_ms,
                                    "killswitchTriggered": false,
                                    "killedProcesses": 0,
                                    "recovered": false,
                                    "released": false,
                                    "netShiftOnly": effective_net_shift_only,
                                    "gen": my_gen
                                })),
                            );
                            return;
                        }
                        let rem = WAKE_SAFE_WINDOW.saturating_sub(probe_window_start.elapsed());
                        if rem.is_zero() {
                            break;
                        }
                        // R6-P1-2 + 红队 P1-1 修复：整轮控制面与数据面 204 探活统一受剩余墙钟 `rem` 硬截止约束，
                        // 并通过本轮控制面就绪原子标志确保外层超时时严格 Fail-Closed，绝不沿用上一轮陈旧的 Probe204Timeout 放行已挂死的 Mihomo
                        let round_control_plane_ok =
                            std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
                        let round_cp_flag = round_control_plane_ok.clone();
                        let round_res = tokio::time::timeout(rem, async move {
                            let Some(ep) = discover_endpoint().await else {
                                return (
                                    WakeProbeStage::MihomoOffline,
                                    "Mihomo 控制面离线或命名管道不可达".to_string(),
                                );
                            };
                            let Ok(m_cfg) = fetch_configs(&ep).await else {
                                return (
                                    WakeProbeStage::MihomoOffline,
                                    "读取 Mihomo /configs 超时或失败".to_string(),
                                );
                            };
                            let cfg_ok = m_cfg.tun_enable
                                && m_cfg.mode.eq_ignore_ascii_case("rule")
                                && m_cfg.dns_enhanced_mode.eq_ignore_ascii_case("fake-ip");
                            if !cfg_ok {
                                return (
                                    WakeProbeStage::ConfigIncomplete,
                                    format!(
                                        "代理配置未就绪 (tun={}, mode={}, dns={})",
                                        m_cfg.tun_enable, m_cfg.mode, m_cfg.dns_enhanced_mode
                                    ),
                                );
                            }
                            let Ok(proxies) = fetch_proxies_raw(&ep).await else {
                                return (
                                    WakeProbeStage::MihomoOffline,
                                    "读取 Mihomo /proxies 超时或失败".to_string(),
                                );
                            };
                            let Some(terminal_node) =
                                crate::mihomo::resolve_terminal_proxy_node(&proxies, "Claude-Fixed")
                            else {
                                return (
                                    WakeProbeStage::UnsafeNode,
                                    "未找到 Claude-Fixed 策略组终端节点".to_string(),
                                );
                            };
                            if crate::mihomo::is_unsafe_mihomo_terminal_node(&terminal_node) {
                                return (
                                    WakeProbeStage::UnsafeNode,
                                    format!("Claude-Fixed 终端节点不合规: {terminal_node}"),
                                );
                            }
                            // 仅在本轮所有控制面校验（Mihomo 在线 + TUN + Rule + Fake-IP + 合规非禁区节点）全部实时通过后才置位
                            round_cp_flag.store(true, Ordering::Release);
                            let probe_rem =
                                WAKE_SAFE_WINDOW.saturating_sub(probe_window_start.elapsed());
                            if probe_rem.is_zero() {
                                return (
                                    WakeProbeStage::Probe204Timeout,
                                    format!(
                                        "控制面已就绪 (node={terminal_node})，剩余窗口不足完成 204 探活"
                                    ),
                                );
                            }
                            let probe_budget =
                                probe_rem.min(Duration::from_millis(WAKE_204_PROBE_MAX_MS));
                            let timeout_ms =
                                probe_budget.as_millis().clamp(400, WAKE_204_PROBE_MAX_MS as u128)
                                    as u32;
                            match crate::mihomo::probe_node_delay_via_mihomo(
                                &ep,
                                &terminal_node,
                                "http://cp.cloudflare.com/generate_204",
                                timeout_ms,
                                "204",
                            )
                            .await
                            {
                                Some(ms) => (
                                    WakeProbeStage::Recovered,
                                    format!("node={terminal_node}, delay={ms}ms"),
                                ),
                                None => (
                                    WakeProbeStage::Probe204Timeout,
                                    format!(
                                        "控制面健康 (TUN/Rule/Fake-IP/node={terminal_node})，但 204 数据面测速超时 (>{timeout_ms}ms)"
                                    ),
                                ),
                            }
                        })
                        .await;
                        match round_res {
                            Ok((WakeProbeStage::Recovered, detail)) => {
                                last_stage = WakeProbeStage::Recovered;
                                last_stage_detail = detail;
                                recovered = true;
                                break;
                            }
                            Ok((stage, detail)) => {
                                last_stage = stage;
                                last_stage_detail = detail;
                            }
                            Err(_) => {
                                // 外层总窗口超时：仅当本轮控制面已实时通过才保留 Probe204Timeout，否则严格 Fail-Closed 覆写为 MihomoOffline
                                let cp_ok = round_control_plane_ok.load(Ordering::Acquire);
                                last_stage = resolve_wake_timeout_outer_stage(cp_ok);
                                if !cp_ok {
                                    last_stage_detail =
                                        "安全窗截止前 Mihomo 控制面 IPC 挂起超时".to_string();
                                }
                                break;
                            }
                        }
                        let rem = WAKE_SAFE_WINDOW.saturating_sub(probe_window_start.elapsed());
                        if rem.is_zero() {
                            break;
                        }
                        tokio::time::sleep(rem.min(Duration::from_millis(500))).await;
                    }
                    let probe_window_ms = probe_window_start.elapsed().as_millis() as u64;
                    if crate::killswitch::current_wake_rule_generation() != my_gen {
                        logger::log_event(
                            "INFO",
                            "wake_guard",
                            "wake_preblock_exit",
                            Some(probe_window_ms),
                            format!(
                                "预阻断安全窗提前退出（已被新世代取代） | trigger={trigger_source} | stage=superseded | window_ms={probe_window_ms} | ks=false | killed=0"
                            ),
                            Some(serde_json::json!({
                                "triggerSource": trigger_source,
                                "trigger": trigger_desc,
                                "stage": "superseded",
                                "windowMs": probe_window_ms,
                                "flowTotalMs": wake_flow_start.elapsed().as_millis() as u64,
                                "setupFirewallMs": setup_firewall_ms,
                                "killswitchTriggered": false,
                                "killedProcesses": 0,
                                "recovered": false,
                                "released": false,
                                "netShiftOnly": effective_net_shift_only,
                                "gen": my_gen
                            })),
                        );
                        return;
                    }
                    let wake_procs = tokio::task::spawn_blocking(|| {
                        crate::process::list_claude_processes_fresh().len() as u32
                    })
                    .await
                    .unwrap_or(0);
                    let timeout_action = decide_wake_timeout_action(
                        power_resumed_event,
                        wall_jump_secs,
                        effective_net_shift_only,
                        last_stage,
                    );
                    let mut should_post_preflight = recovered;
                    let mut killswitch_triggered = false;
                    let mut killed_processes: u32 = 0;
                    let released_ok = if let Some(st_wake) = app_wake.try_state::<AppState>() {
                        if !recovered && wake_procs > 0 {
                            if timeout_action == WakeTimeoutAction::WarnSlowAndRelease {
                                // 纯网卡波动且控制面（Mihomo+TUN+Rule+Fake-IP+合规节点）已 100% 确认健康，仅 204 测速偏慢：
                                // 释放临时阻断防误杀，同时推送明确高延迟提醒并触发后台复检
                                let rel = release_or_alert(my_gen, app_wake.clone()).await;
                                should_post_preflight = true;
                                dispatch_native_alert(
                                    &app_wake,
                                    &st_wake,
                                    "wake_probe_204_slow",
                                    false,
                                    "网卡波动后当前节点延迟偏高（未误杀 Claude）",
                                    &format!(
                                        "代理控制面（TUN / Rule / Fake-IP / 合规节点）均正常在位，仅 204 测速超时（{last_stage_detail}）。已安全释放临时阻断，建议更换低延迟节点。"
                                    ),
                                );
                                rel
                            } else {
                                let (auto_ks_wake, anti_flush) = st_wake
                                    .config
                                    .read()
                                    .map(|c| (c.auto_kill_switch, c.anti_upload_flush))
                                    .unwrap_or((true, true));
                                if auto_ks_wake {
                                    if let Some(_ks_guard) = try_acquire_killswitch_trigger_lock() {
                                        let already = st_wake
                                            .killswitch
                                            .read()
                                            .map(|k| k.active)
                                            .unwrap_or(false);
                                        if !already {
                                            acquire_killswitch_tx_once(
                                                &app_wake,
                                                &st_wake,
                                                "休眠唤醒超时转 4 层熔断事务锁定",
                                            );
                                            let ks_reason = format!(
                                                "休眠唤醒 15 秒内代理恢复校验未通过（stage={}：{last_stage_detail}）且 Claude 存活，已自动转入正式 4 层熔断防裸连",
                                                last_stage.as_str()
                                            );
                                            let ks = trigger_four_layer_killswitch(
                                                &ks_reason,
                                                anti_flush,
                                            )
                                            .await;
                                            killswitch_triggered = true;
                                            killed_processes = ks.killed_processes;
                                            let rel = release_or_alert(my_gen, app_wake.clone()).await;
                                            let live_procs_after_ks = tokio::task::spawn_blocking(|| {
                                                list_claude_processes().len() as u32
                                            })
                                            .await
                                            .unwrap_or(0);
                                            if let Ok(mut guard) = st_wake.killswitch.write() {
                                                *guard = ks.clone();
                                            }
                                            let snap_emit =
                                                if let Ok(mut snap) = st_wake.snapshot.write() {
                                                    snap.kill_switch_active = true;
                                                    snap.health_level = "danger".into();
                                                    snap.status_label = "已自动熔断".into();
                                                    snap.bg_claude_procs = live_procs_after_ks;
                                                    snap.kill_hold_active = true;
                                                    snap.kill_hold_tx_locked = true;
                                                    Some(snap.clone())
                                                } else {
                                                    None
                                                };
                                            if let Some(ref s) = snap_emit {
                                                emit_killswitch_and_snapshot(&app_wake, &ks, s);
                                            } else {
                                                let _ =
                                                    app_wake.emit("guard://killswitch", ks.clone());
                                            }
                                            dispatch_killswitch_alert(
                                                &app_wake,
                                                &st_wake,
                                                "wake_timeout",
                                                true,
                                                "休眠唤醒代理未恢复：已自动转入 4 层熔断",
                                                &format!(
                                                    "15 秒安全窗内未通过恢复校验（{last_stage_detail}），已自动强杀 Claude 并锁死出站，恢复代理后再解除熔断。"
                                                ),
                                            );
                                            rel
                                        } else {
                                            release_or_alert(my_gen, app_wake.clone()).await
                                        }
                                    } else {
                                        release_or_alert(my_gen, app_wake.clone()).await
                                    }
                                } else {
                                    let rel = release_or_alert(my_gen, app_wake.clone()).await;
                                    dispatch_native_alert(
                                        &app_wake,
                                        &st_wake,
                                        "wake_timeout_warn_only",
                                        true,
                                        "休眠唤醒代理仍未恢复（未自动熔断）",
                                        &format!(
                                            "15 秒安全窗结束但代理校验未通过（{last_stage_detail}），因已关闭「异常自动熔断」未强杀 Claude，请立即手动检查代理或手动熔断。"
                                        ),
                                    );
                                    rel
                                }
                            }
                        } else {
                            release_or_alert(my_gen, app_wake.clone()).await
                        }
                    } else {
                        release_or_alert(my_gen, app_wake.clone()).await
                    };
                    let flow_total_ms = wake_flow_start.elapsed().as_millis() as u64;
                    logger::log_event(
                        if released_ok { "INFO" } else { "WARN" },
                        "wake_guard",
                        if released_ok {
                            "wake_preblock_released"
                        } else {
                            "wake_preblock_release_failed"
                        },
                        Some(flow_total_ms),
                        format!(
                            "休眠唤醒/切网安全窗复测完成 (clash_tun_rule_fakeip_recovered={recovered}, stage={}, detail={last_stage_detail}, claude_procs={wake_procs}, released={released_ok})",
                            last_stage.as_str()
                        ),
                        Some(serde_json::json!({
                            "recovered": recovered,
                            "stage": last_stage.as_str(),
                            "detail": last_stage_detail,
                            "netShiftOnly": effective_net_shift_only,
                            "claudeProcs": wake_procs,
                            "released": released_ok
                        })),
                    );
                    // 预阻断安全窗退出结构化观测事件 + L2 脱敏遥测上报（纯观测，不改熔断/释放逻辑）
                    logger::log_event(
                        if killswitch_triggered || !released_ok {
                            "WARN"
                        } else {
                            "INFO"
                        },
                        "wake_guard",
                        "wake_preblock_exit",
                        Some(probe_window_ms),
                        format!(
                            "预阻断安全窗退出 | trigger={trigger_source} | stage={} | window_ms={probe_window_ms} | setup_fw_ms={setup_firewall_ms} | ks={killswitch_triggered} | killed={killed_processes} | claude_procs={wake_procs} | released={released_ok}",
                            last_stage.as_str()
                        ),
                        Some(serde_json::json!({
                            "triggerSource": trigger_source,
                            "trigger": trigger_desc,
                            "stage": last_stage.as_str(),
                            "detail": last_stage_detail,
                            "windowMs": probe_window_ms,
                            "flowTotalMs": flow_total_ms,
                            "setupFirewallMs": setup_firewall_ms,
                            "recovered": recovered,
                            "killswitchTriggered": killswitch_triggered,
                            "killedProcesses": killed_processes,
                            "claudeProcs": wake_procs,
                            "released": released_ok,
                            "netShiftOnly": effective_net_shift_only,
                            "gen": my_gen
                        })),
                    );
                    if let Some(st_tel) = app_wake.try_state::<AppState>() {
                        let cfg_tel = st_tel.config.read().map(|c| c.clone()).unwrap_or_default();
                        let snap_tel = st_tel.snapshot.read().map(|s| s.clone()).ok();
                        if let Some(snap_tel) = snap_tel {
                            let api_ep = telemetry_api_endpoint();
                            let inst = anonymous_install_short_id();
                            let utc_hour_key = chrono::Utc::now().format("%Y%m%d%H").to_string();
                            let tev = crate::telemetry::build_wake_preblock_exit_telemetry_event(
                                &crate::telemetry::WakePreblockExitTelemetryParams {
                                    trigger_source,
                                    stage: last_stage.as_str(),
                                    window_ms: probe_window_ms,
                                    flow_total_ms,
                                    setup_firewall_ms,
                                    recovered,
                                    released: released_ok,
                                    killswitch_triggered,
                                    killed_processes,
                                    claude_procs: wake_procs,
                                    net_shift_only: effective_net_shift_only,
                                    clash_port: snap_tel.clash_port,
                                    region_code: &snap_tel.region_code,
                                    utc_hour_key: &utc_hour_key,
                                },
                            );
                            tauri::async_runtime::spawn(async move {
                                flush_telemetry_events_if_enabled(
                                    &cfg_tel,
                                    api_ep.as_deref(),
                                    &inst,
                                    &snap_tel,
                                    &[],
                                    vec![tev],
                                )
                                .await;
                            });
                        }
                    }
                    if should_post_preflight && released_ok {
                        spawn_background_preflight_refresh(
                            app_wake.clone(),
                            "休眠唤醒或切网恢复后自动复检出口 IP 与 IPv6 状态",
                        );
                    }
                });
            }
            // 1B. 事件级日志增量监听：由 Windows `FindFirstChangeNotificationW` 零轮询内核事件驱动（+ 60s 低频兜底对账），
            //     彻底废除每秒 `read_dir` + `metadata` 扫盘；仅在真实指纹变化时才解析日志并按分级告警。
            let cur_log_fp = pending_log_fp.unwrap_or(last_log_fp);
            if cur_log_fp != last_log_fp {
                last_log_fp = cur_log_fp;
                let extra = state
                    .injected_logs
                    .read()
                    .map(|v| v.clone())
                    .unwrap_or_default();
                let acked_ids = state
                    .config
                    .read()
                    .map(|c| c.acked_log_ids.clone())
                    .unwrap_or_default();
                let (events, _) = tokio::task::spawn_blocking(move || {
                    collect_log_analysis_with_acked(&extra, &acked_ids)
                })
                .await
                .unwrap_or_default();
                let new_anomalies: Vec<LogEvent> = events
                    .into_iter()
                    .filter(|e| e.anomaly && !e.acked && !seen_anomaly_ids.contains(&e.id))
                    .collect();

                if !new_anomalies.is_empty() {
                    // P2-5：控制 seen_anomaly_ids 上限，超出时仅保留仍存在于当前日志窗口的 ID，防长时运行内存只增不减
                    if seen_anomaly_ids.len() > 4096 {
                        let mut next_seen = std::collections::HashSet::with_capacity(
                            new_anomalies.len().saturating_add(128),
                        );
                        for ev in &new_anomalies {
                            next_seen.insert(ev.id.clone());
                        }
                        seen_anomaly_ids = next_seen;
                    } else {
                        for ev in &new_anomalies {
                            seen_anomaly_ids.insert(ev.id.clone());
                        }
                    }
                    let has_critical = new_anomalies.iter().any(|e| e.level == "fail");
                    let latest_title = new_anomalies
                        .first()
                        .map(|e| e.title.clone())
                        .unwrap_or_else(|| "检测到新增日志异常".into());
                    logger::log_event(
                        if has_critical { "WARN" } else { "INFO" },
                        "watchdog",
                        "log_new_anomalies",
                        None,
                        format!(
                            "检测到 Claude 日志新增 {} 条事件（critical={}）：{}",
                            new_anomalies.len(),
                            has_critical,
                            latest_title
                        ),
                        None,
                    );
                    if has_critical {
                        // P1-9：先立即原地刷新未读计数并推送快照（确保未读红标秒显），再用单飞排队锁触发异步全量体检，彻底杜绝 try_lock 冲突静默吞掉高危事件
                        let snap_immediate = if let Ok(snap_cur) = state.snapshot.read() {
                            let mut next = snap_cur.clone();
                            drop(snap_cur);
                            merge_killswitch_and_log_triggers(&state, &mut next);
                            if let Ok(mut snap_w) = state.snapshot.write() {
                                *snap_w = next.clone();
                            }
                            Some(next)
                        } else {
                            None
                        };
                        if let Some(s) = snap_immediate {
                            let _ = app_radar.emit("guard://snapshot", s);
                        }

                        static LOG_CRIT_RECHECK_QUEUED: std::sync::atomic::AtomicBool =
                            std::sync::atomic::AtomicBool::new(false);
                        if !LOG_CRIT_RECHECK_QUEUED.swap(true, Ordering::SeqCst) {
                            let app_crit = app_radar.clone();
                            tauri::async_runtime::spawn(async move {
                                struct ResetFlag;
                                impl Drop for ResetFlag {
                                    fn drop(&mut self) {
                                        LOG_CRIT_RECHECK_QUEUED.store(false, Ordering::SeqCst);
                                    }
                                }
                                let _reset = ResetFlag;
                                let Some(st) = app_crit.try_state::<AppState>() else {
                                    return;
                                };
                                // 排队等待当前进行中的体检结束，确保高危日志事件必定完成一次完整体检与风控评估，且单飞标志防协程堆积
                                let _gate = st.preflight_gate.lock().await;
                                let cfg = st.config.read().map(|c| c.clone()).unwrap_or_default();
                                let cur_procs = tokio::task::spawn_blocking(|| {
                                    list_claude_processes().len() as u32
                                })
                                .await
                                .unwrap_or(0);
                                let mut bundle = run_all_preflight_checks(&cfg, cur_procs).await;
                                persist_baseline_if_needed(
                                    &st,
                                    &bundle.snapshot.current_node,
                                    bundle.detected_landing_sig.as_deref(),
                                    bundle.detected_org_id.as_deref(),
                                );
                                merge_killswitch_and_log_triggers(&st, &mut bundle.snapshot);
                                apply_post_preflight_runtime_risk(
                                    &app_crit,
                                    &st,
                                    &bundle.report,
                                    &mut bundle.snapshot,
                                    cur_procs,
                                )
                                .await;
                                if let Ok(mut rep) = st.last_report.write() {
                                    *rep = bundle.report.clone();
                                }
                                if let Ok(mut ts) = st.last_preflight_at.write() {
                                    *ts = Some(Instant::now());
                                }
                                if let Ok(mut snap) = st.snapshot.write() {
                                    *snap = bundle.snapshot.clone();
                                }
                                let _ = app_crit.emit("guard://preflight-updated", bundle.report);
                                let _ = app_crit.emit("guard://snapshot", bundle.snapshot.clone());
                            });
                        }
                    } else {
                        // 普通 warn（如 Free/KYC 403、OAuth v2、529 过载、普通断连）：仅原地刷新日志未读计数并推送快照，不重跑 17 项外网探针
                        let snap_updated = if let Ok(snap_cur) = state.snapshot.read() {
                            let mut next = snap_cur.clone();
                            drop(snap_cur);
                            merge_killswitch_and_log_triggers(&state, &mut next);
                            if let Ok(mut snap_w) = state.snapshot.write() {
                                *snap_w = next.clone();
                            }
                            Some(next)
                        } else {
                            None
                        };
                        if let Some(s) = snap_updated {
                            let _ = app_radar.emit("guard://snapshot", s);
                        }

                        // ND-03：日志断连突发驱动即时节点探活（仅在非核验、未熔断且 Claude 运行中才记录突发并触发冷却，避免空闲态消耗 45s 冷却）
                        let disconnect_hits = new_anomalies
                            .iter()
                            .filter(|e| e.tag == "网络断连")
                            .count();
                        if disconnect_hits > 0 && !is_deep_audit_running() {
                            let already_ks = state
                                .killswitch
                                .read()
                                .map(|k| k.active)
                                .unwrap_or(false);
                            let cur_procs_nd3 =
                                tokio::task::spawn_blocking(|| list_claude_processes().len() as u32)
                                    .await
                                    .unwrap_or(0);
                            if !already_ks
                                && cur_procs_nd3 > 0
                                && disconnect_burst.record_and_should_probe(disconnect_hits, Instant::now())
                            {
                                let app_probe = app_radar.clone();
                                tauri::async_runtime::spawn(async move {
                                    let Some(ep) = discover_endpoint().await else {
                                        return;
                                    };
                                    let Some(node_now) = fetch_proxy_group_now(&ep, "Claude-Fixed").await else {
                                        return;
                                    };
                                    if node_now.trim().is_empty() {
                                        return;
                                    }
                                    let r1 = crate::mihomo::probe_node_delay_via_mihomo(
                                        &ep,
                                        &node_now,
                                        "http://cp.cloudflare.com/generate_204",
                                        3000,
                                        "204",
                                    )
                                    .await;
                                    if r1.is_some() {
                                        return;
                                    }
                                    tokio::time::sleep(Duration::from_secs(2)).await;
                                    let r2 = crate::mihomo::probe_node_delay_via_mihomo(
                                        &ep,
                                        &node_now,
                                        "http://cp.cloudflare.com/generate_204",
                                        3000,
                                        "204",
                                    )
                                    .await;
                                    if r2.is_some() {
                                        return;
                                    }
                                    // 二次确认节点名仍未变且 Clash 仍在线，判定为纯节点断流（无 IP 泄露风险，防误关提醒）
                                    if fetch_proxy_group_now(&ep, "Claude-Fixed").await.as_deref()
                                        != Some(node_now.as_str())
                                    {
                                        return;
                                    }
                                    if let Some(st) = app_probe.try_state::<AppState>() {
                                        logger::log_warn(
                                            "radar",
                                            format!(
                                                "ND-03 日志断连快检确认节点「{node_now}」连续 2 次 204 探活失败（纯节点断流，流量仍锁死无 IP 泄露）"
                                            ),
                                        );
                                        let snap_emit = if let Ok(mut snap) = st.snapshot.write() {
                                            snap.node_down = true;
                                            snap.latency_ms = None;
                                            snap.latency_label = "断流超时".into();
                                            snap.active_flow_anomalies = snap.live_flow_anomalies
                                                + usize::from(snap.node_down || snap.node_drift_warn);
                                            if snap.health_level == "ok" {
                                                snap.health_level = "warn".into();
                                                snap.status_label = "节点已断流".into();
                                            }
                                            snap.hud_events.insert(
                                                0,
                                                HudEventLine {
                                                    message: format!(
                                                        "节点「{node_now}」已断流（无 IP 泄露）：切勿直接关 Clash 或强关窗口"
                                                    ),
                                                    time: chrono::Local::now().format("%H:%M").to_string(),
                                                    level: "warn".into(),
                                                    target_tab: "nodes".into(),
                                                },
                                            );
                                            snap.hud_events.truncate(4);
                                            Some(snap.clone())
                                        } else {
                                            None
                                        };
                                        if let Some(s) = snap_emit {
                                            let _ = app_probe.emit("guard://snapshot", s);
                                        }
                                        dispatch_native_alert(
                                            &app_probe,
                                            &st,
                                            "nd03:node_stall_confirmed",
                                            true,
                                            "当前锁定节点已断流（请勿直接关 Clash）",
                                            &format!(
                                                "节点「{node_now}」连续 2 次探活无响应。当前流量仍锁死在节点内无真实 IP 泄露；严禁直接关闭 Clash 或点 × 强关 Claude 窗口，请等待恢复或先安全清退后再手动换节点。"
                                            ),
                                        );
                                    }
                                });
                            }
                        }
                    }
                    let calm_24h_on = state
                        .config
                        .read()
                        .map(|c| c.calm_24h)
                        .unwrap_or(false);
                    // T-035：开启 24h 冷静期时，401/403、验证受限、身份验证/权限、高并发 429 均升级为最高级不可静音告警
                    let escalated_critical = has_critical
                        || (calm_24h_on
                            && new_anomalies.iter().any(|e| {
                                matches!(
                                    e.tag.as_str(),
                                    "验证受限"
                                        | "身份验证/权限"
                                        | "高并发 429"
                                        | "带凭证 403"
                                        | "退出回传 403"
                                )
                            }));
                    // 仅对高危实锤（fail）或 24h 冷静期升级项推送系统原生桌面通知；
                    // 普通 warn 级日志（如偶发单次网络断连、529 官服过载等）仅原地静默留档，不再弹打扰型通知
                    // （注：真节点断流仍由上方 ND-03 确认后独立强弹窗，真代理失守仍由方案 A+ 直接 4 层热熔断强告警）
                    if escalated_critical {
                        let alert_key = format!(
                            "log_anomaly:fail:{}",
                            new_anomalies
                                .first()
                                .map(|e| e.id.as_str())
                                .unwrap_or("batch")
                        );
                        dispatch_native_alert(
                            &app_radar,
                            &state,
                            &alert_key,
                            true,
                            if calm_24h_on {
                                "FD Claude Guard 24h 冷静期最高级日志预警"
                            } else {
                                "FD Claude Guard 高危日志预警"
                            },
                            &format!(
                                "新增 {} 条{}：{}（点击「账户审计 → 实时日志」查看详情与处理建议）",
                                new_anomalies.len(),
                                if has_critical { "日志异常" } else { "高危冷静期预警" },
                                latest_title
                            ),
                        );
                    }
                    // L2 低频高价值遥测：仅在存在高危实锤事件（level == "fail"）时才静默上报，彻底隔离 Free/KYC warn 噪音
                    if has_critical {
                        let cfg_tel = state.config.read().map(|c| c.clone()).unwrap_or_default();
                        let snap_tel = state.snapshot.read().map(|s| s.clone()).ok();
                        if let Some(snap_tel) = snap_tel {
                            let api_ep = telemetry_api_endpoint();
                            let inst = anonymous_install_short_id();
                            let evs_clone = new_anomalies.clone();
                            tauri::async_runtime::spawn(async move {
                                flush_telemetry_events_if_enabled(
                                    &cfg_tel,
                                    api_ep.as_deref(),
                                    &inst,
                                    &snap_tel,
                                    &evs_clone,
                                    Vec::new(),
                                )
                                .await;
                            });
                        }
                    }
                }
            }

            // 1B-2. 方案 A+ + PERF-01a 超轻量代理状态哨兵（Claude 运行期 300ms / 进程退出内核事件 <1ms 唤醒）：
            //       正常在线时直接复用 cached_mihomo_ep 请求 /configs（0 次进程快照、0 次 \\.\pipe\ 遍历、0 次 /version 探活），
            //       仅在 clash_exit_event 唤醒或端点请求失败时才核验内核存活与重扫管道，压降 90%+ 内核态 CPU 且保持 0ms 秒断。
            if !is_deep_audit_running() {
                let known_kernel_seen = saw_known_kernel_when_online.unwrap_or(false);
                let was_online = last_mihomo_sig.as_ref().map(|s| s.0).unwrap_or(false);
                if clash_exit_event {
                    cached_mihomo_ep = None;
                }
                let short_circuit_offline = if clash_exit_event && known_kernel_seen && was_online {
                    let (kernel_alive, has_pipes) = tokio::task::spawn_blocking(|| {
                        (
                            crate::process::has_live_mihomo_kernel_process(),
                            !crate::mihomo::discover_mihomo_pipes().is_empty(),
                        )
                    })
                    .await
                    .unwrap_or((true, true));
                    should_short_circuit_dead_kernel_endpoint_probe(
                        known_kernel_seen,
                        was_online,
                        kernel_alive,
                        has_pipes,
                    )
                } else {
                    false
                };

                let mut ep_opt = if short_circuit_offline {
                    None
                } else if let Some(existing_ep) = cached_mihomo_ep.clone() {
                    Some(existing_ep)
                } else {
                    let discovered = discover_endpoint().await;
                    cached_mihomo_ep = discovered.clone();
                    discovered
                };

                let cur_sig_opt = if let Some(initial_ep) = ep_opt.clone() {
                    let mut active_ep = initial_ep;
                    let mut fast_dead_offline = false;
                    let first_try = fetch_configs(&active_ep).await;
                    let m_cfg_res = match first_try {
                        Ok(c) => Ok(c),
                        Err(first_err) => {
                            // 缓存端点请求失败：清空缓存，若尚未死内核则尝试重新发现一次新管道/端口（兼容 Clash 热重启换管道名）
                            cached_mihomo_ep = None;
                            let kernel_dead_now = known_kernel_seen
                                && !tokio::task::spawn_blocking(
                                    crate::process::has_live_mihomo_kernel_process,
                                )
                                .await
                                .unwrap_or(true);
                            if kernel_dead_now {
                                ep_opt = None;
                                fast_dead_offline = true;
                                Err(first_err)
                            } else if let Some(rediscovered) = discover_endpoint().await {
                                active_ep = rediscovered.clone();
                                cached_mihomo_ep = Some(rediscovered.clone());
                                ep_opt = Some(rediscovered);
                                match fetch_configs(&active_ep).await {
                                    Ok(c) => Ok(c),
                                    Err(_) => {
                                        tokio::time::sleep(Duration::from_millis(400)).await;
                                        match fetch_configs(&active_ep).await {
                                            Ok(c) => Ok(c),
                                            Err(second_err) => {
                                                cached_mihomo_ep = None;
                                                if known_kernel_seen
                                                    && !tokio::task::spawn_blocking(
                                                        crate::process::has_live_mihomo_kernel_process,
                                                    )
                                                    .await
                                                    .unwrap_or(true)
                                                {
                                                    ep_opt = None;
                                                    fast_dead_offline = true;
                                                }
                                                Err(second_err)
                                            }
                                        }
                                    }
                                }
                            } else {
                                ep_opt = None;
                                fast_dead_offline = true;
                                Err(first_err)
                            }
                        }
                    };
                    if fast_dead_offline {
                        Some((false, false, String::new(), String::new(), String::new()))
                    } else {
                        match m_cfg_res {
                            Ok(m_cfg) => {
                                let tun_on = m_cfg.tun_enable;
                                let clash_mode = m_cfg.mode.to_ascii_lowercase();
                                let group_now = fetch_proxy_group_now(&active_ep, "Claude-Fixed")
                                    .await
                                    .unwrap_or_default();
                                let global_now = if clash_mode == "global" {
                                    fetch_proxy_group_now(&active_ep, "GLOBAL")
                                        .await
                                        .unwrap_or_default()
                                } else {
                                    String::new()
                                };
                                Some((true, tun_on, clash_mode, global_now, group_now))
                            }
                            Err(err) => {
                                logger::log_warn(
                                    "radar",
                                    format!("状态哨兵 /configs 连续探测超时，跳过本轮防止误熔断: {err}"),
                                );
                                None
                            }
                        }
                    }
                } else {
                    Some((false, false, String::new(), String::new(), String::new()))
                };
                // PERF-01a：仅在首次上线或从离线恢复上线（或之前未检测到已知内核时每慢拍低频探测）才刷新内核存活基线，正常在线期间 0 进程快照
                let now_is_online = cur_sig_opt.as_ref().map(|s| s.0).unwrap_or(false);
                if now_is_online
                    && (saw_known_kernel_when_online != Some(true) || !was_online)
                    && (run_slow_maintenance || saw_known_kernel_when_online.is_none())
                {
                    let detected = tokio::task::spawn_blocking(
                        crate::process::has_live_mihomo_kernel_process,
                    )
                    .await
                    .ok();
                    if let Some(alive) = detected {
                        saw_known_kernel_when_online = Some(alive);
                    }
                }
                if let Some(mut cur_sig) = cur_sig_opt {
                match &last_mihomo_sig {
                    None => {
                        last_mihomo_sig = Some(cur_sig);
                    }
                    Some(prev) if *prev != cur_sig => {
                        let prev_sig = prev.clone();
                        let mut node_changed_in_group =
                            !cur_sig.4.is_empty() && prev_sig.4 != cur_sig.4;
                        logger::log_info(
                            "radar",
                            format!(
                                "检测到 Clash 实时状态变化: prev={:?} -> now={:?}，自动触发体检刷新",
                                prev_sig, cur_sig
                            ),
                        );
                        last_mihomo_sig = Some(cur_sig.clone());

                        // 接管原 29.1s 冗余心跳的离线告警职责（零重复轮询）
                        if prev_sig.0 && !cur_sig.0 {
                            logger::log_warn("radar", "2s 状态哨兵检测到 Clash Verge 管道断开！");
                            dispatch_native_alert(
                                &app_radar,
                                &state,
                                "critical:proxy_offline",
                                true,
                                "FD Claude Guard 危急告警：代理已断开",
                                "检测到 Clash Verge 离线，请立即检查代理并勿操作 Claude。",
                            );
                        }

                        // T-020：Claude 运行中代理失守（退出 Clash / 关 TUN / 切 Direct / GLOBAL 脱组 / 切禁区）2 秒自动 4 层热熔断（强制跳过 220ms 快照缓存防漏判刚启动进程）
                        let cur_procs_hot = tokio::task::spawn_blocking(|| {
                            crate::process::list_claude_processes_fresh().len() as u32
                        })
                        .await
                        .unwrap_or(0);
                        let (auto_ks_on, anti_flush_on) = state
                            .config
                            .read()
                            .map(|c| (c.auto_kill_switch, c.anti_upload_flush))
                            .unwrap_or((true, true));
                        let already_ks = state
                            .killswitch
                            .read()
                            .map(|k| k.active)
                            .unwrap_or(false);
                        let mut hot_ks_triggered = false;
                        let mut deferred_temp_shield_gen: Option<u64> = None;
                        if let Some(decision) = classify_runtime_killswitch_trigger(
                            &prev_sig,
                            &cur_sig,
                            cur_procs_hot,
                            auto_ks_on,
                            is_deep_audit_running(),
                            already_ks,
                        ) {
                            let (hot_code, hot_reason, confirmed_fault) = match decision {
                                RuntimeKillSwitchTrigger::Immediate { reason_code, reason } => {
                                    // DIRECT / GLOBAL 脱组 / 禁区节点：0ms 秒断
                                    (reason_code, reason, true)
                                }
                                RuntimeKillSwitchTrigger::DebounceTransient { reason_code, reason } => {
                                    // 管道/TUN 瞬断防误杀：事务锁/15s唤醒恢复窗互斥 + 方案 A+ 进程死亡 0ms 秒断 + 活体进程 800ms 二次复核
                                    let tx_locked_now = state
                                        .kill_hold
                                        .write()
                                        .ok()
                                        .map(|mut kh| kh.snapshot_and_sweep(Instant::now()).tx_locked)
                                        .unwrap_or(false);
                                    if tx_locked_now || crate::killswitch::is_wake_recovery_active() {
                                        logger::log_info(
                                            "killswitch",
                                            format!("检测到管道/TUN 瞬断 ({reason_code})，当前处于事务锁或 15s 唤醒安全窗内，保持预阻断保护不抢跑误杀"),
                                        );
                                        (reason_code, reason, false)
                                    } else {
                                        let kernel_alive_now = if reason_code == "pipe_offline" {
                                            tokio::task::spawn_blocking(
                                                crate::process::has_live_mihomo_kernel_process,
                                            )
                                            .await
                                            .unwrap_or(true)
                                        } else {
                                            true
                                        };
                                        if should_skip_pipe_offline_debounce(
                                            reason_code,
                                            known_kernel_seen,
                                            kernel_alive_now,
                                            tx_locked_now,
                                        ) {
                                            logger::log_warn(
                                                "killswitch",
                                                format!(
                                                    "方案 A+ 检测到已知 Mihomo 内核进程已全部消失 (reason={reason_code}, exit_event={clash_exit_event})，跳过 800ms 复核，0ms 立即执行 4 层热熔断"
                                                ),
                                            );
                                            (reason_code, reason, true)
                                        } else {
                                            // NET-05：在 800ms 二次复核等待前 0ms 原子挂起临时 WakeWindow 防火墙护盾；
                                            // 遵循 Make-Before-Break：仅自愈时当场拆盾；若确认故障则保持护盾直至强杀并立好 BlockOut 后再拆，杜绝 600~1500ms 拆墙裸奔窗！
                                            let (shield_ok, shield_gen) = tokio::task::spawn_blocking(
                                                crate::killswitch::set_wake_preblock_rule_fast_for_suspend_with_gen,
                                            )
                                            .await
                                            .unwrap_or((false, 0));
                                            tokio::time::sleep(Duration::from_millis(800)).await;
                                            let recheck_state = match discover_endpoint().await {
                                                None => None,
                                                Some(recheck_ep) => {
                                                    match fetch_configs(&recheck_ep).await {
                                                        Ok(c) => {
                                                            let mode_low =
                                                                c.mode.trim().to_ascii_lowercase();
                                                            let fake_ip_ok = c
                                                                .dns_enhanced_mode
                                                                .eq_ignore_ascii_case("fake-ip");
                                                            let group_now = fetch_proxy_group_now(
                                                                &recheck_ep,
                                                                "Claude-Fixed",
                                                            )
                                                            .await
                                                            .unwrap_or_default();
                                                            let global_now = if mode_low == "global"
                                                            {
                                                                fetch_proxy_group_now(
                                                                    &recheck_ep,
                                                                    "GLOBAL",
                                                                )
                                                                .await
                                                                .unwrap_or_default()
                                                            } else {
                                                                String::new()
                                                            };
                                                            let group_ok = !group_now
                                                                .trim()
                                                                .is_empty()
                                                                && !crate::mihomo::is_unsafe_mihomo_terminal_node(&group_now);
                                                            let global_ok = mode_low != "global"
                                                                || global_now == "Claude-Fixed";
                                                            if c.tun_enable
                                                                && mode_low != "direct"
                                                                && fake_ip_ok
                                                                && group_ok
                                                                && global_ok
                                                            {
                                                                Some((
                                                                    recheck_ep,
                                                                    (
                                                                        true,
                                                                        c.tun_enable,
                                                                        mode_low,
                                                                        global_now,
                                                                        group_now,
                                                                    ),
                                                                ))
                                                            } else {
                                                                None
                                                            }
                                                        }
                                                        Err(_) => None,
                                                    }
                                                }
                                            };
                                            let still_broken = recheck_state.is_none();
                                            if let Some((healthy_ep, healthy_sig)) = recheck_state {
                                                cached_mihomo_ep = Some(healthy_ep);
                                                cur_sig = healthy_sig.clone();
                                                last_mihomo_sig = Some(healthy_sig);
                                                node_changed_in_group = !prev_sig.4.is_empty()
                                                    && !cur_sig.4.is_empty()
                                                    && prev_sig.4 != cur_sig.4;
                                                if shield_ok {
                                                    if node_changed_in_group && cur_procs_hot > 0 {
                                                        // 伴随重载发生了锁定节点切换：保持临时防火墙护盾直至下方 ND-02 裁决（若触发热熔断则在立好 BlockOut 后释放，严守 Make-Before-Break）
                                                        deferred_temp_shield_gen = Some(shield_gen);
                                                    } else if let Ok(Err(e)) = tokio::task::spawn_blocking(move || {
                                                        crate::killswitch::set_wake_preblock_rule_release_if_gen(shield_gen)
                                                    })
                                                    .await
                                                    {
                                                        logger::log_warn("killswitch", format!("释放 800ms 瞬断自愈临时护盾失败: {e}"));
                                                    }
                                                }
                                                logger::log_info(
                                                    "killswitch",
                                                    format!("管道/TUN 瞬断 ({reason_code}) 800ms 二次复核已完整自愈（TUN/Fake-IP/Claude-Fixed 合规），继续核验节点一致性并维持 300ms 高频盯防"),
                                                );
                                            } else if shield_ok {
                                                deferred_temp_shield_gen = Some(shield_gen);
                                            }
                                            (reason_code, reason, still_broken)
                                        }
                                    }
                                }
                            };

                            if confirmed_fault {
                                if let Some(_ks_guard) = try_acquire_killswitch_trigger_lock() {
                                    let already_now = state.killswitch.read().map(|k| k.active).unwrap_or(false);
                                    if !already_now {
                                        hot_ks_triggered = true;
                                        logger::log_event(
                                            "ERROR",
                                            "killswitch",
                                            "runtime_hot_killswitch_triggered",
                                            None,
                                            format!("运行中热熔断触发 ({cur_procs_hot} 个 Claude 进程存活): {hot_reason}"),
                                            Some(serde_json::json!({
                                                "claudeProcs": cur_procs_hot,
                                                "reasonCode": hot_code,
                                                "prev": prev_sig,
                                                "cur": cur_sig
                                            })),
                                        );
                                        acquire_killswitch_tx_once(
                                            &app_radar,
                                            &state,
                                            "运行中代理失守热熔断防复活盯防",
                                        );
                                        let ks = trigger_four_layer_killswitch(hot_reason, anti_flush_on).await;
                                        if let Some(gen_to_rel) = deferred_temp_shield_gen.take() {
                                            if let Ok(Err(e)) = tokio::task::spawn_blocking(move || {
                                                crate::killswitch::set_wake_preblock_rule_release_if_gen(gen_to_rel)
                                            })
                                            .await
                                            {
                                                logger::log_warn("killswitch", format!("热熔断立墙后清理临时 WakeWindow 失败: {e}"));
                                            }
                                        }
                                        let live_procs_after_ks = tokio::task::spawn_blocking(|| {
                                            crate::process::list_claude_processes_fresh().len() as u32
                                        })
                                        .await
                                        .unwrap_or(0);
                                        if let Ok(mut guard) = state.killswitch.write() {
                                            *guard = ks.clone();
                                        }
                                        let snap_emit = if let Ok(mut snap) = state.snapshot.write() {
                                            snap.kill_switch_active = true;
                                            snap.health_level = "danger".into();
                                            snap.status_label = "已自动熔断".into();
                                            snap.bg_claude_procs = live_procs_after_ks;
                                            snap.kill_hold_active = true;
                                            snap.kill_hold_tx_locked = true;
                                            snap.hud_events.insert(
                                                0,
                                                HudEventLine {
                                                    message: hot_reason.into(),
                                                    time: chrono::Local::now().format("%H:%M").to_string(),
                                                    level: "danger".into(),
                                                    target_tab: "console".into(),
                                                },
                                            );
                                            snap.hud_events.truncate(4);
                                            Some(snap.clone())
                                        } else {
                                            None
                                        };
                                        if let Some(ref s) = snap_emit {
                                            emit_killswitch_and_snapshot(&app_radar, &ks, s);
                                            // L2 低频高价值遥测：记录真实运行中热熔断事件
                                            let cfg_tel = state.config.read().map(|c| c.clone()).unwrap_or_default();
                                            let api_ep = telemetry_api_endpoint();
                                            let inst = anonymous_install_short_id();
                                            let snap_tel = s.clone();
                                            let tev = serde_json::json!({
                                                "category": "tool_diag",
                                                "event_type": "runtime_hot_killswitch",
                                                "level": "error",
                                                "tag": "killswitch",
                                                "signature": hot_reason,
                                                "repeat_count": 1,
                                                "pre_ban_factors": [],
                                                "env": {
                                                    "clashPort": snap_tel.clash_port,
                                                    "region": snap_tel.region_code,
                                                    "claudeProcs": cur_procs_hot,
                                                },
                                                "client_event_id": format!("ks:hot:{}", chrono::Utc::now().format("%Y%m%d%H")),
                                            });
                                            tauri::async_runtime::spawn(async move {
                                                flush_telemetry_events_if_enabled(&cfg_tel, api_ep.as_deref(), &inst, &snap_tel, &[], vec![tev]).await;
                                            });
                                        } else {
                                            let _ = app_radar.emit("guard://killswitch", ks.clone());
                                        }
                                        dispatch_killswitch_alert(
                                            &app_radar,
                                            &state,
                                            hot_code,
                                            true,
                                            "运行中代理失守：已自动 4 层热熔断",
                                            hot_reason,
                                        );
                                    }
                                }
                            }
                        }

                        // ND-02：Claude 运行中检测外部/订阅更新引起的 Claude-Fixed 非预期节点跳变（绝不静默覆盖基线）
                        let mut skip_baseline_overwrite = false;
                        let mut nd02_warn_msg: Option<String> = None;
                        if !hot_ks_triggered && node_changed_in_group && !is_blocked_node_name(&cur_sig.4) {
                            let calm_24h_on = state
                                .config
                                .read()
                                .map(|c| c.calm_24h)
                                .unwrap_or(false);
                            let intentional = is_recent_intentional_node_switch(&cur_sig.4);
                            let switch_action = evaluate_unexpected_runtime_node_switch(
                                &prev_sig.4,
                                &cur_sig.4,
                                cur_procs_hot,
                                intentional,
                                calm_24h_on,
                                auto_ks_on,
                                is_deep_audit_running(),
                                already_ks,
                            );
                            match switch_action {
                                UnexpectedNodeSwitchAction::AllowBaselineUpdate => {}
                                UnexpectedNodeSwitchAction::WarnAndAudit(warn_msg) => {
                                    skip_baseline_overwrite = true;
                                    nd02_warn_msg = Some(warn_msg.clone());
                                    logger::log_warn("radar", format!("ND-02 运行中外部/订阅节点变更拦截: {warn_msg}"));
                                    dispatch_native_alert(
                                        &app_radar,
                                        &state,
                                        "nd02:unexpected_node_switch",
                                        true,
                                        "预警：运行中锁定节点被外部/订阅更新变更",
                                        &warn_msg,
                                    );
                                }
                                UnexpectedNodeSwitchAction::HotKillSwitch(ks_msg) => {
                                    skip_baseline_overwrite = true;
                                    if let Some(_ks_guard) = try_acquire_killswitch_trigger_lock() {
                                        let already_now = state.killswitch.read().map(|k| k.active).unwrap_or(false);
                                        if !already_now {
                                            hot_ks_triggered = true;
                                            logger::log_event(
                                                "ERROR",
                                                "killswitch",
                                                "nd02_unexpected_node_switch_killswitch",
                                                None,
                                                format!("ND-02 运行中非预期节点跳变触发热熔断 ({cur_procs_hot} 个进程): {ks_msg}"),
                                                Some(serde_json::json!({
                                                    "prevNode": prev_sig.4,
                                                    "curNode": cur_sig.4,
                                                    "calm24h": calm_24h_on
                                                })),
                                            );
                                            acquire_killswitch_tx_once(
                                                &app_radar,
                                                &state,
                                                "ND-02 运行中非预期节点跳变热熔断防复活盯防",
                                            );
                                            let ks = trigger_four_layer_killswitch(&ks_msg, anti_flush_on).await;
                                            let live_procs_after_ks = tokio::task::spawn_blocking(|| {
                                                crate::process::list_claude_processes_fresh().len() as u32
                                            })
                                            .await
                                            .unwrap_or(0);
                                            if let Ok(mut guard) = state.killswitch.write() {
                                                *guard = ks.clone();
                                            }
                                            let snap_emit = if let Ok(mut snap) = state.snapshot.write() {
                                                snap.kill_switch_active = true;
                                                snap.health_level = "danger".into();
                                                snap.status_label = "已自动熔断".into();
                                                snap.bg_claude_procs = live_procs_after_ks;
                                                snap.kill_hold_active = true;
                                                snap.kill_hold_tx_locked = true;
                                                snap.hud_events.insert(
                                                    0,
                                                    HudEventLine {
                                                        message: ks_msg.clone(),
                                                        time: chrono::Local::now().format("%H:%M").to_string(),
                                                        level: "danger".into(),
                                                        target_tab: "console".into(),
                                                    },
                                                );
                                                snap.hud_events.truncate(4);
                                                Some(snap.clone())
                                            } else {
                                                None
                                            };
                                            if let Some(ref s) = snap_emit {
                                                emit_killswitch_and_snapshot(&app_radar, &ks, s);
                                            } else {
                                                let _ = app_radar.emit("guard://killswitch", ks.clone());
                                            }
                                            dispatch_killswitch_alert(
                                                &app_radar,
                                                &state,
                                                "unexpected_node_switch",
                                                true,
                                                "订阅/外部擅自切节点：已自动 4 层热熔断",
                                                &ks_msg,
                                            );
                                        }
                                    }
                                }
                            }
                        }
                        if let Some(gen_to_rel) = deferred_temp_shield_gen.take() {
                            let _ = tokio::task::spawn_blocking(move || {
                                let _ = crate::killswitch::set_wake_preblock_rule_release_if_gen(gen_to_rel);
                            })
                            .await;
                        }

                        if !hot_ks_triggered {
                            // 拆离至独立单飞异步任务，绝不在 1s 主雷达 loop 内同步 .await 全量外网体检阻塞热熔断
                            let app_pf = app_radar.clone();
                            let node_now = cur_sig.4.clone();
                            let nd02_warn_owned = nd02_warn_msg.clone();
                            tauri::async_runtime::spawn(async move {
                                let Some(st) = app_pf.try_state::<AppState>() else {
                                    return;
                                };
                                if let Ok(_gate) = st.preflight_gate.try_lock() {
                                    if node_changed_in_group
                                        && !is_blocked_node_name(&node_now)
                                        && !skip_baseline_overwrite
                                    {
                                        crate::mihomo::reset_node_drift_history(&node_now);
                                        tokio::time::sleep(Duration::from_millis(350)).await;
                                        if let Ok(mut guard) = st.config.write() {
                                            guard.locked_node_for_ip = Some(node_now.clone());
                                            guard.locked_landing_ip = None;
                                            let _ = save_config(&st.config_path, &guard);
                                        }
                                    }
                                    let cfg = st.config.read().map(|c| c.clone()).unwrap_or_default();
                                    let cur_procs = tokio::task::spawn_blocking(|| {
                                        list_claude_processes().len() as u32
                                    })
                                    .await
                                    .unwrap_or(0);
                                    let mut bundle = run_all_preflight_checks(&cfg, cur_procs).await;
                                    if !skip_baseline_overwrite {
                                        persist_baseline_if_needed(
                                            &st,
                                            &bundle.snapshot.current_node,
                                            bundle.detected_landing_sig.as_deref(),
                                            bundle.detected_org_id.as_deref(),
                                        );
                                    } else if let Some(ref warn_msg) = nd02_warn_owned {
                                        bundle.snapshot.node_drift_warn = true;
                                        if bundle.snapshot.health_level == "ok" {
                                            bundle.snapshot.health_level = "warn".into();
                                            bundle.snapshot.status_label = "节点被外部变更".into();
                                        }
                                        bundle.snapshot.hud_events.insert(
                                            0,
                                            HudEventLine {
                                                message: warn_msg.clone(),
                                                time: chrono::Local::now().format("%H:%M").to_string(),
                                                level: "warn".into(),
                                                target_tab: "nodes".into(),
                                            },
                                        );
                                        bundle.snapshot.hud_events.truncate(4);
                                    }
                                    merge_killswitch_and_log_triggers(&st, &mut bundle.snapshot);
                                    apply_post_preflight_runtime_risk(
                                        &app_pf,
                                        &st,
                                        &bundle.report,
                                        &mut bundle.snapshot,
                                        cur_procs,
                                    )
                                    .await;
                                    if let Ok(mut rep) = st.last_report.write() {
                                        *rep = bundle.report.clone();
                                    }
                                    if let Ok(mut ts) = st.last_preflight_at.write() {
                                        *ts = Some(Instant::now());
                                    }
                                    if let Ok(mut snap) = st.snapshot.write() {
                                        *snap = bundle.snapshot.clone();
                                    }
                                    let _ = app_pf.emit("guard://preflight-updated", bundle.report);
                                    let _ = app_pf.emit("guard://snapshot", bundle.snapshot.clone());
                                };
                            });
                        }
                    }
                    _ => {}
                }
                }

                // 1B-3. 实时连接异常轻量同步与高危泄漏自动毫秒级掐断（覆盖桌面端 + 纯网页端）
                // P2-1 + PERF-02 修复：仅在 >=950ms 慢周期拍内巡检 /connections，直接复用 500ms 进程雷达维护的 `snapshot.bg_claude_procs`，消除冗余 Win32 全机进程快照
                if run_slow_maintenance {
                if let Some(ref ep) = ep_opt {
                    let (prev_live_anom, procs_now) = state
                        .snapshot
                        .read()
                        .map(|s| (s.live_flow_anomalies, s.bg_claude_procs as usize))
                        .unwrap_or((0, 0));
                    web_flow_poll_tick = web_flow_poll_tick.wrapping_add(1);
                    // 客户端运行或存在未清异常时每 ~1s 节流拍巡检；纯网页端空闲态每 2 拍（~2s）保活巡检
                    let should_scan_flows =
                        procs_now > 0 || prev_live_anom > 0 || web_flow_poll_tick.is_multiple_of(2);
                    if should_scan_flows {
                        let acked = state
                            .acked_flow_ids
                            .read()
                            .map(|s| s.clone())
                            .unwrap_or_default();
                        let auto_cut_enabled = state
                            .config
                            .read()
                            .map(|c| c.auto_kill_switch)
                            .unwrap_or(true);
                        let live_conns = get_live_claude_connections_on(ep).await;
                        let mut cut_summaries: Vec<String> = Vec::new();
                        let mut cut_ids = std::collections::HashSet::<String>::new();
                        if auto_cut_enabled {
                            let has_severe = live_conns.iter().any(|c| c.anomaly && c.severe_leak);
                            if has_severe {
                                let (summaries, ids) =
                                    auto_cut_severe_leaks_on(ep, &live_conns).await;
                                cut_summaries = summaries;
                                cut_ids = ids;
                                if !cut_summaries.is_empty() {
                                    let preview = cut_summaries
                                        .iter()
                                        .take(3)
                                        .cloned()
                                        .collect::<Vec<_>>()
                                        .join("；");
                                    logger::log_warn(
                                        "killswitch",
                                        format!(
                                            "实时防泄漏雷达自动掐断 {} 条高危直连/禁区连接: {preview}",
                                            cut_summaries.len()
                                        ),
                                    );
                                    dispatch_native_alert(
                                        &app_radar,
                                        &state,
                                        "auto_cut_severe_leak",
                                        true,
                                        "FD Claude Guard 已自动掐断高危泄漏连接",
                                        &format!(
                                            "拦截 {} 条直连/禁区 Claude 相关连接：{preview}",
                                            cut_summaries.len()
                                        ),
                                    );
                                }
                            }
                        }
                        // 复用已拉取的 Mihomo 实时连接，零额外开销记录网页端/客户端/CLI 活跃时间戳
                        let (mut seen_web, mut seen_desktop, mut seen_cli) = (false, false, false);
                        for c in &live_conns {
                            if cut_ids.contains(&c.id)
                                || !crate::telemetry::is_core_claude_activity_conn(
                                    &c.domain_category,
                                    &c.host,
                                    &c.action,
                                )
                            {
                                continue;
                            }
                            match c.client_surface.as_str() {
                                "web" => seen_web = true,
                                "desktop" => seen_desktop = true,
                                "cli" => seen_cli = true,
                                _ => {}
                            }
                        }
                        crate::telemetry::note_live_claude_surfaces(
                            seen_web,
                            seen_desktop,
                            seen_cli,
                        );
                        // P2-4：仅按实际 DELETE 成功的连接 ID 精确隐藏，掐流失败的高危连接继续保持告警不漏报
                        let live_anom = live_conns
                            .into_iter()
                            .filter(|c| c.anomaly && !acked.contains(&c.id) && !cut_ids.contains(&c.id))
                            .count();
                        if live_anom != prev_live_anom || !cut_summaries.is_empty() {
                            let snap_emit = if let Ok(mut snap) = state.snapshot.write() {
                                let node_issue =
                                    usize::from(snap.node_down || snap.node_drift_warn);
                                snap.live_flow_anomalies = live_anom;
                                snap.active_flow_anomalies = live_anom + node_issue;
                                if !cut_summaries.is_empty() {
                                    snap.hud_events.insert(
                                        0,
                                        HudEventLine {
                                            message: format!(
                                                "已自动掐断 {} 条直连/禁区泄漏连接",
                                                cut_summaries.len()
                                            ),
                                            time: chrono::Local::now().format("%H:%M").to_string(),
                                            level: "danger".into(),
                                            target_tab: "nodes".into(),
                                        },
                                    );
                                    snap.hud_events.truncate(4);
                                }
                                Some(snap.clone())
                            } else {
                                None
                            };
                            if let Some(s) = snap_emit {
                                let _ = app_radar.emit("guard://snapshot", s);
                            }
                        }
                    }
                }
                }
            }
        }
    });

    // 1C. T-033 独立 500ms 无阻塞 Win32 进程雷达 + 防裸奔接管（复用 600ms 共享进程快照缓存，消除每秒 3 次内核链表全扫；熔断路径继续走 `_fresh` 实时数据）
    let app_proc_radar = app.clone();
    tauri::async_runtime::spawn(async move {
        let mut last_count: u32 = tokio::task::spawn_blocking(|| list_claude_processes().len() as u32)
            .await
            .unwrap_or(0);
        let mut churn_agg = engines::process_churn::ProcessCountChurnAggregator::default();
        let mut ticker = tokio::time::interval(Duration::from_millis(500));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            let Some(state) = app_proc_radar.try_state::<AppState>() else {
                continue;
            };
            let count = tokio::task::spawn_blocking(|| list_claude_processes().len() as u32)
                .await
                .unwrap_or(last_count);
            let now_ts = Instant::now();
            if count == last_count {
                if let Some(summary) = churn_agg.flush_if_due(now_ts) {
                    engines::process_churn::log_process_count_churn_summary(summary);
                }
                continue;
            }
            // 仅 0<->N 启停边界立即落盘；多开期间 N<->M 子进程生灭按分钟汇总降噪
            engines::process_churn::record_and_log_process_count_change(
                &mut churn_agg,
                last_count,
                count,
                now_ts,
            );
            let (anti_naked, auto_ks, anti_flush) = state
                .config
                .read()
                .map(|c| (c.anti_naked_guard, c.auto_kill_switch, c.anti_upload_flush))
                .unwrap_or((true, true, true));

            // BUG-P1-02 + v0.4.27：防裸奔就绪标志与 6s 缓存 TTL 解耦，并按「致命裸奔红灯 vs 软性黄灯提醒」精准分级，
            // 仅在代理离线、禁区直连、多号混登、封号污染等致命红灯风险下强杀拦截；普通待确认黄灯绝不误杀正常 Claude 会话
            let preflight_ready = state.initial_preflight_done.load(Ordering::Acquire);
            let launch_action = if last_count == 0 && count > 0 && anti_naked && preflight_ready {
                let snap_now = state.snapshot.read().ok().map(|s| s.clone());
                let rep_now = state.last_report.read().ok().map(|r| r.clone());
                match snap_now {
                    Some(ref s) => evaluate_anti_naked_launch_action(rep_now.as_ref(), s),
                    None => AntiNakedLaunchAction::Allow,
                }
            } else {
                AntiNakedLaunchAction::Allow
            };

            // 仅在冷启动首轮真实体检完成后才执行防裸奔自动分级接管，彻底杜绝冷启动前 3 秒误杀与软性黄灯误杀
            match launch_action {
                AntiNakedLaunchAction::HotKillSwitch(fatal_reason) => {
                    let in_kill_hold = state
                        .kill_hold
                        .read()
                        .map(|kh| kh.is_active_at(Instant::now()))
                        .unwrap_or(false);
                    if in_kill_hold {
                        // Kill-Hold 250ms 押运协程正在强杀拦截，无需重复弹出防裸奔接管
                        last_count = count;
                        continue;
                    }
                    logger::log_warn(
                        "radar",
                        format!(
                            "[{FD_ERR_KILL_SWITCH}] 防裸奔自动接管触发（致命项：{fatal_reason}）"
                        ),
                    );
                    if auto_ks {
                        if let Some(_ks_guard) = try_acquire_killswitch_trigger_lock() {
                            let already = state.killswitch.read().map(|k| k.active).unwrap_or(false);
                            if !already {
                                let ks_reason = format!(
                                    "防裸奔自动接管：检测到致命未就绪项（{fatal_reason}）下直接启动 Claude"
                                );
                                acquire_killswitch_tx_once(&app_proc_radar, &state, "防裸奔熔断事务锁定");
                                let ks = trigger_four_layer_killswitch(&ks_reason, anti_flush).await;
                                let live_procs_after_ks = tokio::task::spawn_blocking(|| {
                                    list_claude_processes().len() as u32
                                })
                                .await
                                .unwrap_or(0);
                                if let Ok(mut guard) = state.killswitch.write() {
                                    *guard = ks.clone();
                                }
                                let snap_emit = if let Ok(mut snap) = state.snapshot.write() {
                                    snap.kill_switch_active = true;
                                    snap.health_level = "danger".into();
                                    snap.status_label = "已自动熔断".into();
                                    snap.bg_claude_procs = live_procs_after_ks;
                                    snap.kill_hold_active = true;
                                    snap.kill_hold_tx_locked = true;
                                    snap.hud_events.insert(
                                        0,
                                        HudEventLine {
                                            message: format!("防裸奔拦截：{fatal_reason}，已 4 层熔断"),
                                            time: chrono::Local::now().format("%H:%M").to_string(),
                                            level: "danger".into(),
                                            target_tab: "console".into(),
                                        },
                                    );
                                    snap.hud_events.truncate(4);
                                    Some(snap.clone())
                                } else {
                                    None
                                };
                                if let Some(ref s) = snap_emit {
                                    emit_killswitch_and_snapshot(&app_proc_radar, &ks, s);
                                } else {
                                    let _ = app_proc_radar.emit("guard://killswitch", ks);
                                }
                            }
                        }
                    }
                    let alert_body = if auto_ks {
                        format!("检测到致命风险（{fatal_reason}）下启动 Claude，已自动触发 4 层熔断并唤起控制台。")
                    } else {
                        format!("检测到致命风险（{fatal_reason}）下启动 Claude（因已关闭自动熔断未强杀），已唤起控制台请立即处理。")
                    };
                    dispatch_killswitch_alert(
                        &app_proc_radar,
                        &state,
                        "naked_launch",
                        auto_ks,
                        if auto_ks {
                            "FD Claude Guard 防裸奔拦截"
                        } else {
                            "FD Claude Guard 裸奔风险告警"
                        },
                        &alert_body,
                    );
                    let _ = show_main_window(
                        app_proc_radar.clone(),
                        Some("console".into()),
                        None,
                        Some("__first_fail__".into()),
                        None,
                    );
                    let _ = app_proc_radar.emit("guard://naked-launch-intercepted", count);
                    last_count = tokio::task::spawn_blocking(|| list_claude_processes().len() as u32)
                        .await
                        .unwrap_or(0);
                    continue;
                }
                AntiNakedLaunchAction::WarnOnly(soft_reason) => {
                    logger::log_info(
                        "radar",
                        format!(
                            "检测到外部拉起 Claude（代理与防封链路健康，仅存在待确认/建议项：{soft_reason}），已按分级策略放行会话且不触发熔断"
                        ),
                    );
                    dispatch_killswitch_alert(
                        &app_proc_radar,
                        &state,
                        "naked_launch_soft_warn",
                        false,
                        "FD Claude Guard 护航提醒（已放行会话）",
                        &format!("代理与防封链路正常，未中断你的 Claude 会话；另有待确认/建议项：{soft_reason}，方便时可在控制台确认。"),
                    );
                }
                AntiNakedLaunchAction::Allow => {
                    // SYS-01：防裸奔外部启动 TOCTOU 闭环——若用户从桌面/终端直接启动 Claude (0 -> >0) 且上次全量体检已超过 20s，
                    // 初判放行不阻塞启动，但立即在后台异步触发一次无缓存全量复检，数秒内揪出静默漂移/规则丢失/新增危险环境变量！
                    if last_count == 0 && count > 0 {
                        let report_stale = state
                            .last_preflight_at
                            .read()
                            .ok()
                            .and_then(|g| *g)
                            .map(|ts| ts.elapsed() >= Duration::from_secs(20))
                            .unwrap_or(true);
                        if report_stale && !is_within_safe_launch_guard_window() {
                            spawn_background_preflight_refresh(
                                app_proc_radar.clone(),
                                "检测到外部新启动 Claude 且距上次体检 >20s，异步执行防裸奔即时复检",
                            );
                        }
                    }
                }
            }

            let snap_emit = if let Ok(mut snap) = state.snapshot.write() {
                snap.bg_claude_procs = count;
                Some(snap.clone())
            } else {
                None
            };
            if let Some(s) = snap_emit {
                let _ = app_proc_radar.emit("guard://snapshot", s);
            }
            last_count = count;
        }
    });

    // 2. FULL_AUDIT_INTERVAL_MS (904543ms ≈ 15 分钟) 全量外网巡检兜底
    let app_audit = app.clone();
    tauri::async_runtime::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_millis(FULL_AUDIT_INTERVAL_MS));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        ticker.tick().await;
        loop {
            ticker.tick().await;
            if is_deep_audit_running() {
                continue;
            }
            run_background_preflight_refresh_with_policy(&app_audit, "15 分钟例行全量外网巡检", true).await;
        }
    });

    // 2B. DRIFT-01b：Claude 运行期每 90 秒超轻量出口 IP / 国家漂移快检（请求百字节纯文本 cloudflare.com/cdn-cgi/trace）
    //     - Claude 未运行时 0 发包、0 流量；
    //     - 机场后台静默切流至禁区（如 HK/CN）在 <=90s 内立即触发全量复核与 A 级热熔断（消除原 15 分钟盲窗）；
    //     - 开启 24h 冷静保护模式期间若发生同国后台静默换 IP，立即弹出高优先级桌面强告警（不强杀打断正在进行的正常对话）。
    let app_drift = app.clone();
    tauri::async_runtime::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(90));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        ticker.tick().await;
        let mut last_node_trace_fp: Option<(String, String, String)> = None; // (node_name, ip_fp, loc)
        let mut per_node_drift_notify_at: std::collections::HashMap<String, Instant> =
            std::collections::HashMap::new();
        let mut drift_cooldown_stats = DriftCooldownStats::default();
        let mut last_drift_suppress_log_at = Instant::now();
        let mut per_node_seen_fps: std::collections::HashMap<
            String,
            std::collections::HashSet<String>,
        > = std::collections::HashMap::new();
        loop {
            ticker.tick().await;
            if last_drift_suppress_log_at.elapsed() >= Duration::from_secs(3600) {
                last_drift_suppress_log_at = Instant::now();
                if let Some((period_suppressed, total_suppressed, affected_keys)) =
                    drift_cooldown_stats.drain_period_summary()
                {
                    logger::log_event(
                        "INFO",
                        "radar",
                        "drift_cooldown_suppressed_summary",
                        None,
                        format!(
                            "90s 漂移哨兵 30 分钟冷却静默汇总（最近 1 小时）：静默 {period_suppressed} 次（累计 {total_suppressed} 次，涉及 {affected_keys} 个节点键）"
                        ),
                        Some(serde_json::json!({
                            "periodSuppressed": period_suppressed,
                            "totalSuppressed": total_suppressed,
                            "affectedKeys": affected_keys,
                            "windowSecs": 3600
                        })),
                    );
                }
            }
            if is_deep_audit_running() || is_within_safe_launch_guard_window() {
                continue;
            }
            let Some(st) = app_drift.try_state::<AppState>() else {
                continue;
            };
            let (bg_procs, ks_active, clash_online, mixed_port, cur_node, snap_region, already_drift_warn) = st
                .snapshot
                .read()
                .map(|s| {
                    (
                        s.bg_claude_procs,
                        s.kill_switch_active,
                        s.clash_online,
                        s.clash_port,
                        s.current_node.clone(),
                        s.region_code.clone(),
                        s.node_drift_warn,
                    )
                })
                .unwrap_or((0, false, false, 7890, String::new(), String::new(), false));
            if bg_procs == 0 || ks_active || !clash_online || mixed_port == 0 {
                continue;
            }
            // P1 切节点竞态保护：预检/切节点过渡窗口内跳过非禁区节点归因，并在探测前后复核 Mihomo 实时选中节点一致
            let in_switch_or_preflight =
                st.preflight_gate.try_lock().is_err() || is_any_recent_intentional_node_switch();
            let live_node_before =
                crate::mihomo::fetch_current_claude_fixed_selected_node().await;
            let (calm_24h, node_acked) = st
                .config
                .read()
                .map(|c| {
                    (
                        c.calm_24h,
                        c.acked_exit_advisory_nodes
                            .iter()
                            .any(|n| n.trim() == cur_node.trim()),
                    )
                })
                .unwrap_or((false, false));
            let Some((masked_ip, ip_fp, loc)) =
                crate::mihomo::probe_exit_trace_lightweight(mixed_port).await
            else {
                continue;
            };
            if crate::mihomo::is_blocked_country(&loc) {
                logger::log_warn(
                    "radar",
                    format!(
                        "90s 轻量漂移哨兵捕获 claude.ai 活跃真实出口静默漂移至禁区 ({loc}, {masked_ip})，0ms 立即执行 4 层热熔断止血"
                    ),
                );
                last_node_trace_fp = Some((cur_node.clone(), ip_fp, loc.clone()));
                let (auto_ks_on, anti_flush_on) = st
                    .config
                    .read()
                    .map(|c| (c.auto_kill_switch, c.anti_upload_flush))
                    .unwrap_or((true, true));
                let live_procs_now = tokio::task::spawn_blocking(|| {
                    crate::process::list_claude_processes_fresh().len() as u32
                })
                .await
                .unwrap_or(0);
                if auto_ks_on
                    && live_procs_now > 0
                    && !is_deep_audit_running()
                    && !is_within_safe_launch_guard_window()
                {
                    if let Some(_ks_guard) = try_acquire_killswitch_trigger_lock() {
                        let already_ks = st
                            .killswitch
                            .read()
                            .map(|k| k.active)
                            .unwrap_or(false);
                        if !already_ks {
                            let drift_reason = format!(
                                "claude.ai 真实出口静默漂移至封锁区 ({loc} / {masked_ip})，已紧急断流阻断封号风险"
                            );
                            acquire_killswitch_tx_once(
                                &app_drift,
                                &st,
                                "90s 禁区漂移热熔断防复活盯防",
                            );
                            let ks =
                                trigger_four_layer_killswitch(&drift_reason, anti_flush_on).await;
                            let live_after = tokio::task::spawn_blocking(|| {
                                crate::process::list_claude_processes_fresh().len() as u32
                            })
                            .await
                            .unwrap_or(0);
                            if let Ok(mut guard) = st.killswitch.write() {
                                *guard = ks.clone();
                            }
                            let snap_emit = if let Ok(mut snap) = st.snapshot.write() {
                                snap.kill_switch_active = true;
                                snap.health_level = "danger".into();
                                snap.status_label = "已自动熔断".into();
                                snap.bg_claude_procs = live_after;
                                snap.kill_hold_active = true;
                                snap.kill_hold_tx_locked = true;
                                snap.hud_events.insert(
                                    0,
                                    HudEventLine {
                                        message: drift_reason.clone(),
                                        time: chrono::Local::now().format("%H:%M").to_string(),
                                        level: "danger".into(),
                                        target_tab: "console".into(),
                                    },
                                );
                                snap.hud_events.truncate(4);
                                Some(snap.clone())
                            } else {
                                None
                            };
                            if let Some(ref s) = snap_emit {
                                emit_killswitch_and_snapshot(&app_drift, &ks, s);
                            }
                            dispatch_native_alert(
                                &app_drift,
                                &st,
                                "critical:drift_blocked_country",
                                true,
                                "FD Claude Guard 紧急熔断：出口漂移至封锁区",
                                &drift_reason,
                            );
                        }
                    }
                }
                run_background_preflight_refresh_once(
                    &app_drift,
                    "90s 漂移哨兵检出出口漂移至禁区后刷新报告",
                )
                .await;
                continue;
            }

            // 非禁区归因前校验节点未处于切换过渡态（禁区 0ms 热熔断已在上方优先执行，绝不受影响）
            let live_node_after =
                crate::mihomo::fetch_current_claude_fixed_selected_node().await;
            let node_stable_across_probe = !in_switch_or_preflight
                && !cur_node.is_empty()
                && live_node_before.as_deref() == Some(cur_node.as_str())
                && live_node_after.as_deref() == Some(cur_node.as_str());
            if !node_stable_across_probe {
                continue;
            }

            let is_valid_cc = |cc: &str| {
                !cc.is_empty()
                    && !cc.eq_ignore_ascii_case("GL")
                    && !cc.eq_ignore_ascii_case("XX")
                    && !cc.eq_ignore_ascii_case("T1")
                    && !cc.eq_ignore_ascii_case("UNKNOWN")
            };

            if !cur_node.is_empty() {
                let entry = per_node_seen_fps.entry(cur_node.clone()).or_default();
                if entry.len() < 8 {
                    entry.insert(ip_fp.clone());
                }
            }
            let seen_ip_cnt = per_node_seen_fps
                .get(&cur_node)
                .map(|s| s.len().min(u8::MAX as usize) as u8)
                .unwrap_or(1);

            let snap_split = is_valid_cc(&snap_region)
                && is_valid_cc(&loc)
                && !snap_region.eq_ignore_ascii_case(&loc);
            if snap_split {
                let split_detail = format!("Claude 出口位于 {loc}（常规出口 {snap_region}）");
                crate::mihomo::record_runtime_node_integrity_observation(
                    &cur_node,
                    seen_ip_cnt >= 2,
                    seen_ip_cnt,
                    true,
                    &split_detail,
                );
            }

            if let Some((ref prev_node, ref prev_fp, ref prev_loc)) = last_node_trace_fp {
                if !cur_node.is_empty() && prev_node == &cur_node && prev_fp != &ip_fp {
                    let cross_country = (is_valid_cc(prev_loc) && is_valid_cc(&loc) && prev_loc != &loc)
                        || snap_split;
                    let split_detail = if cross_country {
                        let base_cc = if snap_split {
                            snap_region.as_str()
                        } else {
                            prev_loc.as_str()
                        };
                        format!("Claude 出口位于 {loc}（常规出口 {base_cc}）")
                    } else {
                        String::new()
                    };
                    crate::mihomo::record_runtime_node_integrity_observation(
                        &cur_node,
                        true,
                        seen_ip_cnt.max(2),
                        cross_country,
                        &split_detail,
                    );

                    // 用户已在控制台点击「已知悉风险，继续使用当前节点」时完全静默非禁区换 IP 弹窗；未确认时按节点 30 分钟冷却防轰炸
                    let popup_eligible = !node_acked && (calm_24h || cross_country);
                    let should_popup = if popup_eligible {
                        let allowed = should_notify_non_blocked_node_drift(
                            &mut per_node_drift_notify_at,
                            &cur_node,
                            Instant::now(),
                        );
                        if !allowed {
                            drift_cooldown_stats.record_suppressed(&cur_node);
                        }
                        allowed
                    } else {
                        false
                    };

                    if should_popup {
                        let suppressed_since_last =
                            drift_cooldown_stats.take_node_suppressed(&cur_node);
                        let total_suppressed = drift_cooldown_stats.total_suppressed();
                        logger::log_warn(
                            "radar",
                            format!(
                                "90s 轻量漂移哨兵检测到锁定节点动态轮换/跨区出口 (node={cur_node}, prev_loc={prev_loc} -> now_loc={loc}, now_ip={masked_ip}, seen_ips={}, calm_24h={calm_24h}, cooldown_suppressed_since_last={suppressed_since_last}, cooldown_suppressed_total={total_suppressed})，已触发首次提示并启动 30 分钟同节点提醒冷却",
                                seen_ip_cnt.max(2)
                            ),
                        );
                        let title = "FD Claude Guard 提示：当前节点采用动态轮换出口";
                        let body = if cross_country {
                            format!(
                                "节点「{cur_node}」访问 Claude 走 {loc} 动态解锁池 ({masked_ip})，无本机泄漏且未中断对话。同节点提醒已静默 30 分钟，也可在控制台点击「已知悉风险，继续使用当前节点」不再提醒。"
                            )
                        } else {
                            format!(
                                "节点「{cur_node}」在同区动态池内轮换了出口 IP ({masked_ip})，未中断当前对话。同节点提醒已静默 30 分钟，也可在控制台确认继续使用当前节点。"
                            )
                        };
                        dispatch_native_alert(
                            &app_drift,
                            &st,
                            &format!("drift_90s_watch:{cur_node}"),
                            true,
                            title,
                            &body,
                        );
                    }

                    last_node_trace_fp = Some((cur_node.clone(), ip_fp, loc));
                    if should_popup {
                        run_background_preflight_refresh_once(
                            &app_drift,
                            "90s 漂移哨兵首次检出同节点动态轮询池/出口变更",
                        )
                        .await;
                    }
                    continue;
                }
            }
            let sync_key = format!("__preflight_sync_split_once__:{cur_node}");
            last_node_trace_fp = Some((cur_node, ip_fp, loc));
            if snap_split && !node_acked && !already_drift_warn {
                let sync_allowed = should_notify_non_blocked_node_drift(
                    &mut per_node_drift_notify_at,
                    &sync_key,
                    Instant::now(),
                );
                if sync_allowed {
                    run_background_preflight_refresh_once(
                        &app_drift,
                        "90s 漂移哨兵首次同步跨区分流属性",
                    )
                    .await;
                } else {
                    drift_cooldown_stats.record_suppressed(&sync_key);
                }
            }
        }
    });

    // 4. 启动自动静默节点预核验（首检完成后再触发，严禁在首检并发期间切用户 Clash 节点）
    let app_preaudit = app;
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(Duration::from_millis(4500)).await;
        if let Some(st) = app_preaudit.try_state::<AppState>() {
            let _gate = st.preflight_gate.lock().await;
            drop(_gate);
        }
        let _ = spawn_deep_node_audit_task(app_preaudit, false, None, None, true);
    });
}

/// DRIFT-02a：非禁区同节点 IP 漂移 / 动态轮询池桌面提醒 30 分钟冷却门禁（纯函数，供生产与单测共用）
const DRIFT_NON_BLOCKED_ALERT_COOLDOWN: Duration = Duration::from_secs(30 * 60);

fn should_notify_non_blocked_node_drift(
    cooldown_map: &mut std::collections::HashMap<String, Instant>,
    node_name: &str,
    now: Instant,
) -> bool {
    let key = node_name.trim();
    if key.is_empty() {
        return false;
    }
    if let Some(prev) = cooldown_map.get(key) {
        if now.saturating_duration_since(*prev) < DRIFT_NON_BLOCKED_ALERT_COOLDOWN {
            return false;
        }
    }
    cooldown_map.insert(key.to_string(), now);
    true
}

/// 90s 漂移哨兵 30 分钟冷却静默观测计数器（纯内存计数，不改冷却决策逻辑）
#[derive(Debug, Default)]
struct DriftCooldownStats {
    per_key_since_last_notify: std::collections::HashMap<String, u64>,
    period_keys: std::collections::HashSet<String>,
    period_suppressed: u64,
    total_suppressed: u64,
}

impl DriftCooldownStats {
    fn record_suppressed(&mut self, key: &str) {
        let trimmed = key.trim();
        if trimmed.is_empty() {
            return;
        }
        *self
            .per_key_since_last_notify
            .entry(trimmed.to_string())
            .or_insert(0) += 1;
        self.period_keys.insert(trimmed.to_string());
        self.period_suppressed = self.period_suppressed.saturating_add(1);
        self.total_suppressed = self.total_suppressed.saturating_add(1);
    }

    fn take_node_suppressed(&mut self, key: &str) -> u64 {
        self.per_key_since_last_notify
            .remove(key.trim())
            .unwrap_or(0)
    }

    fn total_suppressed(&self) -> u64 {
        self.total_suppressed
    }

    /// 取出最近周期内被冷却静默的统计 `(period_suppressed, total_suppressed, affected_keys)` 并重置周期计数
    fn drain_period_summary(&mut self) -> Option<(u64, u64, usize)> {
        if self.period_suppressed == 0 {
            return None;
        }
        let period = self.period_suppressed;
        let keys = self.period_keys.len();
        self.period_suppressed = 0;
        self.period_keys.clear();
        Some((period, self.total_suppressed, keys))
    }
}

/// 真实唤醒（电源恢复/墙钟跳变）后启动 10 分钟 preflight 次数观测定时结算
fn schedule_wake_preflight_10m_observation(trigger_source: &str) {
    let (win_id, early_closed) = crate::telemetry::start_wake_preflight_window(trigger_source);
    if let Some(prev) = early_closed {
        log_wake_preflight_10m_summary(&prev);
    }
    if win_id == 0 {
        return;
    }
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(Duration::from_secs(
            crate::telemetry::WAKE_PREFLIGHT_OBSERVE_WINDOW_SECS,
        ))
        .await;
        if let Some(summary) = crate::telemetry::finish_wake_preflight_window(win_id) {
            log_wake_preflight_10m_summary(&summary);
        }
    });
}

fn log_wake_preflight_10m_summary(summary: &crate::telemetry::WakePreflightWindowSummary) {
    logger::log_event(
        if summary.preflight_count > 5 {
            "WARN"
        } else {
            "INFO"
        },
        "wake_guard",
        "wake_preflight_10m_summary",
        Some(summary.elapsed_ms),
        format!(
            "唤醒后 10 分钟 preflight 统计完成 | trigger={} | preflight_count={} | window_ms={} | early_closed={}",
            summary.trigger, summary.preflight_count, summary.elapsed_ms, summary.early_closed
        ),
        Some(serde_json::json!({
            "windowId": summary.window_id,
            "trigger": summary.trigger,
            "windowSecs": crate::telemetry::WAKE_PREFLIGHT_OBSERVE_WINDOW_SECS,
            "preflightCount": summary.preflight_count,
            "elapsedMs": summary.elapsed_ms,
            "earlyClosed": summary.early_closed
        })),
    );
}

/// Windows 单实例互斥锁 + 跨进程唤醒事件（兼容开机仅显 HUD 懒创建主窗口模式，双击图标 100% 唤出主控制台）
#[cfg(windows)]
const SINGLE_INSTANCE_WAKE_EVENT: &str = "Local\\FDClaudeGuard_WakeEvent_v1\0";

#[cfg(windows)]
struct SingleInstanceGuard(windows_sys::Win32::Foundation::HANDLE);

#[cfg(windows)]
impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                windows_sys::Win32::Foundation::CloseHandle(self.0);
            }
        }
    }
}

#[cfg(windows)]
fn acquire_single_instance_guard() -> Option<SingleInstanceGuard> {
    use std::ptr::null;
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ALREADY_EXISTS};
    use windows_sys::Win32::System::Threading::{
        CreateMutexW, OpenEventW, SetEvent, EVENT_MODIFY_STATE,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        FindWindowW, SetForegroundWindow, ShowWindow, SW_RESTORE, SW_SHOW,
    };

    let name: Vec<u16> = "Local\\FDClaudeGuard_SingleInstance_v1\0"
        .encode_utf16()
        .collect();
    let handle = unsafe { CreateMutexW(null(), 0, name.as_ptr()) };
    if handle.is_null() {
        return Some(SingleInstanceGuard(std::ptr::null_mut()));
    }
    if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
        unsafe {
            CloseHandle(handle);
            // 优先通过命名事件通知已运行实例（即使主窗口尚未创建、仅显 HUD 也能即时拉起主控制台）
            let ev_name: Vec<u16> = SINGLE_INSTANCE_WAKE_EVENT.encode_utf16().collect();
            let ev = OpenEventW(EVENT_MODIFY_STATE, 0, ev_name.as_ptr());
            if !ev.is_null() {
                SetEvent(ev);
                CloseHandle(ev);
            }
            // 同时兜底尝试置前已创建的主窗口
            let title: Vec<u16> = "FD Claude 安全启动器 (FD Claude Guard)\0"
                .encode_utf16()
                .collect();
            let hwnd = FindWindowW(null(), title.as_ptr());
            if !hwnd.is_null() {
                ShowWindow(hwnd, SW_SHOW);
                ShowWindow(hwnd, SW_RESTORE);
                SetForegroundWindow(hwnd);
            }
        }
        return None;
    }
    Some(SingleInstanceGuard(handle))
}

/// 主实例启动后台轻量唤醒监听线程：收到副实例发来的命名事件后立刻创建/显示并置前主控制台窗口
#[cfg(windows)]
fn spawn_single_instance_wake_listener(app: AppHandle) {
    std::thread::spawn(move || {
        use std::ptr::null;
        use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
        use windows_sys::Win32::System::Threading::{CreateEventW, WaitForSingleObject, INFINITE};

        let ev_name: Vec<u16> = SINGLE_INSTANCE_WAKE_EVENT.encode_utf16().collect();
        let ev = unsafe { CreateEventW(null(), 0, 0, ev_name.as_ptr()) };
        if ev.is_null() {
            return;
        }
        loop {
            let rc = unsafe { WaitForSingleObject(ev, INFINITE) };
            if rc != WAIT_OBJECT_0 {
                break;
            }
            let _ = show_main_window(app.clone(), Some("console".into()), None, None, None);
        }
    });
}

#[cfg(not(windows))]
fn spawn_single_instance_wake_listener(_app: AppHandle) {}

#[cfg(not(windows))]
struct SingleInstanceGuard;

#[cfg(not(windows))]
fn acquire_single_instance_guard() -> Option<SingleInstanceGuard> {
    Some(SingleInstanceGuard)
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
/// 查询系统基线快照与 6 项可撤回改动状态（免付费墙，任何激活状态均可查看）
/// 从当前 AppState 构造账户审计运行时代理上下文（同步控制台真实状态，绝不硬编码 7890）
fn build_runtime_guard_context(
    state: &State<'_, AppState>,
) -> crate::account_audit::RuntimeGuardContext {
    let snap = state.snapshot.read().ok().map(|s| s.clone());
    let report = state.last_report.read().ok().map(|r| r.clone());
    let auto_kill_switch_enabled = state
        .config
        .read()
        .map(|c| c.auto_kill_switch)
        .unwrap_or(true);
    let item_ok = |id: &str| {
        report
            .as_ref()
            .and_then(|r| r.items.iter().find(|i| i.id == id))
            .map(|i| i.status == crate::state::CheckStatus::Ok)
            .unwrap_or(false)
    };
    let tun_online = item_ok("node_tun");
    let group_rules_ok = item_ok("node_group");
    let fake_ip_dns_ok = item_ok("node_dns");
    let current_node = snap
        .as_ref()
        .map(|s| s.current_node.clone())
        .unwrap_or_default();
    let rec = if !current_node.is_empty() {
        get_fresh_verified_record(&current_node)
    } else {
        None
    };

    let rule_audit = crate::preflight::get_latest_rule_audit();
    let rule_audit_gaps = rule_audit.required_gap_messages();
    let advisory_cross_group_conflicts: Vec<String> = rule_audit
        .advisory_cross_group_conflicts()
        .into_iter()
        .map(|c| {
            format!(
                "{} 走「{} → {}」与 Claude-Fixed「{}」跨节点双 IP",
                c.domain, c.matched_group, c.matched_node, c.claude_fixed_node
            )
        })
        .collect();

    let tz_item = report
        .as_ref()
        .and_then(|r| r.items.iter().find(|i| i.id == "opt_tz"));
    let timezone_iana_mismatch = tz_item
        .map(|i| i.status != crate::state::CheckStatus::Ok)
        .unwrap_or(false);
    let timezone_mismatch_detail = if timezone_iana_mismatch {
        tz_item.map(|i| i.summary.clone())
    } else {
        None
    };

    crate::account_audit::RuntimeGuardContext {
        clash_online: snap.as_ref().map(|s| s.clash_online).unwrap_or(false),
        clash_port: snap.as_ref().map(|s| s.clash_port).unwrap_or(7890),
        tun_online,
        group_rules_ok,
        fake_ip_dns_ok,
        auto_kill_switch_enabled,
        live_flow_anomalies: snap.as_ref().map(|s| s.live_flow_anomalies).unwrap_or(0),
        current_node: if current_node.is_empty() {
            None
        } else {
            Some(current_node)
        },
        exit_country: snap
            .as_ref()
            .map(|s| s.region_code.clone())
            .filter(|c| !c.is_empty() && !c.eq_ignore_ascii_case("GL")),
        exit_colo: None,
        exit_ip_purity: rec.as_ref().map(|r| r.asn_purity.clone()),
        exit_ip_risk_level: rec.as_ref().map(|r| r.risk_level.clone()),
        exit_is_datacenter: rec
            .as_ref()
            .map(|r| matches!(r.risk_level.as_str(), "hosting" | "proxy" | "abuser"))
            .unwrap_or(false),
        drift_count_24h: if snap.as_ref().map(|s| s.node_drift_warn).unwrap_or(false) {
            2
        } else {
            0
        },
        multi_acct_quota_relay_suspected: false,
        multi_acct_quota_relay_detail: None,
        bg_claude_procs: snap.as_ref().map(|s| s.bg_claude_procs).unwrap_or(0),
        kill_hold_active: snap.as_ref().map(|s| s.kill_hold_active).unwrap_or(false),
        kill_hold_remaining_secs: snap
            .as_ref()
            .map(|s| s.kill_hold_remaining_secs)
            .unwrap_or(0),
        rule_audit_gaps,
        advisory_cross_group_conflicts,
        timezone_iana_mismatch,
        timezone_mismatch_detail,
    }
}

#[tauri::command]
async fn audit_account_local(
    app: AppHandle,
    state: State<'_, AppState>,
    profile_id: Option<String>,
) -> Result<crate::account_audit::AccountAuditReport, String> {
    let mut runtime = build_runtime_guard_context(&state);
    let ctx = crate::account_audit::local_scan::ProfileContext::default_local(
        profile_id,
        None,
        if runtime.clash_online {
            Some(runtime.clash_port)
        } else {
            None
        },
    );
    let cache_path = crate::account_audit::default_audit_cache_path();
    let report = tokio::task::spawn_blocking(move || {
        let local = crate::account_audit::local_scan::scan_local_profile(&ctx);
        let cache = crate::account_audit::load_profile_cloud_cache_for_local(
            &cache_path,
            &ctx.profile_id,
            &local,
        );
        let active_org = local
            .desktop
            .latest_active_org_prefix
            .as_deref()
            .or_else(|| local.desktop.org_id_prefixes.first().map(String::as_str))
            .or(local.claude_json.org_uuid_prefix8.as_deref())
            .or_else(|| {
                cache
                    .as_ref()
                    .and_then(|c| c.last_snapshot.as_ref())
                    .and_then(|s| s.org_id_prefix8.as_deref())
            });
        let archived_before =
            crate::account_audit::load_archived_account_summaries(&cache_path, active_org);
        let (relay_suspected, relay_detail) =
            crate::account_audit::detect_multi_account_quota_relay(
                &archived_before,
                active_org,
                local.scanned_at_ms,
            );
        runtime.multi_acct_quota_relay_suspected = relay_suspected;
        runtime.multi_acct_quota_relay_detail = relay_detail;
        let mut report =
            crate::account_audit::build_account_audit_report(local, cache.as_ref(), &runtime);
        let _ = crate::account_audit::upsert_account_history_from_report(&cache_path, &report);
        report.archived_accounts = crate::account_audit::load_archived_account_summaries(
            &cache_path,
            report.org_id_prefix8.as_deref(),
        );
        report
    })
    .await
    .map_err(|e| format!("账户本地审计任务异常: {e}"))?;

    // 锁外扫盘日志后原地局部 patch 额度与未读计数，既杜绝写锁重入读锁自死锁，也杜绝整快照覆盖竞态
    sync_quota_and_logs_into_snapshot(&app, &state, &report.quota).await;
    Ok(report)
}

#[tauri::command]
async fn get_account_audit_history_report(
    org_prefix8: String,
) -> Result<Option<crate::account_audit::AccountAuditReport>, String> {
    let cache_path = crate::account_audit::default_audit_cache_path();
    tokio::task::spawn_blocking(move || {
        crate::account_audit::load_account_history_report(&cache_path, &org_prefix8)
    })
    .await
    .map_err(|e| format!("读取历史账户档案失败: {e}"))
}

#[tauri::command]
async fn delete_account_audit_history(
    window: tauri::WebviewWindow,
    org_prefix8: String,
) -> Result<Vec<crate::account_audit::ArchivedAccountSummary>, String> {
    ensure_main_window_caller(&window, "delete_account_audit_history")?;
    let cache_path = crate::account_audit::default_audit_cache_path();
    tokio::task::spawn_blocking(move || {
        crate::account_audit::delete_account_history_entry(&cache_path, &org_prefix8)?;
        Ok::<Vec<crate::account_audit::ArchivedAccountSummary>, String>(
            crate::account_audit::load_archived_account_summaries(&cache_path, None),
        )
    })
    .await
    .map_err(|e| format!("删除历史账户档案任务异常: {e}"))?
}

#[tauri::command]
async fn verify_account_cloud_with_sk(
    window: tauri::WebviewWindow,
    app: AppHandle,
    state: State<'_, AppState>,
    profile_id: Option<String>,
    mut raw_input: String,
    allow_switch_primary: Option<bool>,
) -> Result<crate::account_audit::AccountAuditReport, String> {
    if window.label() != "main" {
        crate::account_audit::cloud_probe::zeroize_string(&mut raw_input);
        return Err("安全拦截：仅主控制台窗口允许执行账号云端核验".into());
    }
    let mut runtime = build_runtime_guard_context(&state);
    if runtime.clash_online {
        runtime.clash_port = crate::preflight::resolve_active_mixed_port().await;
    }
    let ctx = crate::account_audit::local_scan::ProfileContext::default_local(
        profile_id,
        None,
        if runtime.clash_online {
            Some(runtime.clash_port)
        } else {
            None
        },
    );
    let cache_path = crate::account_audit::default_audit_cache_path();
    let res = crate::account_audit::run_desktop_cloud_verify(
        &ctx,
        &cache_path,
        &raw_input,
        &runtime,
        allow_switch_primary.unwrap_or(false),
    )
    .await;
    // ACC-P1-5：用完即焚，立即清零 IPC 传入的整段 Copy as cURL / sessionKey 堆内存
    crate::account_audit::cloud_probe::zeroize_string(&mut raw_input);
    let report = res.map_err(|e| e.message)?;

    // 若云端核验确认当前唯一活跃单号无封禁且无跨端混登，自动写入本会话单号确认，避免控制台单号卫生锁重复卡 Warn
    let cloud_banned = report
        .cloud_snapshot
        .as_ref()
        .map(|s| s.is_banned || s.portal_hold)
        .unwrap_or(false);
    if !cloud_banned
        && report.local.desktop.account_banned_hits == 0
        && !report.local.cross_client_org_mismatch
        && report.local.desktop.org_id_prefixes.len() <= 1
    {
        if let Some(ref org) = report.org_id_prefix8 {
            crate::preflight::confirm_current_account_in_session(org);
            persist_confirmed_single_account_key(&app, &state, Some(org.clone()));
        }
    }

    // 核验落盘后锁外扫盘日志并原地局部 patch 额度与未读计数，杜绝自死锁与整快照覆盖竞态
    sync_quota_and_logs_into_snapshot(&app, &state, &report.quota).await;
    Ok(report)
}

#[tauri::command]
async fn set_statusline_quota_bridge(
    window: tauri::WebviewWindow,
    app: AppHandle,
    state: State<'_, AppState>,
    enabled: bool,
    profile_id: Option<String>,
) -> Result<crate::account_audit::AccountAuditActionResult, String> {
    ensure_main_window_caller(&window, "set_statusline_quota_bridge")?;
    let cli_dir = crate::config::resolve_claude_cli_dir()
        .ok_or_else(|| "无法定位 Claude Code CLI 配置目录（CLAUDE_CONFIG_DIR / ~/.claude）".to_string())?;
    let msg = tokio::task::spawn_blocking(move || {
        crate::account_audit::statusline_bridge::set_claude_statusline_quota_bridge(
            &cli_dir, enabled,
        )
    })
    .await
    .map_err(|e| format!("切换 Claude Code 实时额度桥接异常: {e}"))??;
    // 用户已显式操作过状态栏桥接（尤其手动关闭），立即置位 auto_init_done 防止后续重启静默写回
    if let Ok(mut cfg) = state.config.write() {
        if !cfg.statusline_bridge_auto_init_done {
            cfg.statusline_bridge_auto_init_done = true;
            let _ = save_config(&state.config_path, &cfg);
        }
    }
    crate::rollback::invalidate_rollback_overview_cache();
    let report = audit_account_local(app, state, profile_id).await.ok();
    Ok(crate::account_audit::AccountAuditActionResult {
        ok: true,
        action: "set_statusline_quota_bridge".into(),
        message: msg,
        report,
    })
}

#[tauri::command]
async fn fix_claude_telemetry_env(
    window: tauri::WebviewWindow,
    app: AppHandle,
    state: State<'_, AppState>,
    profile_id: Option<String>,
) -> Result<crate::account_audit::AccountAuditActionResult, String> {
    ensure_main_window_caller(&window, "fix_claude_telemetry_env")?;
    let cli_dir = crate::config::resolve_claude_cli_dir()
        .ok_or_else(|| "无法定位 Claude Code CLI 配置目录（CLAUDE_CONFIG_DIR / ~/.claude）".to_string())?;
    let msg = tokio::task::spawn_blocking(move || {
        crate::account_audit::apply_claude_privacy_env_fix(&cli_dir)
    })
    .await
    .map_err(|e| format!("执行降噪开关修复异常: {e}"))??;
    let report = audit_account_local(app, state, profile_id).await.ok();
    Ok(crate::account_audit::AccountAuditActionResult {
        ok: true,
        action: "fix_claude_telemetry_env".into(),
        message: msg,
        report,
    })
}

#[tauri::command]
async fn clean_claude_telemetry_dir(
    window: tauri::WebviewWindow,
    app: AppHandle,
    state: State<'_, AppState>,
    profile_id: Option<String>,
) -> Result<crate::account_audit::AccountAuditActionResult, String> {
    ensure_main_window_caller(&window, "clean_claude_telemetry_dir")?;
    let cli_dir = crate::config::resolve_claude_cli_dir()
        .ok_or_else(|| "无法定位 Claude Code CLI 配置目录（CLAUDE_CONFIG_DIR / ~/.claude）".to_string())?;
    let (removed, freed) = tokio::task::spawn_blocking(move || {
        crate::account_audit::clean_claude_telemetry_dir(&cli_dir)
    })
    .await
    .map_err(|e| format!("清理 telemetry 目录异常: {e}"))??;
    let report = audit_account_local(app, state, profile_id).await.ok();
    Ok(crate::account_audit::AccountAuditActionResult {
        ok: true,
        action: "clean_claude_telemetry_dir".into(),
        message: format!("已清空 ~/.claude/telemetry 下 {removed} 个待传项（释放 {freed} B）。"),
        report,
    })
}

#[tauri::command]
async fn restore_claude_official_endpoint(
    window: tauri::WebviewWindow,
    app: AppHandle,
    state: State<'_, AppState>,
    profile_id: Option<String>,
) -> Result<crate::account_audit::AccountAuditActionResult, String> {
    ensure_main_window_caller(&window, "restore_claude_official_endpoint")?;
    let cli_dir = crate::config::resolve_claude_cli_dir();
    let msg = tokio::task::spawn_blocking(move || {
        crate::account_audit::restore_claude_official_endpoint(cli_dir.as_deref(), true)
    })
    .await
    .map_err(|e| format!("还原官方端点异常: {e}"))??;
    let report = audit_account_local(app, state, profile_id).await.ok();
    Ok(crate::account_audit::AccountAuditActionResult {
        ok: true,
        action: "restore_claude_official_endpoint".into(),
        message: msg,
        report,
    })
}

#[tauri::command]
async fn clean_claude_cli_credentials_with_backup(
    window: tauri::WebviewWindow,
    app: AppHandle,
    state: State<'_, AppState>,
    profile_id: Option<String>,
) -> Result<crate::account_audit::AccountAuditActionResult, String> {
    ensure_main_window_caller(&window, "clean_claude_cli_credentials_with_backup")?;
    acquire_kill_hold_tx(&app, &state, "CLI 凭据清理期间防复活锁定");
    let info_res = tokio::task::spawn_blocking(
        crate::maintenance::clean_claude_cli_credentials_with_backup,
    )
    .await
    .map_err(|e| format!("备份清理 CLI 凭据任务异常: {e}"))
    .and_then(|r| r);
    release_kill_hold_tx(&app, &state, None);
    let info = info_res?;
    // ACC-P0-1 + Zone-B P1-1：清理 CLI 凭据后失效指定槽位云端缓存、清空主号绑定与会话确认态，但严格保留桌面端 latched_banned_orgs 封号闩锁
    crate::preflight::reset_console_session_on_cleanup();
    crate::account_audit::invalidate_profile_cloud_cache_preserve_ban_latch(
        &crate::account_audit::default_audit_cache_path(),
        profile_id.as_deref().unwrap_or("default"),
    );
    if let Ok(mut cfg) = state.config.write() {
        if cfg.bound_primary_org_id.is_some() || cfg.confirmed_single_account_key.is_some() {
            cfg.bound_primary_org_id = None;
            cfg.confirmed_single_account_key = None;
            let _ = save_config(&state.config_path, &cfg);
            let _ = app.emit("guard://config-changed", cfg.clone());
        }
    }
    let report = audit_account_local(app, state, profile_id).await.ok();
    Ok(crate::account_audit::AccountAuditActionResult {
        ok: true,
        action: "clean_claude_cli_credentials_with_backup".into(),
        message: format!(
            "已先原子备份至 {}（{}）并清理 CLI 登录态与历史备份，重新登录同一主号即可。",
            info.file_name, info.size_label
        ),
        report,
    })
}

#[tauri::command]
async fn inspect_rollback_status_cmd(force: Option<bool>) -> Result<RollbackOverview, String> {
    Ok(inspect_rollback_status_cached(force.unwrap_or(false)).await)
}

/// R2-P1-11：涉及网络路由/防火墙/IPv6/代理环境的撤回或网络急救前，强制校验 Claude 0 进程，防止运行中撤回瞬间裸奔
fn ensure_no_running_claude_for_rollback(action_label: &str) -> Result<(), String> {
    let running = list_claude_processes();
    if !running.is_empty() {
        return Err(format!(
            "安全门禁拦截：检测到 {} 个 Claude 相关进程正在运行，为防止{action_label}瞬间导致代理/防火墙撤销引发真实 IP 裸连，请先在控制台退出并清空全部 Claude 进程后再试。",
            running.len()
        ));
    }
    Ok(())
}

/// 单项精准撤回本工具对系统或 Clash 的改动（用户随时有权还原自己电脑）
#[tauri::command]
async fn rollback_single_item_cmd(
    window: tauri::WebviewWindow,
    app: AppHandle,
    state: State<'_, AppState>,
    item_id: String,
) -> Result<RollbackActionReport, String> {
    if window.label() != "main" {
        return Err("安全拦截：仅主控制台窗口允许执行系统回滚操作".into());
    }
    if matches!(
        item_id.as_str(),
        "clash_rules" | "firewall" | "sys_ipv6" | "sys_env" | "claude_settings"
    ) {
        let label = format!("撤回 {item_id}");
        tokio::task::spawn_blocking(move || ensure_no_running_claude_for_rollback(&label))
            .await
            .map_err(|e| format!("进程门禁检查异常: {e}"))??;
    }
    if item_id == "clash_rules" {
        cancel_and_wait_deep_audit_idle().await;
    }
    let report = rollback_single_item(&item_id).await;
    if item_id == "claude_settings" && report.ok {
        if let Ok(mut cfg) = state.config.write() {
            if !cfg.statusline_bridge_auto_init_done {
                cfg.statusline_bridge_auto_init_done = true;
                let _ = save_config(&state.config_path, &cfg);
            }
        }
    }
    if item_id == "firewall" {
        sync_killswitch_cleared_if_firewall_gone(
            &app,
            &state,
            "单项撤回已清空防火墙熔断规则，自动同步解除熔断与事务盯防",
        )
        .await;
    }
    if let Ok(mut ts) = state.last_preflight_at.write() {
        *ts = None;
    }
    Ok(report)
}

/// 一键按安全逆序撤回全部由本工具改动的系统与 Clash 设置
#[tauri::command]
async fn rollback_all_changes_cmd(
    window: tauri::WebviewWindow,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<RollbackBatchReport, String> {
    if window.label() != "main" {
        return Err("安全拦截：仅主控制台窗口允许执行全量系统撤回".into());
    }
    tokio::task::spawn_blocking(|| ensure_no_running_claude_for_rollback("全量撤回系统防护"))
        .await
        .map_err(|e| format!("进程门禁检查异常: {e}"))??;
    cancel_and_wait_deep_audit_idle().await;
    let report = rollback_all_changes().await;
    if let Ok(mut cfg) = state.config.write() {
        if !cfg.statusline_bridge_auto_init_done {
            cfg.statusline_bridge_auto_init_done = true;
            let _ = save_config(&state.config_path, &cfg);
        }
    }
    sync_killswitch_cleared_if_firewall_gone(
        &app,
        &state,
        "一键全量撤回已清空防火墙熔断规则，自动同步解除熔断与事务盯防",
    )
    .await;
    if let Ok(mut ts) = state.last_preflight_at.write() {
        *ts = None;
    }
    Ok(report)
}

/// 无门槛「一键网络急救」（专治关 TUN 断网、无法导入订阅与防火墙残留）
#[tauri::command]
async fn run_network_emergency_rescue_cmd(
    window: tauri::WebviewWindow,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<NetworkRescueReport, String> {
    if window.label() != "main" {
        return Err("安全拦截：仅主控制台窗口允许执行一键网络急救".into());
    }
    tokio::task::spawn_blocking(|| ensure_no_running_claude_for_rollback("一键网络急救"))
        .await
        .map_err(|e| format!("进程门禁检查异常: {e}"))??;
    cancel_and_wait_deep_audit_idle().await;
    let report = run_network_emergency_rescue().await;
    sync_killswitch_cleared_if_firewall_gone(
        &app,
        &state,
        "一键网络急救已清空防火墙熔断规则，自动同步解除熔断与事务盯防",
    )
    .await;
    if let Ok(mut ts) = state.last_preflight_at.write() {
        *ts = None;
    }
    Ok(report)
}

/// 零网络秒读本地持久化更新状态（启动 0s 恢复顶栏微标，不发任何网络请求；走 spawn_blocking 杜绝阻塞 WebView2 主线程）
#[tauri::command]
async fn get_cached_app_update() -> Option<crate::updater::AppUpdateInfo> {
    tokio::task::spawn_blocking(crate::updater::get_cached_update_info_for_current)
        .await
        .ok()
        .flatten()
}

/// 检查 GitHub Releases 自动更新（优先复用本机 Clash 动态代理，失败回退直连；force=false 时严格遵守 4h 持久化节流）
#[tauri::command]
async fn check_app_update(
    app: AppHandle,
    state: State<'_, AppState>,
    force: Option<bool>,
) -> Result<crate::updater::AppUpdateInfo, String> {
    let clash_port = state
        .snapshot
        .read()
        .ok()
        .and_then(|s| if s.clash_online { Some(s.clash_port) } else { None });
    crate::updater::check_for_app_update(&app, clash_port, force.unwrap_or(true)).await
}

/// 后台延迟执行一次静默更新检查（受 4h 持久化节流控制，绝不阻塞启动或重复刷接口）
fn spawn_delayed_silent_update_check(app: AppHandle, delay_secs: u64) {
    tauri::async_runtime::spawn(async move {
        if delay_secs > 0 {
            tokio::time::sleep(Duration::from_secs(delay_secs)).await;
        }
        let clash_port = app.try_state::<AppState>().and_then(|st| {
            st.snapshot
                .read()
                .ok()
                .and_then(|s| if s.clash_online { Some(s.clash_port) } else { None })
        });
        let _ = crate::updater::check_for_app_update(&app, clash_port, false).await;
    });
}

/// 单一后台无缓存预检刷新原语（供 90s 漂移快检、唤醒/切网拆墙复核及 500ms 外部启动防裸奔复检统一复用）
async fn run_background_preflight_refresh_once(app: &AppHandle, reason: &str) {
    run_background_preflight_refresh_with_policy(app, reason, false).await;
}

/// 带背靠背去重与例行巡检冷却策略的后台预检刷新（用户手动 `run_preflight_checks` 不走此函数，保持立即可刷）
async fn run_background_preflight_refresh_with_policy(
    app: &AppHandle,
    reason: &str,
    is_routine_poll: bool,
) {
    if is_deep_audit_running() {
        return;
    }
    let Some(st) = app.try_state::<AppState>() else {
        return;
    };
    let wait_started_at = Instant::now();
    let _gate = st.preflight_gate.lock().await;
    if is_deep_audit_running() {
        return;
    }
    let last_completed_at = st.last_preflight_at.read().ok().and_then(|g| *g);
    if let Some(skip_reason) = engines::preflight_policy::should_skip_background_preflight(
        wait_started_at,
        last_completed_at,
        Instant::now(),
        is_routine_poll,
    ) {
        logger::log_info(
            "preflight",
            format!("跳过冗余后台预检（触发源={reason}）：{skip_reason}"),
        );
        return;
    }
    logger::log_info("preflight", format!("触发后台安全预检刷新: {reason}"));
    let cfg = st.config.read().map(|c| c.clone()).unwrap_or_default();
    let bg_procs = tokio::task::spawn_blocking(|| list_claude_processes().len() as u32)
        .await
        .unwrap_or(0);
    let mut bundle = run_all_preflight_checks(&cfg, bg_procs).await;
    persist_baseline_if_needed(
        &st,
        &bundle.snapshot.current_node,
        bundle.detected_landing_sig.as_deref(),
        bundle.detected_org_id.as_deref(),
    );
    merge_killswitch_and_log_triggers(&st, &mut bundle.snapshot);
    apply_post_preflight_runtime_risk(app, &st, &bundle.report, &mut bundle.snapshot, bg_procs)
        .await;
    if let Ok(mut rep) = st.last_report.write() {
        *rep = bundle.report.clone();
    }
    if let Ok(mut ts) = st.last_preflight_at.write() {
        *ts = Some(Instant::now());
    }
    st.initial_preflight_done.store(true, Ordering::Release);
    if let Ok(mut snap) = st.snapshot.write() {
        *snap = bundle.snapshot.clone();
    }
    let _ = app.emit("guard://preflight-updated", bundle.report);
    let _ = app.emit("guard://snapshot", bundle.snapshot);
}

fn spawn_background_preflight_refresh(app: AppHandle, reason: &'static str) {
    tauri::async_runtime::spawn(async move {
        run_background_preflight_refresh_once(&app, reason).await;
    });
}

use engines::wake_policy::{
    is_net_shift_preblock_eligible, resolve_wake_timeout_outer_stage, WakeProbeStage,
    WakeTimeoutAction,
};

/// 纯函数：判定 15 秒安全窗到期仍未 204 通过时的分级动作：
/// - 真休眠（power_resumed）、墙钟跳变 >=15s，或任何控制面/节点不合规（Mihomo 离线、TUN/Rule/Fake-IP 缺失、节点禁区）→ 严守防裸连红线，触发正式 4 层熔断；
/// - 仅当属于纯网卡/路由抖动（非休眠）且控制面已 100% 确认健康（仅 204 测速超时）→ 释放临时阻断并告警，绝不误杀存活 Claude。
fn decide_wake_timeout_action(
    power_resumed: bool,
    wall_jump_secs: u64,
    net_shift_only: bool,
    last_stage: WakeProbeStage,
) -> WakeTimeoutAction {
    if !power_resumed
        && wall_jump_secs < 15
        && net_shift_only
        && last_stage == WakeProbeStage::Probe204Timeout
    {
        WakeTimeoutAction::WarnSlowAndRelease
    } else {
        WakeTimeoutAction::TriggerKillSwitch
    }
}

/// 本地额度变更后的尾沿静默防抖时长（秒）：连续对话/多次写入期间重置计时器，安静满 20 秒后统一低频同步 1 次
const QUOTA_WATCH_TRAILING_DEBOUNCE_SECS: u64 = 20;
/// 零轮询内核监听的超低频兜底对账周期（秒）：无变化时完全休眠 0 唤醒，仅每 10 分钟检查一次目录与指纹防事件丢失
const QUOTA_WATCH_FALLBACK_RECONCILE_SECS: u64 = 600;
/// 非 Windows 平台无内核目录事件时的低频对账间隔（秒）
#[cfg(not(windows))]
const QUOTA_WATCH_NON_WINDOWS_POLL_SECS: u64 = 120;

/// 纯逻辑辅助：根据最新本地额度指纹判定是否需要触发/重置 20 秒尾沿静默防抖
fn evaluate_quota_fingerprint_change(last_seen: &mut Option<String>, current_fp: String) -> bool {
    if last_seen.as_deref() == Some(current_fp.as_str()) {
        return false;
    }
    *last_seen = Some(current_fp);
    true
}

#[cfg(windows)]
fn spawn_windows_quota_fs_notifier(
    tx: tokio::sync::mpsc::UnboundedSender<String>,
    initial_fp: String,
) {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{
        HANDLE, INVALID_HANDLE_VALUE, WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        FindCloseChangeNotification, FindFirstChangeNotificationW, FindNextChangeNotification,
        FILE_NOTIFY_CHANGE_FILE_NAME, FILE_NOTIFY_CHANGE_LAST_WRITE, FILE_NOTIFY_CHANGE_SIZE,
    };
    use windows_sys::Win32::System::Threading::WaitForMultipleObjects;

    struct WatchHandles(Vec<HANDLE>);
    impl Drop for WatchHandles {
        fn drop(&mut self) {
            for h in self.0.drain(..) {
                if !h.is_null() && h != INVALID_HANDLE_VALUE {
                    unsafe {
                        FindCloseChangeNotification(h);
                    }
                }
            }
        }
    }

    let _ = std::thread::Builder::new()
        .name("fd-quota-os-watch".into())
        .spawn(move || {
            let mut last_seen_fp: Option<String> = Some(initial_fp);
            let flags = FILE_NOTIFY_CHANGE_FILE_NAME
                | FILE_NOTIFY_CHANGE_SIZE
                | FILE_NOTIFY_CHANGE_LAST_WRITE;
            let wait_timeout_ms = (QUOTA_WATCH_FALLBACK_RECONCILE_SECS * 1000) as u32;

            loop {
                let ctx = crate::account_audit::local_scan::ProfileContext::default_local(
                    None, None, None,
                );
                let watch_dirs = crate::account_audit::local_scan::quota_watch_dirs(&ctx);

                // 重建目录监听句柄（最多 64 个，实际通常 2~4 个；bWatchSubtree = 0 彻底隔离 leveldb/Cache 等高频子目录噪音）
                let mut handles = WatchHandles(Vec::new());
                for dir in watch_dirs.iter().take(64) {
                    let wide: Vec<u16> = OsStr::new(dir)
                        .encode_wide()
                        .chain(std::iter::once(0))
                        .collect();
                    let h = unsafe { FindFirstChangeNotificationW(wide.as_ptr(), 0, flags) };
                    if !h.is_null() && h != INVALID_HANDLE_VALUE {
                        handles.0.push(h);
                    }
                }

                if handles.0.is_empty() {
                    // 目标目录尚未创建时安静休眠至下个低频兜底窗口，不空转；醒来后重建上下文感知新建目录
                    std::thread::sleep(Duration::from_secs(QUOTA_WATCH_FALLBACK_RECONCILE_SECS));
                    let fresh_ctx =
                        crate::account_audit::local_scan::ProfileContext::default_local(
                            None, None, None,
                        );
                    let fp = crate::account_audit::local_scan::quota_files_fingerprint(&fresh_ctx);
                    if evaluate_quota_fingerprint_change(&mut last_seen_fp, fp.clone())
                        && tx.send(fp).is_err()
                    {
                        break;
                    }
                    continue;
                }

                // 在当前监控目录集合内阻塞等待内核事件；仅在 10 分钟兜底超时或异常时退出内层并刷新目录集合
                loop {
                    let wait_res = unsafe {
                        WaitForMultipleObjects(
                            handles.0.len() as u32,
                            handles.0.as_ptr(),
                            0,
                            wait_timeout_ms,
                        )
                    };

                    if wait_res == WAIT_TIMEOUT {
                        let fresh_ctx =
                            crate::account_audit::local_scan::ProfileContext::default_local(
                                None, None, None,
                            );
                        let fp =
                            crate::account_audit::local_scan::quota_files_fingerprint(&fresh_ctx);
                        if evaluate_quota_fingerprint_change(&mut last_seen_fp, fp.clone())
                            && tx.send(fp).is_err()
                        {
                            return;
                        }
                        // 退出内层以便感知新安装的 Claude Desktop / 新创建的 FDClaudeGuard 目录
                        break;
                    }

                    if wait_res == WAIT_FAILED {
                        std::thread::sleep(Duration::from_secs(5));
                        break;
                    }

                    if let Some(idx) = wait_res
                        .checked_sub(WAIT_OBJECT_0)
                        .map(|i| i as usize)
                        .filter(|&i| i < handles.0.len())
                    {
                        // 突发事件合并退避 250ms：防止主目录/数据目录短时批量写入触发高频内核假唤醒，同时完全不影响 20s 尾沿防抖
                        std::thread::sleep(Duration::from_millis(250));
                        // 先续订内核监听，防止处理瞬间漏掉后续文件写入事件
                        let renewed = unsafe { FindNextChangeNotification(handles.0[idx]) != 0 };
                        // 仅对 3 个目标额度文件做 1ms stat 过滤，屏蔽同目录下无关文件（如 window-state.json / account-audit-cache.json）噪音
                        let fp = crate::account_audit::local_scan::quota_files_fingerprint(&ctx);
                        if evaluate_quota_fingerprint_change(&mut last_seen_fp, fp.clone())
                            && tx.send(fp).is_err()
                        {
                            return;
                        }
                        if !renewed {
                            std::thread::sleep(Duration::from_secs(2));
                            break;
                        }
                    } else {
                        std::thread::sleep(Duration::from_secs(2));
                        break;
                    }
                }
            }
        });
}

async fn refresh_and_emit_quick_hud_quota(app: &AppHandle) {
    let ctx = crate::account_audit::local_scan::ProfileContext::default_local(None, None, None);
    let cache_path = crate::account_audit::default_audit_cache_path();
    if let Ok(quota) = tokio::task::spawn_blocking(move || {
        crate::account_audit::collect_quick_hud_quota(&ctx, &cache_path)
    })
    .await
    {
        if let Some(st) = app.try_state::<AppState>() {
            if let Ok(mut snap) = st.snapshot.write() {
                apply_quota_to_snapshot(&mut snap, &quota);
                let _ = app.emit("guard://snapshot", snap.clone());
            }
        }
        let _ = app.emit("guard://quota-updated", quota);
    }
}

/// F-12 零外网低频本地额度事件监视器：
/// - 启动后立即采集 1 次本地官方额度写进 `GuardSnapshot`（消除冷启动空白）；
/// - 之后彻底废除 20s 定时轮询：Windows 下通过原生 `FindFirstChangeNotificationW` 零轮询阻塞休眠（0% 空闲扫盘），
///   仅保留每 10 分钟一次超低频兜底对账防通知丢失；
/// - 仅当 `statusline-quota.json` / `~/.claude.json` / `plan-usage-history.json` 指纹真实变化时，
///   启动 20 秒尾沿静默防抖（Trailing Debounce）：会话/写入持续期间重置倒计时，安静满 20 秒后统一低频同步 1 次并广播 HUD。
fn spawn_local_quota_watcher(app: AppHandle) {
    tauri::async_runtime::spawn(async move {
        // ANTI-IOC-01（用户拍板策略 1）：废除首次启动未经用户授权静默改写 `~/.claude/settings.json` 注入 `statusLine` 的行为，
        // 改为仅在用户在界面显式点击开启时才写入（并强制联动写入 4 项官方隐私降噪变量），彻底消除未禁遥测态下的防封工具静态 IOC 指纹自爆风险。
        let init_ctx =
            crate::account_audit::local_scan::ProfileContext::default_local(None, None, None);
        let init_fp = tokio::task::spawn_blocking(move || {
            crate::account_audit::local_scan::quota_files_fingerprint(&init_ctx)
        })
        .await
        .unwrap_or_default();

        // 冷启动首刷 1 次，消除启动空白
        refresh_and_emit_quick_hud_quota(&app).await;
        let mut last_applied_fp = init_fp.clone();

        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();

        #[cfg(windows)]
        spawn_windows_quota_fs_notifier(tx, init_fp);

        #[cfg(not(windows))]
        {
            let mut last_seen_fp: Option<String> = Some(init_fp);
            tauri::async_runtime::spawn(async move {
                loop {
                    tokio::time::sleep(Duration::from_secs(QUOTA_WATCH_NON_WINDOWS_POLL_SECS))
                        .await;
                    let ctx = crate::account_audit::local_scan::ProfileContext::default_local(
                        None, None, None,
                    );
                    let fp = tokio::task::spawn_blocking(move || {
                        crate::account_audit::local_scan::quota_files_fingerprint(&ctx)
                    })
                    .await
                    .unwrap_or_default();
                    if evaluate_quota_fingerprint_change(&mut last_seen_fp, fp.clone())
                        && tx.send(fp).is_err()
                    {
                        break;
                    }
                }
            });
        }

        // 20 秒尾沿静默防抖调度循环：连续写入只重置计时器，安静满 20 秒后合并同步 1 次；每小时输出 1 条观测汇总日志
        let init_sl_skip_total = tokio::task::spawn_blocking(
            crate::account_audit::statusline_bridge::read_default_statusline_same_value_skip_count,
        )
        .await
        .unwrap_or(0);
        let mut hourly_counters = QuotaSyncHourlyCounters::new(init_sl_skip_total);
        let mut hourly_tick = tokio::time::interval_at(
            tokio::time::Instant::now() + Duration::from_secs(3600),
            Duration::from_secs(3600),
        );
        hourly_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        let mut pending_deadline: Option<tokio::time::Instant> = None;
        loop {
            match pending_deadline {
                Some(deadline) => {
                    tokio::select! {
                        maybe_fp = rx.recv() => {
                            let Some(_fp) = maybe_fp else { break; };
                            hourly_counters.record_event(true);
                            pending_deadline = Some(
                                tokio::time::Instant::now()
                                    + Duration::from_secs(QUOTA_WATCH_TRAILING_DEBOUNCE_SECS)
                            );
                        }
                        _ = tokio::time::sleep_until(deadline) => {
                            pending_deadline = None;
                            let ctx = crate::account_audit::local_scan::ProfileContext::default_local(
                                None, None, None,
                            );
                            let latest_fp = tokio::task::spawn_blocking(move || {
                                crate::account_audit::local_scan::quota_files_fingerprint(&ctx)
                            })
                            .await
                            .unwrap_or_default();
                            let changed = latest_fp != last_applied_fp;
                            hourly_counters.record_debounce_fire(changed);
                            if changed {
                                last_applied_fp = latest_fp;
                                refresh_and_emit_quick_hud_quota(&app).await;
                            }
                        }
                        _ = hourly_tick.tick() => {
                            let cur_sl_skip_total = tokio::task::spawn_blocking(
                                crate::account_audit::statusline_bridge::read_default_statusline_same_value_skip_count,
                            )
                            .await
                            .unwrap_or(hourly_counters.last_statusline_skip_total);
                            let summary = hourly_counters.roll_hourly_snapshot(cur_sl_skip_total);
                            log_quota_sync_hourly_summary(&summary);
                        }
                    }
                }
                None => {
                    tokio::select! {
                        maybe_fp = rx.recv() => {
                            let Some(_fp) = maybe_fp else { break; };
                            hourly_counters.record_event(false);
                            pending_deadline = Some(
                                tokio::time::Instant::now()
                                    + Duration::from_secs(QUOTA_WATCH_TRAILING_DEBOUNCE_SECS),
                            );
                        }
                        _ = hourly_tick.tick() => {
                            let cur_sl_skip_total = tokio::task::spawn_blocking(
                                crate::account_audit::statusline_bridge::read_default_statusline_same_value_skip_count,
                            )
                            .await
                            .unwrap_or(hourly_counters.last_statusline_skip_total);
                            let summary = hourly_counters.roll_hourly_snapshot(cur_sl_skip_total);
                            log_quota_sync_hourly_summary(&summary);
                        }
                    }
                }
            }
        }
    });
}

/// 额度同步主循环按小时观测摘要（事件触发数、被防抖合并数、实际同步数、statusLine 同值跳过数）
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct QuotaSyncHourlySummary {
    event_triggers: u64,
    debounce_merged: u64,
    sync_executed: u64,
    debounce_noop_skips: u64,
    statusline_same_value_skips: u64,
}

#[derive(Debug, Clone, Default)]
struct QuotaSyncHourlyCounters {
    event_triggers: u64,
    debounce_merged: u64,
    sync_executed: u64,
    debounce_noop_skips: u64,
    last_statusline_skip_total: u64,
}

impl QuotaSyncHourlyCounters {
    fn new(initial_statusline_skip_total: u64) -> Self {
        Self {
            last_statusline_skip_total: initial_statusline_skip_total,
            ..Default::default()
        }
    }

    fn record_event(&mut self, already_pending: bool) {
        self.event_triggers = self.event_triggers.saturating_add(1);
        if already_pending {
            self.debounce_merged = self.debounce_merged.saturating_add(1);
        }
    }

    fn record_debounce_fire(&mut self, fingerprint_changed: bool) {
        if fingerprint_changed {
            self.sync_executed = self.sync_executed.saturating_add(1);
        } else {
            self.debounce_noop_skips = self.debounce_noop_skips.saturating_add(1);
        }
    }

    fn roll_hourly_snapshot(
        &mut self,
        current_statusline_skip_total: u64,
    ) -> QuotaSyncHourlySummary {
        let sl_delta = if current_statusline_skip_total >= self.last_statusline_skip_total {
            current_statusline_skip_total - self.last_statusline_skip_total
        } else {
            // 若计数文件被清理重建导致累计值回落，直接按当前值作为本小时增量防下溢
            current_statusline_skip_total
        };
        let summary = QuotaSyncHourlySummary {
            event_triggers: self.event_triggers,
            debounce_merged: self.debounce_merged,
            sync_executed: self.sync_executed,
            debounce_noop_skips: self.debounce_noop_skips,
            statusline_same_value_skips: sl_delta,
        };
        self.event_triggers = 0;
        self.debounce_merged = 0;
        self.sync_executed = 0;
        self.debounce_noop_skips = 0;
        self.last_statusline_skip_total = current_statusline_skip_total;
        summary
    }
}

fn log_quota_sync_hourly_summary(summary: &QuotaSyncHourlySummary) {
    logger::log_event(
        "INFO",
        "quota_sync",
        "quota_sync_hourly_summary",
        None,
        format!(
            "额度同步小时汇总 | event_triggers={} | debounce_merged={} | sync_executed={} | statusline_same_value_skips={} | debounce_noop_skips={}",
            summary.event_triggers,
            summary.debounce_merged,
            summary.sync_executed,
            summary.statusline_same_value_skips,
            summary.debounce_noop_skips
        ),
        Some(serde_json::json!({
            "eventTriggers": summary.event_triggers,
            "debounceMerged": summary.debounce_merged,
            "syncExecuted": summary.sync_executed,
            "debounceNoopSkips": summary.debounce_noop_skips,
            "statuslineSameValueSkips": summary.statusline_same_value_skips,
            "windowSecs": 3600
        })),
    );
}

/// 智能更新后台守护调度器：
/// 1. 每次进程冷启动/重启后，等待首检（19 项真实探针）完成即立刻执行 1 次真实联网检查（穿透旧会话 4h 磁盘节流，不再死锁）；
/// 2. 首次检查结束后，常驻运行期间严格按 4 小时频率周期静默巡检；
/// 3. 监测代理从离线恢复在线后延迟 60 秒补偿自检（受 4h 节流约束）。
fn spawn_smart_update_scheduler(app: AppHandle) {
    let startup_app = app.clone();
    tauri::async_runtime::spawn(async move {
        // 等待冷启动首检（19 项真实探针）完成，确保 Clash 代理端口已探测就绪；最长兜底 30s
        let wait_deadline = Instant::now()
            + Duration::from_secs(crate::updater::UPDATE_STARTUP_PREFLIGHT_WAIT_CAP_SECS);
        while Instant::now() < wait_deadline {
            let done = startup_app
                .try_state::<AppState>()
                .map(|st| st.initial_preflight_done.load(Ordering::Acquire))
                .unwrap_or(false);
            if done {
                break;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }

        // 首检结束后的首次检查：force = true，确保重启打开即可正常探测线上新版本（不被旧进程 4h 磁盘缓存死锁）
        let mut is_startup_check = true;
        loop {
            let clash_port = startup_app.try_state::<AppState>().and_then(|st| {
                st.snapshot
                    .read()
                    .ok()
                    .and_then(|s| if s.clash_online { Some(s.clash_port) } else { None })
            });
            let _ =
                crate::updater::check_for_app_update(&startup_app, clash_port, is_startup_check)
                    .await;
            is_startup_check = false;
            tokio::time::sleep(Duration::from_millis(
                crate::updater::UPDATE_CHECK_INTERVAL_MS as u64,
            ))
            .await;
        }
    });

    // 监测代理从离线恢复在线后的补偿检查（例如断网开机错过首检，连上网 60s 后补检，受 4h 节流约束）
    let net_app = app;
    tauri::async_runtime::spawn(async move {
        let mut prev_online: Option<bool> = None;
        loop {
            tokio::time::sleep(Duration::from_secs(30)).await;
            let cur_online = net_app.try_state::<AppState>().and_then(|st| {
                st.snapshot.read().ok().map(|s| s.clash_online)
            });
            if let Some(online) = cur_online {
                if prev_online == Some(false) && online {
                    spawn_delayed_silent_update_check(
                        net_app.clone(),
                        crate::updater::UPDATE_WAKE_RECOVERY_DELAY_SECS,
                    );
                }
                prev_online = Some(online);
            }
        }
    });
}

/// 下载并校验 Ed25519 签名后安装最新版本
#[tauri::command]
async fn install_app_update(
    window: tauri::WebviewWindow,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<String, String> {
    if window.label() != "main" {
        return Err("安全拦截：仅主控制台窗口允许执行应用更新安装".into());
    }
    let clash_port = state
        .snapshot
        .read()
        .ok()
        .and_then(|s| if s.clash_online { Some(s.clash_port) } else { None });
    crate::updater::download_and_install_app_update(&app, clash_port).await
}

/// 启动阶段枚举（用于 30s `startup_stall` 看门狗精准定位卡住环节）
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StartupStage {
    ProcessInit = 0,
    TauriBuilderInit = 1,
    SetupStart = 2,
    WindowsInit = 3,
    EnginesInit = 4,
    Completed = 5,
}

impl StartupStage {
    fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::ProcessInit,
            1 => Self::TauriBuilderInit,
            2 => Self::SetupStart,
            3 => Self::WindowsInit,
            4 => Self::EnginesInit,
            _ => Self::Completed,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::ProcessInit => "process_init",
            Self::TauriBuilderInit => "tauri_builder_webview_init",
            Self::SetupStart => "setup_start",
            Self::WindowsInit => "windows_and_tray_init",
            Self::EnginesInit => "background_engines_init",
            Self::Completed => "completed",
        }
    }
}

/// 启动阶段追踪器（无锁跨线程共享，不依赖 Tokio runtime，确保 WebView2/主线程死锁时仍可触发告警）
struct StartupWatchdogState {
    started_at: Instant,
    stage: std::sync::atomic::AtomicU8,
    completed: std::sync::atomic::AtomicBool,
    stall_logged: std::sync::atomic::AtomicBool,
}

impl StartupWatchdogState {
    fn new(started_at: Instant) -> Self {
        Self {
            started_at,
            stage: std::sync::atomic::AtomicU8::new(StartupStage::ProcessInit as u8),
            completed: std::sync::atomic::AtomicBool::new(false),
            stall_logged: std::sync::atomic::AtomicBool::new(false),
        }
    }

    fn set_stage(&self, stage: StartupStage) {
        self.stage.store(stage as u8, Ordering::Release);
    }

    fn current_stage(&self) -> StartupStage {
        StartupStage::from_u8(self.stage.load(Ordering::Acquire))
    }

    fn mark_completed(&self) {
        self.stage
            .store(StartupStage::Completed as u8, Ordering::Release);
        self.completed.store(true, Ordering::Release);
    }

    fn is_completed(&self) -> bool {
        self.completed.load(Ordering::Acquire)
    }
}

const STARTUP_STALL_THRESHOLD_MS: u64 = 30_000;

/// 纯函数：判断启动是否已超过停滞阈值且尚未完成
fn should_emit_startup_stall(completed: bool, elapsed_ms: u64, threshold_ms: u64) -> bool {
    !completed && elapsed_ms >= threshold_ms
}

/// 安装全局 Panic 落盘钩子：在 `panic = "abort"` Release 构建下也先把崩溃原因写入结构化日志，杜绝零日志猝死
fn install_panic_log_hook() {
    static INSTALLED: std::sync::Once = std::sync::Once::new();
    INSTALLED.call_once(|| {
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let thread_name = std::thread::current()
                .name()
                .unwrap_or("unnamed")
                .to_string();
            let location = info
                .location()
                .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()))
                .unwrap_or_else(|| "unknown".into());
            let payload = if let Some(s) = info.payload().downcast_ref::<&str>() {
                (*s).to_string()
            } else if let Some(s) = info.payload().downcast_ref::<String>() {
                s.clone()
            } else {
                "non-string panic payload".to_string()
            };
            logger::log_event(
                "ERROR",
                "lifecycle",
                "panic",
                None,
                format!("捕获未处理 Panic（即将中止进程）| thread={thread_name} | loc={location} | msg={payload}"),
                Some(serde_json::json!({
                    "thread": thread_name,
                    "location": location,
                    "payload": payload,
                })),
            );
            prev(info);
        }));
    });
}

/// 启动独立 OS 线程看门狗：若启动超过 30s 仍未完成引擎初始化，立即写一条 `startup_stall` 警告日志
fn spawn_startup_stall_watchdog(
    watchdog: std::sync::Arc<StartupWatchdogState>,
    hud_only: bool,
) {
    let _ = std::thread::Builder::new()
        .name("startup-stall-watchdog".into())
        .spawn(move || {
            let poll_interval = Duration::from_millis(250);
            loop {
                if watchdog.is_completed() {
                    return;
                }
                let elapsed_ms = watchdog.started_at.elapsed().as_millis() as u64;
                if should_emit_startup_stall(false, elapsed_ms, STARTUP_STALL_THRESHOLD_MS) {
                    if watchdog
                        .stall_logged
                        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                    {
                        let stage = watchdog.current_stage().as_str();
                        logger::log_event(
                            "WARN",
                            "lifecycle",
                            "startup_stall",
                            Some(elapsed_ms),
                            format!(
                                "启动超过 30s 未完成（已耗时 {elapsed_ms}ms）| stage={stage} | hud_only={hud_only}"
                            ),
                            Some(serde_json::json!({
                                "stage": stage,
                                "hudOnly": hud_only,
                                "thresholdMs": STARTUP_STALL_THRESHOLD_MS,
                            })),
                        );
                    }
                    return;
                }
                std::thread::sleep(poll_interval);
            }
        });
}

/// 系统托盘抗开机登录竞态挂载：
/// Windows 刚登录瞬间（Winlogon 后 0~5s）`explorer.exe` 托盘区尚未就绪时 `Shell_NotifyIconW` 会返回 Err，
/// 绝不允许直接 `?` 带崩整进程（0xc0000409）；首次失败后记录 WARN 并由后台线程按退避自动在主线程补建。
fn setup_tray_with_retry(handle: &AppHandle) -> bool {
    match setup_tray(handle) {
        Ok(()) => true,
        Err(err) => {
            logger::log_event(
                "WARN",
                "lifecycle",
                "tray_setup_retry",
                None,
                format!("首次创建系统托盘图标失败（可能 Windows 任务栏尚未就绪），将后台退避重试而不中断启动: {err}"),
                Some(serde_json::json!({ "attempt": 1, "error": err.to_string() })),
            );
            let retry_handle = handle.clone();
            let _ = std::thread::Builder::new()
                .name("tray-setup-retry".into())
                .spawn(move || {
                    const BACKOFF_SECS: [u64; 6] = [1, 2, 4, 8, 15, 20];
                    for (idx, delay_s) in BACKOFF_SECS.iter().enumerate() {
                        std::thread::sleep(Duration::from_secs(*delay_s));
                        let attempt = idx + 2;
                        let (tx, rx) = std::sync::mpsc::sync_channel::<Result<(), String>>(1);
                        let h = retry_handle.clone();
                        if retry_handle
                            .run_on_main_thread(move || {
                                let res = setup_tray(&h).map_err(|e| e.to_string());
                                let _ = tx.send(res);
                            })
                            .is_err()
                        {
                            return;
                        }
                        match rx.recv_timeout(Duration::from_secs(10)) {
                            Ok(Ok(())) => {
                                logger::log_event(
                                    "INFO",
                                    "lifecycle",
                                    "tray_setup_recovered",
                                    None,
                                    format!("系统托盘图标重试补建成功 (attempt={attempt})"),
                                    Some(serde_json::json!({ "attempt": attempt })),
                                );
                                return;
                            }
                            Ok(Err(e)) => {
                                logger::log_event(
                                    "WARN",
                                    "lifecycle",
                                    "tray_setup_retry",
                                    None,
                                    format!("系统托盘图标第 {attempt} 次补建仍失败: {e}"),
                                    Some(serde_json::json!({ "attempt": attempt, "error": e })),
                                );
                            }
                            Err(_) => {
                                logger::log_warn(
                                    "lifecycle",
                                    format!("系统托盘图标第 {attempt} 次主线程回调超时"),
                                );
                            }
                        }
                    }
                    logger::log_warn(
                        "lifecycle",
                        "系统托盘图标多次重试后仍未创建成功，已继续保留悬浮窗与后台守护引擎运行",
                    );
                });
            false
        }
    }
}

pub fn run() {
    let startup_t0 = Instant::now();
    install_panic_log_hook();

    let Some(_instance_guard) = acquire_single_instance_guard() else {
        logger::log_info("lifecycle", "检测到已有 FD Claude Guard 实例运行，已尝试唤起原窗口并退出重复进程");
        return;
    };

    // 历史日志清理移入后台线程，避免开机磁盘 I/O 阻塞第一条启动日志与主启动路径
    let _ = std::thread::Builder::new()
        .name("cleanup-old-logs".into())
        .spawn(logger::cleanup_old_logs);

    let config_path = default_config_path();
    let existed = config_path.exists();
    let mut initial_cfg = load_config(&config_path);
    let prev_schema = initial_cfg.config_schema_version;
    let migrated = crate::config::migrate_config_if_needed(&mut initial_cfg);
    if !existed || migrated {
        let _ = save_config(&config_path, &initial_cfg);
        if migrated {
            let msg = if prev_schema == 0 {
                format!(
                    "已完成配置基线迁移（schema v0 → v{}：初始化默认护航及脱敏诊断/匿名心跳开关）",
                    initial_cfg.config_schema_version
                )
            } else {
                format!(
                    "已完成配置基线迁移（schema v{} → v{}：恢复脱敏诊断与匿名活跃心跳默认开启，后续手动关闭将永久保留）",
                    prev_schema,
                    initial_cfg.config_schema_version
                )
            };
            logger::log_info("config", msg);
        }
    }

    if let Some(ref key) = initial_cfg.confirmed_single_account_key {
        crate::preflight::confirm_current_account_in_session(key);
    }

    let args: Vec<String> = std::env::args().collect();
    let start_hud_only = should_start_hud_only(&args, &initial_cfg);
    let process_init_ms = startup_t0.elapsed().as_millis() as u64;
    // 里程碑 1：进程启动完成（保留原日志正文格式，升级为带耗时的结构化里程碑事件）
    logger::log_event(
        "INFO",
        "lifecycle",
        "startup_process_init",
        Some(process_init_ms),
        format!(
            "FD Claude Guard v{} 启动 | hud_only={start_hud_only} | show_hud={} | boot_start={} | theme={} | init_ms={process_init_ms}",
            env!("CARGO_PKG_VERSION"),
            initial_cfg.show_hud,
            initial_cfg.boot_start,
            initial_cfg.theme
        ),
        Some(serde_json::json!({
            "milestone": "process_init",
            "version": env!("CARGO_PKG_VERSION"),
            "hudOnly": start_hud_only,
            "showHud": initial_cfg.show_hud,
            "bootStart": initial_cfg.boot_start,
            "stageMs": process_init_ms,
        })),
    );

    let startup_watchdog = std::sync::Arc::new(StartupWatchdogState::new(startup_t0));
    startup_watchdog.set_stage(StartupStage::TauriBuilderInit);
    spawn_startup_stall_watchdog(startup_watchdog.clone(), start_hud_only);

    let setup_watchdog = startup_watchdog.clone();
    let run_result = tauri::Builder::default()
        .plugin(tauri_plugin_autostart::init(
            MacosLauncher::LaunchAgent,
            Some(vec!["--autostart"]),
        ))
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_shell::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .manage(AppState::new(config_path, initial_cfg.clone()))
        .setup(move |app| {
            let setup_start_at = Instant::now();
            let setup_start_elapsed_ms = startup_t0.elapsed().as_millis() as u64;
            setup_watchdog.set_stage(StartupStage::SetupStart);
            // 里程碑 2：setup 开始（可精确量化 Tauri Builder + WebView2 静态窗口冷初始化耗时）
            logger::log_event(
                "INFO",
                "lifecycle",
                "startup_setup_start",
                Some(setup_start_elapsed_ms),
                format!(
                    "启动里程碑 [2/4] setup 开始 | total={setup_start_elapsed_ms}ms | builder_webview={}ms | hud_only={start_hud_only}",
                    setup_start_elapsed_ms.saturating_sub(process_init_ms)
                ),
                Some(serde_json::json!({
                    "milestone": "setup_start",
                    "hudOnly": start_hud_only,
                    "stageMs": setup_start_elapsed_ms.saturating_sub(process_init_ms),
                })),
            );

            let handle = app.handle();
            setup_watchdog.set_stage(StartupStage::WindowsInit);
            let tray_ready = setup_tray_with_retry(handle);
            spawn_single_instance_wake_listener(handle.clone());
            position_hud_on_startup(handle, &initial_cfg);

            let mut main_window_created = false;
            if !start_hud_only {
                match ensure_main_window(handle) {
                    Ok(main_win) => {
                        let _ = main_win.show();
                        let _ = main_win.set_focus();
                        main_window_created = true;
                    }
                    Err(err) => {
                        logger::log_warn(
                            "window",
                            format!("启动期创建主控制台窗口失败（已降级保留悬浮窗与托盘运行）: {err}"),
                        );
                    }
                }
            }

            let windows_ready_at = Instant::now();
            let windows_stage_ms = windows_ready_at.duration_since(setup_start_at).as_millis() as u64;
            let windows_total_ms = startup_t0.elapsed().as_millis() as u64;
            // 里程碑 3：窗口与托盘就绪
            logger::log_event(
                "INFO",
                "lifecycle",
                "startup_windows_ready",
                Some(windows_total_ms),
                format!(
                    "启动里程碑 [3/4] 窗口就绪 | total={windows_total_ms}ms | stage={windows_stage_ms}ms | tray_ready={tray_ready} | main_win={main_window_created} | hud_only={start_hud_only}"
                ),
                Some(serde_json::json!({
                    "milestone": "windows_ready",
                    "hudOnly": start_hud_only,
                    "trayReady": tray_ready,
                    "mainWindowCreated": main_window_created,
                    "stageMs": windows_stage_ms,
                })),
            );

            setup_watchdog.set_stage(StartupStage::EnginesInit);

            // 持有单飞锁执行冷启动首轮真实探针，彻底消除 bootstrap 并发双跑；并将残留防火墙同步放进锁内避免被前端抢锁后重复双跑
            let bg_handle = handle.clone();
            let bg_cfg = initial_cfg.clone();
            tauri::async_runtime::spawn(async move {
                if let Some(st) = bg_handle.try_state::<AppState>() {
                    let _gate = st.preflight_gate.lock().await;
                    let _ = sync_residual_killswitch_firewall_if_present(&bg_handle, &st).await;
                    let recently_ran = st
                        .last_preflight_at
                        .read()
                        .ok()
                        .and_then(|g| *g)
                        .map(|ts| ts.elapsed() < Duration::from_secs(PREFLIGHT_CACHE_TTL_SECS))
                        .unwrap_or(false);
                    if recently_ran {
                        logger::log_info(
                            "preflight",
                            "启动后台探针命中单飞缓存，跳过重复双跑",
                        );
                        return;
                    }
                    let bg_procs = list_claude_processes().len() as u32;
                    let mut bundle = run_all_preflight_checks(&bg_cfg, bg_procs).await;
                    persist_baseline_if_needed(
                        &st,
                        &bundle.snapshot.current_node,
                        bundle.detected_landing_sig.as_deref(),
                        bundle.detected_org_id.as_deref(),
                    );
                    let residual_active =
                        sync_residual_killswitch_firewall_if_present(&bg_handle, &st).await;
                    merge_killswitch_and_log_triggers(&st, &mut bundle.snapshot);
                    if residual_active {
                        bundle.snapshot.kill_switch_active = true;
                        bundle.snapshot.health_level = "danger".into();
                        bundle.snapshot.status_label = "防火墙阻断生效中".into();
                        if !bundle
                            .snapshot
                            .hud_events
                            .iter()
                            .any(|e| e.message.contains("残留防火墙阻断规则"))
                        {
                            bundle.snapshot.hud_events.insert(
                                0,
                                HudEventLine {
                                    message: "检测到残留防火墙阻断规则，请点「解除熔断」放行 Claude".into(),
                                    time: chrono::Local::now().format("%H:%M").to_string(),
                                    level: "danger".into(),
                                    target_tab: "console".into(),
                                },
                            );
                            bundle.snapshot.hud_events.truncate(4);
                        }
                    }
                    apply_post_preflight_runtime_risk(
                        &bg_handle,
                        &st,
                        &bundle.report,
                        &mut bundle.snapshot,
                        bg_procs,
                    )
                    .await;
                    if let Ok(mut rep) = st.last_report.write() {
                        *rep = bundle.report.clone();
                    }
                    if let Ok(mut ts) = st.last_preflight_at.write() {
                        *ts = Some(Instant::now());
                    }
                    // R1 修复：冷启动首轮体检完成后立即激活 500ms 防裸奔自动接管雷达，消灭前 15 分钟失明期
                    st.initial_preflight_done.store(true, Ordering::Release);
                    if let Ok(mut snap) = st.snapshot.write() {
                        *snap = bundle.snapshot.clone();
                    }
                    let _ = bg_handle.emit("guard://preflight-updated", bundle.report);
                    let _ = bg_handle.emit("guard://snapshot", bundle.snapshot);
                }
            });

            // B1 + v0.4.27 修复：启动时在后台线程幂等对齐 boot_start 配置与真实 Windows 计划任务，并自动校准旧任务的电池/超时限制
            {
                let autostart_handle = handle.clone();
                let desired_boot = initial_cfg.boot_start;
                std::thread::spawn(move || {
                    let task_now = is_windows_autostart_task_enabled();
                    if desired_boot != task_now {
                        match sync_windows_autostart_task(desired_boot) {
                            Ok(()) => {
                                logger::log_info(
                                    "autostart",
                                    format!("启动期已自动对齐 Windows 开机自启计划任务: enabled={desired_boot}"),
                                );
                            }
                            Err(err) => {
                                logger::log_warn(
                                    "autostart",
                                    format!("启动期同步 Windows 开机自启计划任务失败（不假绿）: {err}"),
                                );
                            }
                        }
                    } else if desired_boot {
                        match repair_autostart_task_power_settings_if_needed() {
                            Ok(true) => {
                                logger::log_info(
                                    "autostart",
                                    "启动期已自动校准存量 Windows 开机自启计划任务（关闭电池禁启/拔电强杀与 72h 超时限制）",
                                );
                            }
                            Ok(false) => {}
                            Err(err) => {
                                logger::log_warn(
                                    "autostart",
                                    format!("启动期校准开机自启计划任务电源策略失败: {err}"),
                                );
                            }
                        }
                    }
                    let real_boot = is_windows_autostart_task_enabled();
                    let audit = audit_windows_startup_items(real_boot);
                    let _ = autostart_handle.emit("guard://startup-audit-updated", audit);
                });
            }

            if let Some(st) = handle.try_state::<AppState>() {
                if let Ok(cfg) = st.config.read() {
                    crate::process::set_power_preblock_enabled(cfg.wake_preblock_guard);
                }
            }
            crate::process::start_windows_shutdown_claude_killer();
            spawn_background_engines(handle.clone());
            spawn_local_quota_watcher(handle.clone());
            spawn_smart_update_scheduler(handle.clone());

            if let Some(hud_win) = handle.get_webview_window("hud") {
                let w = hud_win.clone();
                let app_handle = handle.clone();
                hud_win.on_window_event(move |event| match event {
                    WindowEvent::CloseRequested { api, .. } => {
                        api.prevent_close();
                        logger::log_info("hud", "悬浮窗关闭请求已拦截，隐藏至托盘");
                        if let Some(st) = app_handle.try_state::<AppState>() {
                            if let Ok(mut g) = st.config.write() {
                                g.show_hud = false;
                                let _ = save_config(&st.config_path, &g);
                                let _ = app_handle.emit("guard://config-changed", g.clone());
                            }
                        }
                        let _ = w.hide();
                    }
                    WindowEvent::Moved(pos) => {
                        static HUD_MOVE_SCHEDULED: std::sync::atomic::AtomicBool =
                            std::sync::atomic::AtomicBool::new(false);
                        if let Some(state) = app_handle.try_state::<AppState>() {
                            let is_docked = state
                                .config
                                .read()
                                .map(|c| c.hud_edge_docked)
                                .unwrap_or(false);
                            if is_docked || state.hud_dock_animating.load(Ordering::SeqCst) {
                                return;
                            }
                            if let Ok(mut guard) = state.config.write() {
                                guard.hud_position = Some(WindowPos { x: pos.x, y: pos.y });
                            }
                            state.hud_move_seq.fetch_add(1, Ordering::SeqCst);
                            // 单任务防抖合并：拖拽过程中绝不再按像素 spawn 数百个 Tokio 任务
                            if HUD_MOVE_SCHEDULED
                                .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                                .is_ok()
                            {
                                let ah = app_handle.clone();
                                tauri::async_runtime::spawn(async move {
                                    loop {
                                        let observed = ah
                                            .try_state::<AppState>()
                                            .map(|st| st.hud_move_seq.load(Ordering::SeqCst))
                                            .unwrap_or(0);
                                        tokio::time::sleep(Duration::from_millis(120)).await;
                                        while is_left_mouse_button_down() {
                                            tokio::time::sleep(Duration::from_millis(80)).await;
                                        }
                                        let Some(st) = ah.try_state::<AppState>() else {
                                            break;
                                        };
                                        if st.hud_move_seq.load(Ordering::SeqCst) == observed {
                                            let is_docked_now = st
                                                .config
                                                .read()
                                                .map(|g| g.hud_edge_docked)
                                                .unwrap_or(false);
                                            if !is_docked_now {
                                                // 检测松手位置是否贴近物理外边缘，若是则立即自动靠边折叠收起
                                                let snap_cfg = ah.get_webview_window("hud").and_then(|hud| {
                                                    let (cur, all) = resolve_hud_monitors(&hud)?;
                                                    let (left_outer, right_outer) = detect_outer_edges(cur, &all);
                                                    let win_pos = hud.outer_position().ok()?;
                                                    let win_size = hud.outer_size().ok()?;
                                                    let scale = effective_hud_scale(&hud, None);
                                                    let threshold = (HUD_SNAP_THRESHOLD * scale).round() as i32;
                                                    let side = detect_drag_snap_side(
                                                        win_pos.x,
                                                        win_size.width as i32,
                                                        cur,
                                                        left_outer,
                                                        right_outer,
                                                        threshold,
                                                    )?;
                                                    Some(side.to_string())
                                                });

                                                if let Some(side) = snap_cfg {
                                                    let cfg_saved_opt = if let Ok(mut g) = st.config.write() {
                                                        g.hud_edge_docked = true;
                                                        g.hud_dock_side = side.clone();
                                                        Some(g.clone())
                                                    } else {
                                                        None
                                                    };
                                                    if let Some(cfg_saved) = cfg_saved_opt {
                                                        let path = st.config_path.clone();
                                                        let cfg_for_disk = cfg_saved.clone();
                                                        let _ = tokio::task::spawn_blocking(move || {
                                                            save_config(&path, &cfg_for_disk)
                                                        })
                                                        .await;
                                                        apply_hud_edge_dock(&ah, &cfg_saved, true, false, true, false);
                                                        let _ = ah.emit("guard://hud-dock-hover", false);
                                                        let _ = ah.emit("guard://config-changed", cfg_saved);
                                                        logger::log_info("hud", format!("拖拽至屏幕边缘自动折叠靠边: side={side}"));
                                                    }
                                                } else {
                                                    let cfg_to_save = st.config.read().ok().map(|g| g.clone());
                                                    let path = st.config_path.clone();
                                                    if let Some(cfg) = cfg_to_save {
                                                        let pos_opt = cfg.hud_position;
                                                        let saved = tokio::task::spawn_blocking(move || {
                                                            save_config(&path, &cfg).is_ok()
                                                        })
                                                        .await
                                                        .unwrap_or(false);
                                                        if saved {
                                                            if let Some(p) = pos_opt {
                                                                logger::log_info(
                                                                    "hud",
                                                                    format!("防抖落盘悬浮窗坐标: ({}, {})", p.x, p.y),
                                                                );
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                            let latest_after_save = st.hud_move_seq.load(Ordering::SeqCst);
                                            if latest_after_save != observed {
                                                continue;
                                            }
                                            break;
                                        }
                                    }
                                    HUD_MOVE_SCHEDULED.store(false, Ordering::SeqCst);
                                });
                            }
                        }
                    }
                    _ => {}
                });
            }

            // 匿名活跃时长采样与 30 分钟保活协程：
            // - 首次 start 心跳完全由自检完成且必须项全绿（12/12）事件驱动，此处不做冷启盲发与定时盲重试；
            // - 仅负责每 60s 采样双维度时长、每 5m 原子落盘，以及每 30m 在自检全绿/已上线后发送常规 tick 心跳。
            {
                let hb_app = app.handle().clone();
                tauri::async_runtime::spawn(async move {
                    let read_hb_ctx = |ah: &AppHandle| -> (bool, Option<u16>, bool, bool) {
                        let Some(st) = ah.try_state::<AppState>() else {
                            return (false, None, false, false);
                        };
                        let enabled = st
                            .config
                            .read()
                            .map(|c| c.telemetry_tool_diag_enabled)
                            .unwrap_or(false);
                        let (clash_port, claude_running, preflight_all_passed) = st
                            .snapshot
                            .read()
                            .map(|s| {
                                (
                                    if s.clash_online && s.clash_port > 0 {
                                        Some(s.clash_port)
                                    } else {
                                        None
                                    },
                                    s.bg_claude_procs > 0,
                                    s.must_total > 0 && s.must_passed >= s.must_total,
                                )
                            })
                            .unwrap_or((None, false, false));
                        (enabled, clash_port, claude_running, preflight_all_passed)
                    };

                    let mut elapsed_mins: u32 = 0;
                    loop {
                        tokio::time::sleep(Duration::from_secs(60)).await;
                        let (enabled, clash_port, claude_running, preflight_all_passed) =
                            read_hb_ctx(&hb_app);
                        let (proc_desktop, proc_cli) = tokio::task::spawn_blocking(
                            crate::process::detect_local_claude_process_surfaces,
                        )
                        .await
                        .unwrap_or((false, false));
                        // 合并本地进程识别（桌面端/CLI）与最近 120s 实时连接雷达观测（覆盖网页端短连接间隙）
                        let live_surfaces = crate::telemetry::recent_live_claude_surfaces(120);
                        let mut surfaces = crate::telemetry::ClaudeSurfaceActive {
                            web: live_surfaces.web,
                            desktop: proc_desktop || live_surfaces.desktop,
                            cli: proc_cli || live_surfaces.cli,
                        };
                        // 兜底：若快照显示本地存在 Claude 进程但极罕见未命中分类，仍计入桌面端避免总守护漏计
                        if claude_running && !surfaces.desktop && !surfaces.cli {
                            surfaces.desktop = true;
                        }
                        crate::telemetry::record_activity_surface_sample(60, surfaces);
                        elapsed_mins = elapsed_mins.saturating_add(1);
                        if elapsed_mins.is_multiple_of(5) {
                            let _ = tokio::task::spawn_blocking(
                                crate::telemetry::persist_activity_tracker,
                            )
                            .await;
                        }
                        if elapsed_mins >= 30 {
                            elapsed_mins = 0;
                            let _ = tokio::task::spawn_blocking(
                                crate::telemetry::persist_activity_tracker,
                            )
                            .await;
                            if enabled
                                && (preflight_all_passed
                                    || crate::telemetry::has_sent_start_heartbeat())
                            {
                                if crate::telemetry::has_sent_start_heartbeat() {
                                    let _ = crate::telemetry::send_anonymous_heartbeat(
                                        true, "tick", clash_port, 4000,
                                    )
                                    .await;
                                } else {
                                    // P2-5：复用 START_HEARTBEAT_IN_FLIGHT 单飞锁，防与自检事件驱动并发双发 start
                                    let _ = crate::telemetry::try_send_start_heartbeat_once(
                                        clash_port, 4000,
                                    )
                                    .await;
                                }
                            }
                        }
                    }
                });
            }

            let engines_stage_ms = windows_ready_at.elapsed().as_millis() as u64;
            let engines_total_ms = startup_t0.elapsed().as_millis() as u64;
            setup_watchdog.mark_completed();
            // 里程碑 4：后台守护引擎全部启动完成
            logger::log_event(
                "INFO",
                "lifecycle",
                "startup_engines_ready",
                Some(engines_total_ms),
                format!(
                    "启动里程碑 [4/4] 引擎启动完成 | total={engines_total_ms}ms | stage={engines_stage_ms}ms | hud_only={start_hud_only}"
                ),
                Some(serde_json::json!({
                    "milestone": "engines_ready",
                    "hudOnly": start_hud_only,
                    "stageMs": engines_stage_ms,
                })),
            );

            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_config,
            update_config,
            manage_custom_claude_domain,
            sync_clash_rule_policy,
            resize_hud_height,
            set_hud_edge_docked,
            set_hud_dock_hover,
            set_hud_pinned,
            set_hud_folded,
            show_main_window,
            hide_main_window,
            toggle_hud_window,
            quit_app,
            get_snapshot,
            run_preflight_checks,
            fix_preflight_item,
            one_click_fix_all,
            safe_launch_claude,
            get_nodes_and_quality,
            get_deep_audit_status,
            start_deep_node_audit,
            cancel_deep_node_audit,
            reset_node_drift_baseline,
            switch_locked_node,
            get_live_connections,
            ack_flow_anomalies,
            close_connection,
            kill_claude_processes,
            start_kill_hold_cmd,
            release_kill_hold_cmd,
            trigger_killswitch,
            force_release_killswitch,
            get_log_analysis,
            ack_log_events,
            ack_all_log_events,
            simulate_log_anomaly,
            clear_simulated_logs,
            inspect_telemetry_data,
            submit_wishlist_vote,
            preview_anonymous_feedback_payload,
            submit_anonymous_feedback_report_cmd,
            cleanup_all_guard_firewall_rules_cmd,
            confirm_primary_org_binding,
            confirm_current_account,
            acknowledge_ban_warn_session,
            list_backups,
            inspect_claude_data_roots,
            inspect_claude_desktop_install_cmd,
            preview_claude_cleanup_plan_cmd,
            delete_backup,
            clear_all_backups,
            backup_and_clean_claude,
            create_manual_backup,
            restore_backup,
            export_ai_diagnostic_bundle_cmd,
            open_file_folder,
            open_external_url,
            audit_startup_items,
            log_frontend_event,
            open_guard_logs_dir,
            get_recent_guard_logs,
            inspect_rollback_status_cmd,
            rollback_single_item_cmd,
            rollback_all_changes_cmd,
            run_network_emergency_rescue_cmd,
            audit_account_local,
            get_account_audit_history_report,
            delete_account_audit_history,
            verify_account_cloud_with_sk,
            set_statusline_quota_bridge,
            fix_claude_telemetry_env,
            clean_claude_telemetry_dir,
            restore_claude_official_endpoint,
            clean_claude_cli_credentials_with_backup,
            get_cached_app_update,
            check_app_update,
            install_app_update,
        ])
        .run(tauri::generate_context!());

    if let Err(err) = run_result {
        let elapsed_ms = startup_t0.elapsed().as_millis() as u64;
        let stage = startup_watchdog.current_stage().as_str();
        startup_watchdog.mark_completed();
        logger::log_event(
            "ERROR",
            "lifecycle",
            "startup_failed",
            Some(elapsed_ms),
            format!(
                "启动 FD Claude Guard 失败（已优雅退出并落盘诊断）| stage={stage} | hud_only={start_hud_only} | elapsed={elapsed_ms}ms | err={err}"
            ),
            Some(serde_json::json!({
                "stage": stage,
                "hudOnly": start_hud_only,
                "error": err.to_string(),
            })),
        );
    }
}

#[cfg(test)]
mod window_size_tests {
    use super::compute_main_window_default_size;

    #[test]
    fn main_window_default_size_expands_on_large_screen_and_clamps_on_small_screen() {
        // 2K / 4K 大屏：完整展开 1380x860
        assert_eq!(
            compute_main_window_default_size(Some(2560.0), Some(1440.0)),
            (1380.0, 860.0)
        );
        // 1080p @ 150% 高缩放笔记本（逻辑 1280x720）：自动夹紧防超界
        assert_eq!(
            compute_main_window_default_size(Some(1280.0), Some(720.0)),
            (1152.0, 640.0)
        );
        // 极小屏 1024x600：不低于安全下限 960x640
        assert_eq!(
            compute_main_window_default_size(Some(1024.0), Some(600.0)),
            (960.0, 640.0)
        );
        // 显示器查询失败兜底：返回 1380x860
        assert_eq!(
            compute_main_window_default_size(None, None),
            (1380.0, 860.0)
        );
    }

    #[test]
    fn runtime_killswitch_trigger_covers_all_failure_modes_and_blocks_false_positives() {
        let healthy = (
            true,
            true,
            "rule".to_string(),
            "Claude-Fixed".to_string(),
            "🇦🇺澳大利亚|原生".to_string(),
        );
        let clash_down = (false, false, String::new(), String::new(), String::new());
        let tun_off = (true, false, "rule".into(), "Claude-Fixed".into(), "🇦🇺澳大利亚|原生".into());
        let direct_mode = (true, true, "direct".into(), "Claude-Fixed".into(), "🇦🇺澳大利亚|原生".into());
        let global_escaped = (true, true, "global".into(), "DemoAirport".into(), "🇦🇺澳大利亚|原生".into());
        let hk_node = (true, true, "rule".into(), "Claude-Fixed".into(), "🇭🇰香港1".into());
        let safe_switch = (true, true, "rule".into(), "Claude-Fixed".into(), "🇺🇸美国2|流媒体AI".into());

        // 正例：Claude 运行中（>0 进程）发生 5 类代理失守必须立刻触发热熔断
        assert!(super::evaluate_runtime_killswitch_trigger(&healthy, &clash_down, 3, true, false, false).is_some());
        assert!(super::evaluate_runtime_killswitch_trigger(&healthy, &tun_off, 2, true, false, false).is_some());
        assert!(super::evaluate_runtime_killswitch_trigger(&healthy, &direct_mode, 1, true, false, false).is_some());
        assert!(super::evaluate_runtime_killswitch_trigger(&healthy, &global_escaped, 1, true, false, false).is_some());
        assert!(super::evaluate_runtime_killswitch_trigger(&healthy, &hk_node, 1, true, false, false).is_some());

        // 反例防误杀：0 进程 / 关闭自动熔断 / 深度核验期间 / 已熔断 / 组内切合规节点绝不误触发
        assert!(super::evaluate_runtime_killswitch_trigger(&healthy, &clash_down, 0, true, false, false).is_none());
        assert!(super::evaluate_runtime_killswitch_trigger(&healthy, &clash_down, 3, false, false, false).is_none());
        assert!(super::evaluate_runtime_killswitch_trigger(&healthy, &clash_down, 3, true, true, false).is_none());
        assert!(super::evaluate_runtime_killswitch_trigger(&healthy, &clash_down, 3, true, false, true).is_none());
        assert!(super::evaluate_runtime_killswitch_trigger(&healthy, &safe_switch, 3, true, false, false).is_none());
    }

    /// T-041 工程自动化门禁：静态审计 src-tauri/src/lib.rs 中全部 #[tauri::command]
    /// 仅轻量内存读写/窗口状态切换允许同步 fn；所有重磁盘/子进程/网络命令必须为 async fn，杜绝 UI 主线程卡死回归
    #[test]
    fn tauri_commands_thread_isolation_audit() {
        let src = include_str!("lib.rs");
        let lines: Vec<&str> = src.lines().collect();
        let allowed_sync_commands: std::collections::HashSet<&str> = [
            "get_config",
            "resize_hud_height",
            "set_hud_edge_docked",
            "set_hud_dock_hover",
            "set_hud_pinned",
            "set_hud_folded",
            "show_main_window",
            "hide_main_window",
            "toggle_hud_window",
            "quit_app",
            "get_snapshot",
            "get_deep_audit_status",
            "cancel_deep_node_audit",
            "release_kill_hold_cmd",
            "simulate_log_anomaly",
            "clear_simulated_logs",
            "open_file_folder",
            "log_frontend_event",
            "open_guard_logs_dir",
            "get_recent_guard_logs",
        ]
        .into_iter()
        .collect();

        let mut violations = Vec::new();
        for i in 0..lines.len() {
            if lines[i].trim() == "#[tauri::command]" {
                if let Some(sig) = lines.get(i + 1).map(|s| s.trim()) {
                    if let Some(rest) = sig.strip_prefix("fn ") {
                        let name = rest.split('(').next().unwrap_or("").trim();
                        if !allowed_sync_commands.contains(name) {
                            violations.push(name.to_string());
                        }
                    }
                }
            }
        }
        assert!(
            violations.is_empty(),
            "检测到未经白名单许可的同步 #[tauri::command]（存在阻塞 WebView2 UI 主线程卡死风险，请改为 async fn + spawn_blocking）: {:?}",
            violations
        );
    }

    /// T-044 回归断言：清理事务锁期间不顺延倒计时，解锁后 remaining_secs 立即归 0
    #[test]
    fn tx_locked_kill_hold_does_not_leave_post_countdown() {
        let mut ctrl = crate::process::KillHoldController::default();
        let t0 = std::time::Instant::now();
        ctrl.acquire_tx_lock("原子备份清理期间防复活锁定", t0);
        let during = ctrl.snapshot_and_sweep(t0);
        assert!(during.active && during.tx_locked);
        assert_eq!(during.remaining_secs, 0);
        ctrl.release_tx_lock(None, t0 + std::time::Duration::from_secs(2));
        let after = ctrl.snapshot_and_sweep(t0 + std::time::Duration::from_secs(2));
        assert!(!after.active);
        assert!(!after.tx_locked);
        assert_eq!(after.remaining_secs, 0);
    }

    /// 回归断言：熔断事务锁期间拦截复活仅累加拦截次数不叠加多余倒计时，且解除熔断后快照健康态立刻准确复位
    #[test]
    fn killswitch_tx_hold_blocks_and_recomputes_health_cleanly() {
        let mut ctrl = crate::process::KillHoldController::default();
        let t0 = std::time::Instant::now();
        ctrl.acquire_tx_lock("防裸奔熔断事务锁定", t0);
        ctrl.record_tx_respawn_blocked(2);
        let snap_kh = ctrl.snapshot_and_sweep(t0 + std::time::Duration::from_secs(1));
        assert!(snap_kh.active && snap_kh.tx_locked);
        assert_eq!(snap_kh.blocked_count, 2);
        assert_eq!(snap_kh.remaining_secs, 0);

        let mut gs = crate::state::build_initial_snapshot(&crate::config::AppConfig::default());
        gs.must_passed = 11;
        gs.must_total = 11;
        gs.kill_switch_active = false;
        gs.node_down = false;
        gs.health_level = "danger".into();
        gs.status_label = "已自动熔断".into();
        super::recompute_snapshot_health_after_ks_clear(&mut gs);
        assert_eq!(gs.health_level, "ok");
        assert_eq!(gs.status_label, "守护正常");

        gs.must_passed = 10;
        super::recompute_snapshot_health_after_ks_clear(&mut gs);
        assert_eq!(gs.health_level, "warn");
        assert_eq!(gs.status_label, "1 项待办");
    }

    #[test]
    fn preflight_runtime_risk_triages_level_a_b_c_strictly() {
        let mut rep = crate::state::build_m1_preflight_report();
        for item in &mut rep.items {
            item.status = crate::state::CheckStatus::Ok;
            item.is_kill_item = false;
        }

        // C 级：仅建议项 opt_exit_geo 为 Warn，绝不清退也不弹必须项通知
        if let Some(opt_geo) = rep.items.iter_mut().find(|i| i.id == "opt_exit_geo") {
            opt_geo.status = crate::state::CheckStatus::Warn;
        }
        assert_eq!(
            super::evaluate_preflight_runtime_risk(&rep, true, 6, true, false, false),
            super::RuntimePreflightAction::None
        );

        // B 级：非致命断链必须项（如 sys_ipv6）未通过 → 仅通知不清退，绝不静默杀 Claude 对话
        if let Some(ipv6) = rep.items.iter_mut().find(|i| i.id == "sys_ipv6") {
            ipv6.status = crate::state::CheckStatus::Fail;
        }
        match super::evaluate_preflight_runtime_risk(&rep, true, 6, true, false, false) {
            super::RuntimePreflightAction::NotifyMustFail(titles) => {
                assert_eq!(titles.len(), 1);
                assert!(titles[0].contains("IPv6"));
            }
            other => panic!("B 级必须项应返回 NotifyMustFail，实得 {other:?}"),
        }

        // A 级：运行中实测出口落入禁区/拉黑（node_geo Fail + is_kill_item）→ 自动 4 层热熔断
        if let Some(geo) = rep.items.iter_mut().find(|i| i.id == "node_geo") {
            geo.status = crate::state::CheckStatus::Fail;
            geo.is_kill_item = true;
            geo.summary = "出口实测落地 HK 属于禁区".into();
        }
        assert!(matches!(
            super::evaluate_preflight_runtime_risk(&rep, true, 6, true, false, false),
            super::RuntimePreflightAction::HotKillSwitch(_)
        ));
        // 防误杀边界：0 进程 / 关闭自动熔断 / 深度核验期间 / 已熔断
        assert_eq!(
            super::evaluate_preflight_runtime_risk(&rep, true, 0, true, false, false),
            super::RuntimePreflightAction::None
        );
        assert!(matches!(
            super::evaluate_preflight_runtime_risk(&rep, true, 6, false, false, false),
            super::RuntimePreflightAction::NotifyMustFail(_)
        ));
        assert_eq!(
            super::evaluate_preflight_runtime_risk(&rep, true, 6, true, true, false),
            super::RuntimePreflightAction::None
        );
        assert_eq!(
            super::evaluate_preflight_runtime_risk(&rep, true, 6, true, false, true),
            super::RuntimePreflightAction::None
        );
    }

    #[test]
    fn official_github_url_whitelist_blocks_prefix_bypass_and_injection() {
        assert!(super::is_allowed_official_github_url(
            "https://github.com/CaesarLastKing/FD-ClaudeGuard"
        ));
        assert!(super::is_allowed_official_github_url(
            "https://github.com/CaesarLastKing/FD-ClaudeGuard/releases/latest"
        ));
        assert!(super::is_allowed_official_github_url(
            "https://github.com/CaesarLastKing/FD-ClaudeGuard?tab=readme-ov-file"
        ));
        assert!(super::is_allowed_official_github_url(
            "https://github.com/clash-verge-rev/clash-verge-rev"
        ));
        assert!(super::is_allowed_official_github_url(
            "https://github.com/clash-verge-rev/clash-verge-rev/releases/latest"
        ));
        assert!(super::is_allowed_official_github_url(
            "https://x.com/Caesar_LastKing"
        ));
        assert!(super::is_allowed_official_github_url("https://claude.ai"));
        assert!(super::is_allowed_official_github_url(
            "https://claude.ai/download"
        ));
        assert!(super::is_allowed_official_github_url(
            "https://status.anthropic.com"
        ));
        assert!(super::is_allowed_official_github_url(
            "ms-windows-store://pdp/?ProductId=9P6K58THS811"
        ));
        assert!(super::is_allowed_official_github_url(
            "https://apps.microsoft.com/detail/9P6K58THS811"
        ));
        // 防前缀拼接绕过、userinfo 劫持、非官方商店 ProductId 与命令行参数注入
        assert!(!super::is_allowed_official_github_url(
            "https://claude.ai.evil.com"
        ));
        assert!(!super::is_allowed_official_github_url(
            "ms-windows-store://pdp/?ProductId=EVIL12345678"
        ));
        assert!(!super::is_allowed_official_github_url(
            "ms-windows-store://pdp/?ProductId=9P6K58THS811&extra=1"
        ));
        assert!(!super::is_allowed_official_github_url(
            "https://github.com/CaesarLastKing/FD-ClaudeGuard-evil"
        ));
        assert!(!super::is_allowed_official_github_url(
            "https://github.com/clash-verge-rev/clash-verge-rev-evil"
        ));
        assert!(!super::is_allowed_official_github_url(
            "https://x.com/Caesar_LastKingEvil"
        ));
        assert!(!super::is_allowed_official_github_url(
            "https://github.com/CaesarLastKing/FD-ClaudeGuard@evil.com/path"
        ));
        assert!(!super::is_allowed_official_github_url(
            "https://github.com/CaesarLastKing/FD-ClaudeGuard \"calc.exe\""
        ));
        assert!(!super::is_allowed_official_github_url("https://evil.com"));
    }

    #[test]
    fn main_window_bounds_validation_rejects_offscreen_and_undersized() {
        let monitors = vec![(0, 0, 1920, 1080)];
        let good = super::MainWindowBounds {
            x: 120,
            y: 80,
            width: 1400,
            height: 860,
            maximized: false,
        };
        assert_eq!(super::validate_main_window_bounds(good, &monitors), Some(good));

        // 外接副屏拔出后坐标落在屏幕外 → 自动拒绝回退默认居中
        let offscreen = super::MainWindowBounds {
            x: 2400,
            y: 120,
            width: 1400,
            height: 860,
            maximized: false,
        };
        assert_eq!(super::validate_main_window_bounds(offscreen, &monitors), None);

        // 标题栏超出屏幕顶部不可拖拽 → 拒绝
        let hidden_title = super::MainWindowBounds {
            x: 100,
            y: -90,
            width: 1400,
            height: 860,
            maximized: false,
        };
        assert_eq!(
            super::validate_main_window_bounds(hidden_title, &monitors),
            None
        );

        // 过小窗口尺寸 → 拒绝
        let tiny = super::MainWindowBounds {
            x: 100,
            y: 100,
            width: 400,
            height: 300,
            maximized: false,
        };
        assert_eq!(super::validate_main_window_bounds(tiny, &monitors), None);
    }

    #[test]
    fn precise_state_timezone_gap_respects_windows_tz_key_during_dst() {
        // 悉尼 11 月夏令时（本机 UTC+11，标准偏移写 +10），Windows 键名精确命中时应判 0 差值
        assert_eq!(
            crate::preflight::compute_precise_state_hour_gap(
                11,
                "AUS Eastern Standard Time",
                10,
                "AUS Eastern Standard Time (澳东标准时间)"
            ),
            0
        );
        // 美西夏令时 PDT（本机 UTC-7，标准偏移 -8），Windows 键名精确命中时应判 0 差值
        assert_eq!(
            crate::preflight::compute_precise_state_hour_gap(
                -7,
                "Pacific Standard Time",
                -8,
                "Pacific Standard Time (太平洋时间 · 美西)"
            ),
            0
        );
        // 不同州时区（美东 UTC-5 对美西 -8）仍如实给出 3 小时差
        assert_eq!(
            crate::preflight::compute_precise_state_hour_gap(
                -5,
                "Eastern Standard Time",
                -8,
                "Pacific Standard Time (太平洋时间 · 美西)"
            ),
            3
        );
    }

    #[test]
    fn hud_position_validation_supports_left_monitor_and_rejects_unplugged_screen() {
        let dual = vec![(-1920, 0, 1920, 1080), (0, 0, 1920, 1080)];
        let left_pos = super::WindowPos { x: -420, y: 80 };
        assert_eq!(
            super::validate_hud_position(left_pos, 360, 306, &dual),
            Some(left_pos),
            "左侧副屏负坐标应保留"
        );
        // 拔掉左侧副屏后只剩主屏，原负坐标应自动拒绝回退主屏右上角
        let single = vec![(0, 0, 1920, 1080)];
        assert_eq!(
            super::validate_hud_position(left_pos, 360, 306, &single),
            None
        );
        // 拔掉右侧副屏后超出右边界坐标应自动拒绝
        let right_gone = super::WindowPos { x: 2400, y: 120 };
        assert_eq!(
            super::validate_hud_position(right_gone, 360, 306, &single),
            None
        );
    }

    #[test]
    fn v036_deep_audit_queue_filters_target_nodes_subset_and_keeps_compat() {
        let candidates = vec![
            "US-01".to_string(),
            "US-02".to_string(),
            "JP-01".to_string(),
            "SG-Timeout".to_string(),
        ];

        // 1. 按分类传入 target_nodes 子集：去重、忽略不存在节点、按 candidates 优先级保序
        let target_subset = vec![
            "SG-Timeout".to_string(),
            "US-02".to_string(),
            "US-02".to_string(),
            "NonExistent".to_string(),
        ];
        let q_subset = super::resolve_deep_audit_queue(
            &candidates,
            false,
            None,
            Some(&target_subset),
            |_| true,
        );
        assert_eq!(q_subset, vec!["US-02".to_string(), "SG-Timeout".to_string()]);

        // 2. 向后兼容旧版单节点 target_node
        let q_single = super::resolve_deep_audit_queue(
            &candidates,
            false,
            Some("JP-01"),
            Some(&target_subset),
            |_| true,
        );
        assert_eq!(q_single, vec!["JP-01".to_string()]);

        // 3. 增量模式跳过已缓存节点
        let q_inc = super::resolve_deep_audit_queue(
            &candidates,
            false,
            None,
            None,
            |n| n == "US-01" || n == "JP-01",
        );
        assert_eq!(q_inc, vec!["US-02".to_string(), "SG-Timeout".to_string()]);
    }

    #[test]
    fn hud_outer_edge_dock_math_handles_single_and_dual_monitors_without_seam_snap() {
        let left_screen = super::MonitorRect { x: -1920, y: 0, w: 1920, h: 1080 };
        let main_screen = super::MonitorRect { x: 0, y: 0, w: 1920, h: 1080 };
        let dual = [left_screen, main_screen];

        // 主屏左侧紧邻副屏，仅右侧为物理外边缘
        assert_eq!(super::detect_outer_edges(main_screen, &dual), (false, true));
        // 副屏右侧紧邻主屏，仅左侧为物理外边缘
        assert_eq!(super::detect_outer_edges(left_screen, &dual), (true, false));

        // 拖动到两屏交界处不得误吸附
        assert_eq!(super::detect_drag_snap_side(2, 288, main_screen, false, true, 14), None);
        // 拖动到物理右边缘自动吸附
        assert_eq!(super::detect_drag_snap_side(1624, 288, main_screen, false, true, 14), Some("right"));
        // 拖动到副屏物理左边缘自动吸附
        assert_eq!(super::detect_drag_snap_side(-1915, 118, left_screen, true, false, 14), Some("left"));

        // 固定尺寸滑入/滑出坐标：右侧露出 28px（22px 本体 + 6px 透明留边），左侧同理
        assert_eq!(
            super::compute_dock_x_positions(main_screen, 288, 28, 6, "right"),
            (1626, 1892)
        );
        assert_eq!(
            super::compute_dock_x_positions(left_screen, 118, 30, 6, "left"),
            (-1914, -2008)
        );
    }

    #[test]
    fn nd02_unexpected_runtime_node_switch_guard_matrix() {
        use super::{evaluate_unexpected_runtime_node_switch, UnexpectedNodeSwitchAction};

        // 1. 空闲态 (0 进程) 或本工具主动切换 -> 允许刷新基线
        assert_eq!(
            evaluate_unexpected_runtime_node_switch("🇺🇸美国1", "🇯🇵日本1", 0, false, false, true, false, false),
            UnexpectedNodeSwitchAction::AllowBaselineUpdate
        );
        assert_eq!(
            evaluate_unexpected_runtime_node_switch("🇺🇸美国1", "🇯🇵日本1", 3, true, true, true, false, false),
            UnexpectedNodeSwitchAction::AllowBaselineUpdate
        );

        // 2. 运行中非预期跨国跳变 + 开自动熔断 -> 直接热熔断
        assert!(matches!(
            evaluate_unexpected_runtime_node_switch("🇺🇸美国1", "🇯🇵日本1", 3, false, false, true, false, false),
            UnexpectedNodeSwitchAction::HotKillSwitch(_)
        ));
        // 3. 运行中非预期跨国跳变但关自动熔断 -> 降级 WarnAndAudit（绝不静默覆盖基线）
        assert!(matches!(
            evaluate_unexpected_runtime_node_switch("🇺🇸美国1", "🇯🇵日本1", 3, false, false, false, false, false),
            UnexpectedNodeSwitchAction::WarnAndAudit(_)
        ));

        // 4. 运行中 24h 冷静期同国非预期变动 + 开自动熔断 -> 热熔断
        assert!(matches!(
            evaluate_unexpected_runtime_node_switch("🇺🇸美国1", "🇺🇸美国2", 2, false, true, true, false, false),
            UnexpectedNodeSwitchAction::HotKillSwitch(_)
        ));

        // 5. 运行中普通同国非预期变动 -> WarnAndAudit（拒绝静默覆盖基线）
        assert!(matches!(
            evaluate_unexpected_runtime_node_switch("🇺🇸美国1", "🇺🇸美国2", 2, false, false, true, false, false),
            UnexpectedNodeSwitchAction::WarnAndAudit(_)
        ));
    }

    #[test]
    fn nd03_disconnect_burst_tracker_window_and_cooldown() {
        use super::DisconnectBurstTracker;
        let t0 = std::time::Instant::now();
        let mut tracker = DisconnectBurstTracker::default();

        // 单次断连不触发
        assert!(!tracker.record_and_should_probe(1, t0));
        // 15 秒内第 2 次断连立即触发
        assert!(tracker.record_and_should_probe(1, t0 + std::time::Duration::from_secs(6)));
        // 45 秒冷却期内再次突发不重复触发
        assert!(!tracker.record_and_should_probe(3, t0 + std::time::Duration::from_secs(20)));
        // 超过 45 秒冷却后再次 2 连断连恢复触发
        assert!(tracker.record_and_should_probe(2, t0 + std::time::Duration::from_secs(55)));
    }

    #[test]
    fn v0427_anti_naked_launch_action_distinguishes_fatal_vs_soft_warn() {
        use super::{evaluate_anti_naked_launch_action, AntiNakedLaunchAction};
        use crate::state::{CheckPart, CheckStatus, PreflightItem, PreflightReport};

        let make_item = |id: &str, title: &str, status: CheckStatus, summary: &str| PreflightItem {
            id: id.into(),
            part: CheckPart::Must,
            cat: "test".into(),
            icon: "shield".into(),
            mode: "auto".into(),
            title: title.into(),
            status,
            summary: summary.into(),
            evidence: String::new(),
            guide: String::new(),
            fix_label: None,
            is_kill_item: false,
            is_failover: false,
        };

        let make_report = |items: Vec<PreflightItem>| PreflightReport {
            checked_at: "2026-12-06 17:00:00".into(),
            stage: "v0.4.27".into(),
            items,
        };

        let mut snap = crate::state::build_initial_snapshot(&crate::config::AppConfig::default());
        snap.clash_online = true;
        snap.must_total = 12;
        snap.must_passed = 11;

        // 1. 仅存在重启后单号待确认 Warn + 旧 Script.js 建议升级 Warn -> 绝不误杀，仅返回 WarnOnly
        let rep_soft = make_report(vec![
            make_item("node_proxy", "代理在线", CheckStatus::Ok, "ok"),
            make_item("node_group", "策略组与规则", CheckStatus::Warn, "持久化 Script.js 为旧版，建议一键升级"),
            make_item("claude_acct", "单号卫生锁", CheckStatus::Warn, "已检出当前号，请确认是否继续使用"),
        ]);
        assert!(matches!(
            evaluate_anti_naked_launch_action(Some(&rep_soft), &snap),
            AntiNakedLaunchAction::WarnOnly(_)
        ));

        // 2. 存在多账号混登 Fail -> 立即 HotKillSwitch
        let rep_multi_fail = make_report(vec![
            make_item("claude_acct", "单号卫生锁", CheckStatus::Fail, "检出多个账号遗留"),
        ]);
        assert!(matches!(
            evaluate_anti_naked_launch_action(Some(&rep_multi_fail), &snap),
            AntiNakedLaunchAction::HotKillSwitch(_)
        ));

        // 3. 出口节点漂移/禁区 Warn -> 升级 HotKillSwitch
        let rep_drift = make_report(vec![
            make_item("node_geo", "出口合规", CheckStatus::Warn, "DRIFT DETECTED 命中禁区"),
        ]);
        assert!(matches!(
            evaluate_anti_naked_launch_action(Some(&rep_drift), &snap),
            AntiNakedLaunchAction::HotKillSwitch(_)
        ));

        // 4. Clash 代理离线 -> 立即 HotKillSwitch
        snap.clash_online = false;
        assert!(matches!(
            evaluate_anti_naked_launch_action(Some(&rep_soft), &snap),
            AntiNakedLaunchAction::HotKillSwitch(_)
        ));

        // 5. 全绿 12/12 -> Allow
        snap.clash_online = true;
        snap.must_passed = 12;
        let rep_ok = make_report(vec![
            make_item("claude_acct", "单号卫生锁", CheckStatus::Ok, "单号纯净"),
        ]);
        assert_eq!(
            evaluate_anti_naked_launch_action(Some(&rep_ok), &snap),
            AntiNakedLaunchAction::Allow
        );
    }

    #[test]
    fn v0427_residual_firewall_killswitch_state_marks_active_and_applied() {
        let ks = super::build_residual_firewall_killswitch_state();
        assert!(ks.active);
        assert!(ks.firewall_applied);
        assert_eq!(ks.rule_name, crate::killswitch::FIREWALL_RULE_NAME);
        assert!(ks.reason.contains("解除熔断并放行出站"));
    }

    #[test]
    fn v0435_plan_a_plus_dead_process_skip_debounce_and_adaptive_poll_interval() {
        use super::{select_radar_mihomo_poll_interval_ms, should_skip_pipe_offline_debounce};

        // 1. 仅 pipe_offline + 此前在线观测到已知内核 + 此刻内核全消失 + 非事务锁 -> 0ms 跳过 800ms 复核
        assert!(should_skip_pipe_offline_debounce("pipe_offline", true, false, false));

        // 2. 非白名单自定义 Mihomo 客户端（在线期间从未观测到已知内核）-> 绝不跳过 800ms 复核防重载误杀
        assert!(!should_skip_pipe_offline_debounce("pipe_offline", false, false, false));

        // 3. 重载订阅/内核热重启（内核仍在）-> 绝不跳过 800ms 复核防误杀
        assert!(!should_skip_pipe_offline_debounce("pipe_offline", true, true, false));

        // 4. 处于事务锁期间 -> 绝不跳过防误杀
        assert!(!should_skip_pipe_offline_debounce("pipe_offline", true, false, true));

        // 5. tun_disabled（内核仍在运行）-> 保留 800ms 防闪烁复核
        assert!(!should_skip_pipe_offline_debounce("tun_disabled", true, false, false));
        assert!(!should_skip_pipe_offline_debounce("tun_disabled", true, true, false));

        // 6. 自适应哨兵周期：仅 Claude 运行且未熔断且代理在线时提频 300ms；空闲、已熔断或持续离线维持 1000ms
        assert_eq!(select_radar_mihomo_poll_interval_ms(true, false, true), 300);
        assert_eq!(select_radar_mihomo_poll_interval_ms(true, false, false), 1000);
        assert_eq!(select_radar_mihomo_poll_interval_ms(false, false, true), 1000);
        assert_eq!(select_radar_mihomo_poll_interval_ms(true, true, true), 1000);
        assert_eq!(select_radar_mihomo_poll_interval_ms(false, true, false), 1000);

        // 7. R2-P0 短路判定：仅当在线态观测到已知内核、此刻内核消失且无管道残留时才跳过 TCP 端口探测
        assert!(super::should_short_circuit_dead_kernel_endpoint_probe(
            true, true, false, false
        ));
        assert!(!super::should_short_circuit_dead_kernel_endpoint_probe(
            false, true, false, false
        ));
        assert!(!super::should_short_circuit_dead_kernel_endpoint_probe(
            true, false, false, false
        ));
        assert!(!super::should_short_circuit_dead_kernel_endpoint_probe(
            true, true, true, false
        ));
        assert!(!super::should_short_circuit_dead_kernel_endpoint_probe(
            true, true, false, true
        ));
    }

    #[cfg(windows)]
    #[tokio::test]
    #[ignore = "真机只读内核态 CPU 基准验收：对比旧版每拍全进程快照+端口表与 PERF-01 4合1机制在本机真实 Mihomo 上的 KernelTime"]
    async fn live_perf01_kernel_cpu_and_mihomo_readonly_benchmark() {
        use std::time::Instant;
        use windows_sys::Win32::Foundation::FILETIME;
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetProcessTimes};

        fn current_proc_times_ms() -> (f64, f64) {
            unsafe {
                let mut creation = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
                let mut exit = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
                let mut kernel = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
                let mut user = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
                let _ = GetProcessTimes(
                    GetCurrentProcess(),
                    &mut creation,
                    &mut exit,
                    &mut kernel,
                    &mut user,
                );
                let k100 = ((kernel.dwHighDateTime as u64) << 32) | (kernel.dwLowDateTime as u64);
                let u100 = ((user.dwHighDateTime as u64) << 32) | (user.dwLowDateTime as u64);
                (k100 as f64 / 10_000.0, u100 as f64 / 10_000.0)
            }
        }

        let ep = super::discover_endpoint()
            .await
            .expect("本机 Clash Verge / Mihomo 控制口应在线");
        assert!(
            crate::process::has_live_mihomo_kernel_process(),
            "应识别到本机存活的 Mihomo 内核（含 SYSTEM 服务态 verge-mihomo.exe）"
        );
        let cfg = super::fetch_configs(&ep).await.expect("只读读取 Mihomo /configs 成功");
        println!(
            "[LIVE-PERF01] Mihomo endpoint={:?}, mode={}, tun={}, dns_mode={}",
            ep, cfg.mode, cfg.tun_enable, cfg.dns_enhanced_mode
        );

        // 模拟 60 拍在线监控周期（对应 18 秒在线稳态：60 次 300ms 哨兵 + 20 次 1s 连接监控 + 36 次 500ms 进程雷达）
        let ticks = 60usize;

        // 1) 旧版机制：每拍重新发现管道端点 + 强制无缓存全进程快照，每 3 拍无条件构建全机 TCP/UDP+进程映射表，每 2 拍无缓存扫进程
        let (k0_old, u0_old) = current_proc_times_ms();
        let t0_old = Instant::now();
        for i in 0..ticks {
            let _ = crate::process::list_claude_processes_fresh();
            if let Some(ep_now) = super::discover_endpoint().await {
                let _ = super::fetch_configs(&ep_now).await;
                if i.is_multiple_of(3) {
                    let _ = crate::killswitch::build_local_port_process_map();
                    let _ = super::get_live_claude_connections_on(&ep_now).await;
                }
            }
            if i.is_multiple_of(2) {
                let _ = crate::process::list_claude_processes_fresh();
            }
        }
        let old_wall_ms = t0_old.elapsed().as_secs_f64() * 1000.0;
        let (k1_old, u1_old) = current_proc_times_ms();
        let old_kernel_ms = (k1_old - k0_old).max(0.0);
        let old_user_ms = (u1_old - u0_old).max(0.0);

        // 2) 新版 PERF-01 4 合 1 机制：缓存端点直连 /configs + 正常在线 0 内核进程快照 + 连接监控按需懒加载端口表 + 220ms 进程快照共享缓存
        let cached_ep = super::discover_endpoint().await.unwrap();
        let (k0_new, u0_new) = current_proc_times_ms();
        let t0_new = Instant::now();
        for i in 0..ticks {
            let _ = super::fetch_configs(&cached_ep).await;
            if i.is_multiple_of(3) {
                let _ = super::get_live_claude_connections_on(&cached_ep).await;
            }
            if i.is_multiple_of(2) {
                let _ = crate::process::list_claude_processes();
            }
        }
        let new_wall_ms = t0_new.elapsed().as_secs_f64() * 1000.0;
        let (k1_new, u1_new) = current_proc_times_ms();
        let new_kernel_ms = (k1_new - k0_new).max(0.0);
        let new_user_ms = (u1_new - u0_new).max(0.0);

        // 3) 单独实测 SYSTEM 服务内核 O(1) PID 探活 60 次的耗时
        let t0_o1 = Instant::now();
        for _ in 0..ticks {
            assert!(crate::process::has_live_mihomo_kernel_process());
        }
        let o1_60x_ms = t0_o1.elapsed().as_secs_f64() * 1000.0;

        let kernel_reduction_pct = if old_kernel_ms > 0.0 {
            ((old_kernel_ms - new_kernel_ms) / old_kernel_ms) * 100.0
        } else {
            0.0
        };
        println!(
            "[LIVE-PERF01-RESULT] 60 ticks (~18s steady window) => OLD: kernel={old_kernel_ms:.2}ms, user={old_user_ms:.2}ms, wall={old_wall_ms:.1}ms | NEW(PERF-01): kernel={new_kernel_ms:.2}ms, user={new_user_ms:.2}ms, wall={new_wall_ms:.1}ms | Kernel CPU Reduction = {kernel_reduction_pct:.1}% | O(1) SYSTEM kernel probe 60x = {o1_60x_ms:.3}ms"
        );
        assert!(
            new_kernel_ms < old_kernel_ms * 0.35,
            "PERF-01 内核态 CPU 应压降至少 65%+: old={old_kernel_ms:.2}ms vs new={new_kernel_ms:.2}ms"
        );
    }

    #[test]
    fn drift02a_non_blocked_drift_alert_cooldown_throttles_90s_spam_per_node() {
        let mut map = std::collections::HashMap::new();
        let t0 = std::time::Instant::now();
        // 首次在节点 A 检出动态轮询池：应放行弹窗
        assert!(super::should_notify_non_blocked_node_drift(
            &mut map,
            "🇺🇸美国1|流媒体AI",
            t0
        ));
        // 90 秒后同一节点再次轮换 IP：必须在 30 分钟冷却期内静默，不再弹窗轰炸
        assert!(!super::should_notify_non_blocked_node_drift(
            &mut map,
            "🇺🇸美国1|流媒体AI",
            t0 + std::time::Duration::from_secs(90)
        ));
        assert!(!super::should_notify_non_blocked_node_drift(
            &mut map,
            "🇺🇸美国1|流媒体AI",
            t0 + std::time::Duration::from_secs(29 * 60 + 59)
        ));
        // 若用户切换到另一节点 B 发生漂移：不受节点 A 冷却影响，立即提醒
        assert!(super::should_notify_non_blocked_node_drift(
            &mut map,
            "🇯🇵日本1|多线节点",
            t0 + std::time::Duration::from_secs(120)
        ));
        // 满 30 分钟后若仍停留在节点 A 且继续漂移：允许再次温和提醒一次
        assert!(super::should_notify_non_blocked_node_drift(
            &mut map,
            "🇺🇸美国1|流媒体AI",
            t0 + std::time::Duration::from_secs(30 * 60 + 1)
        ));
    }

    #[test]
    fn quota_watcher_fingerprint_filter_and_watch_dirs_dedup() {
        let mut last_seen = Some("dp0:100:256".to_string());
        // 无关文件改动导致指纹不变时必须静默忽略
        assert!(!super::evaluate_quota_fingerprint_change(
            &mut last_seen,
            "dp0:100:256".to_string()
        ));
        // 目标额度文件 mtime/len 变化时必须触发防抖信号
        assert!(super::evaluate_quota_fingerprint_change(
            &mut last_seen,
            "dp0:200:312".to_string()
        ));
        assert!(!super::evaluate_quota_fingerprint_change(
            &mut last_seen,
            "dp0:200:312".to_string()
        ));

        // 监控目录去重与不存在目录过滤
        let tmp = tempfile::tempdir().expect("tempdir");
        let existing_dir = tmp.path().join("desktop_data");
        std::fs::create_dir_all(&existing_dir).unwrap();
        let missing_dir = tmp.path().join("missing_dir");
        let ctx = crate::account_audit::local_scan::ProfileContext {
            profile_id: "test".into(),
            cli_config_dir: Some(tmp.path().join(".claude")),
            claude_json_path: Some(existing_dir.join(".claude.json")),
            desktop_data_dirs: vec![
                crate::account_audit::local_scan::DesktopDataRoot {
                    kind: "msix".into(),
                    dir: existing_dir.clone(),
                },
                crate::account_audit::local_scan::DesktopDataRoot {
                    kind: "missing".into(),
                    dir: missing_dir.clone(),
                },
            ],
            expected_geo: None,
            bound_proxy_port: None,
            scan_system_env: false,
        };
        let dirs = crate::account_audit::local_scan::quota_watch_dirs(&ctx);
        let match_count = dirs.iter().filter(|d| *d == &existing_dir).count();
        assert_eq!(match_count, 1, "同一目录应去重仅保留 1 个内核监听句柄");
        assert!(!dirs.iter().any(|d| d == &missing_dir), "不存在目录不应加入监听列表");
    }

    #[test]
    fn wake_timeout_action_guards_real_sleep_and_control_plane_but_avoids_slow_node_false_kill() {
        use super::{decide_wake_timeout_action, WakeProbeStage, WakeTimeoutAction};

        // 正例：非休眠纯网卡/路由抖动 + 控制面 100% 健康仅 204 测速超时 → 释放临时阻断并告警，不误杀 Claude
        assert_eq!(
            decide_wake_timeout_action(false, 0, true, WakeProbeStage::Probe204Timeout),
            WakeTimeoutAction::WarnSlowAndRelease
        );

        // 负例 1：真正休眠唤醒（S3/S0）即使仅 204 超时也必须严守红线触发熔断
        assert_eq!(
            decide_wake_timeout_action(true, 0, false, WakeProbeStage::Probe204Timeout),
            WakeTimeoutAction::TriggerKillSwitch
        );

        // 负例 2：墙钟跳变 >= 15s（判定为休眠）必须触发熔断
        assert_eq!(
            decide_wake_timeout_action(false, 60, false, WakeProbeStage::Probe204Timeout),
            WakeTimeoutAction::TriggerKillSwitch
        );

        // 负例 3：网卡抖动期间任何控制面异常（Mihomo 离线 / TUN-Rule-FakeIP 缺失 / 节点禁区）必须触发熔断
        for stage in [
            WakeProbeStage::MihomoOffline,
            WakeProbeStage::ConfigIncomplete,
            WakeProbeStage::UnsafeNode,
        ] {
            assert_eq!(
                decide_wake_timeout_action(false, 0, true, stage),
                WakeTimeoutAction::TriggerKillSwitch,
                "控制面异常 {:?} 严禁放水跳过熔断",
                stage
            );
        }

        // 红队回归 P1-1：外层窗口超时若本轮尚未通过控制面校验（Mihomo IPC 半挂起），必须 Fail-Closed 归因为 MihomoOffline 并触发熔断
        let hung_stage = super::resolve_wake_timeout_outer_stage(false);
        assert_eq!(hung_stage, WakeProbeStage::MihomoOffline);
        assert_eq!(
            decide_wake_timeout_action(false, 0, true, hung_stage),
            WakeTimeoutAction::TriggerKillSwitch
        );
        // 仅本轮已实时通过控制面进入 204 测速才保留 Probe204Timeout
        assert_eq!(
            super::resolve_wake_timeout_outer_stage(true),
            WakeProbeStage::Probe204Timeout
        );

        // 红队回归 P1-2：当已有休眠/切网安全窗正在恢复（wake_recovery_active=true）时，禁止纯网卡抖动顶替、降级或续命
        assert!(
            !super::is_net_shift_preblock_eligible(true, false, 0, true, 5, false, false, true, true),
            "恢复安全窗活跃期间必须拒绝纯网卡抖动接管"
        );
        // 无活跃恢复窗、非休眠、Claude 存活且满足冷却时允许进入纯网卡安全窗
        assert!(super::is_net_shift_preblock_eligible(
            true, false, 0, true, 5, false, false, false, true
        ));
    }

    #[test]
    fn incident_2026_12_09_notify_ip_interface_change_wake_decision_table() {
        use super::{
            decide_wake_timeout_action, is_net_shift_preblock_eligible,
            resolve_wake_timeout_outer_stage, WakeProbeStage, WakeTimeoutAction,
        };

        // 复现 2026-12-09 09:31:39 (UTC 16:31:39) NotifyIpInterfaceChange 事故准入参数：
        // manual_wake=true, power_resumed=false, wall_jump=0s, wake_guard=true,
        // claude_procs=20, ks_active=false, deep_audit=false, wake_recovery_active=false, cooldown_ok=true
        let incident_net_shift_eligible =
            is_net_shift_preblock_eligible(true, false, 0, true, 20, false, false, false, true);
        assert!(
            incident_net_shift_eligible,
            "12-09 事故参数（NotifyIpInterfaceChange + 20 个存活 Claude）应准入纯网卡预阻断安全窗"
        );

        struct Case {
            name: &'static str,
            power_resumed: bool,
            wall_jump_secs: u64,
            net_shift_eligible: bool,
            fully_locked_before_suspend: bool,
            last_stage: WakeProbeStage,
            expected: WakeTimeoutAction,
        }

        let cases = [
            Case {
                name: "12-09 事故路径：纯网卡切换 + 控制面健康仅 204 超时 -> 释放并告警，不误杀 20 个 Claude",
                power_resumed: false,
                wall_jump_secs: 0,
                net_shift_eligible: incident_net_shift_eligible,
                fully_locked_before_suspend: false,
                last_stage: WakeProbeStage::Probe204Timeout,
                expected: WakeTimeoutAction::WarnSlowAndRelease,
            },
            Case {
                name: "12-09 事故路径：纯网卡切换但 Mihomo 控制面离线 -> 严格 Fail-Closed 触发 FD_ERR_5304 熔断",
                power_resumed: false,
                wall_jump_secs: 0,
                net_shift_eligible: incident_net_shift_eligible,
                fully_locked_before_suspend: false,
                last_stage: WakeProbeStage::MihomoOffline,
                expected: WakeTimeoutAction::TriggerKillSwitch,
            },
            Case {
                name: "12-09 事故路径：纯网卡切换但 TUN/Rule/Fake-IP 未就绪 -> 触发熔断",
                power_resumed: false,
                wall_jump_secs: 0,
                net_shift_eligible: incident_net_shift_eligible,
                fully_locked_before_suspend: false,
                last_stage: WakeProbeStage::ConfigIncomplete,
                expected: WakeTimeoutAction::TriggerKillSwitch,
            },
            Case {
                name: "12-09 事故路径：纯网卡切换但终端节点落入禁区/DIRECT -> 触发熔断",
                power_resumed: false,
                wall_jump_secs: 0,
                net_shift_eligible: incident_net_shift_eligible,
                fully_locked_before_suspend: false,
                last_stage: WakeProbeStage::UnsafeNode,
                expected: WakeTimeoutAction::TriggerKillSwitch,
            },
            Case {
                name: "12-09 事故路径：外层 15s 超时但本轮 Mihomo IPC 半挂起（未过控制面）-> 强制归因 MihomoOffline 熔断",
                power_resumed: false,
                wall_jump_secs: 0,
                net_shift_eligible: incident_net_shift_eligible,
                fully_locked_before_suspend: false,
                last_stage: resolve_wake_timeout_outer_stage(false),
                expected: WakeTimeoutAction::TriggerKillSwitch,
            },
            Case {
                name: "12-09 事故路径：外层 15s 超时且本轮已实时通过控制面进入 204 测速 -> 归因 Probe204Timeout 释放不误杀",
                power_resumed: false,
                wall_jump_secs: 0,
                net_shift_eligible: incident_net_shift_eligible,
                fully_locked_before_suspend: false,
                last_stage: resolve_wake_timeout_outer_stage(true),
                expected: WakeTimeoutAction::WarnSlowAndRelease,
            },
            Case {
                name: "红队竞态对照：睡前 PBT_APMSUSPEND 已完整锁死 (fully_locked=true) 严禁按纯网卡降级放行",
                power_resumed: false,
                wall_jump_secs: 0,
                net_shift_eligible: incident_net_shift_eligible,
                fully_locked_before_suspend: true,
                last_stage: WakeProbeStage::Probe204Timeout,
                expected: WakeTimeoutAction::TriggerKillSwitch,
            },
            Case {
                name: "真休眠对照：S3/S0 电源唤醒即使仅 204 超时也必须熔断",
                power_resumed: true,
                wall_jump_secs: 0,
                net_shift_eligible: false,
                fully_locked_before_suspend: false,
                last_stage: WakeProbeStage::Probe204Timeout,
                expected: WakeTimeoutAction::TriggerKillSwitch,
            },
            Case {
                name: "真休眠对照：墙钟跳变 15s 边界值即使仅 204 超时也必须熔断",
                power_resumed: false,
                wall_jump_secs: 15,
                net_shift_eligible: false,
                fully_locked_before_suspend: false,
                last_stage: WakeProbeStage::Probe204Timeout,
                expected: WakeTimeoutAction::TriggerKillSwitch,
            },
            Case {
                name: "边界值：墙钟 14s 轻微跳变 + 纯网卡切换 + 仅 204 超时 -> 仍属非休眠释放",
                power_resumed: false,
                wall_jump_secs: 14,
                net_shift_eligible: true,
                fully_locked_before_suspend: false,
                last_stage: WakeProbeStage::Probe204Timeout,
                expected: WakeTimeoutAction::WarnSlowAndRelease,
            },
        ];

        for c in cases {
            let net_shift_only =
                !c.power_resumed && c.wall_jump_secs < 15 && c.net_shift_eligible;
            let effective_net_shift_only = net_shift_only && !c.fully_locked_before_suspend;
            let got = decide_wake_timeout_action(
                c.power_resumed,
                c.wall_jump_secs,
                effective_net_shift_only,
                c.last_stage,
            );
            assert_eq!(got, c.expected, "表驱动用例失败: {}", c.name);
        }
    }

    #[test]
    fn drift_cooldown_stats_counts_30m_suppressions_and_drains_hourly_summary() {
        let mut stats = super::DriftCooldownStats::default();
        assert!(stats.drain_period_summary().is_none());

        stats.record_suppressed("🇺🇸US-01");
        stats.record_suppressed("🇺🇸US-01");
        stats.record_suppressed("__preflight_sync_split_once__:🇺🇸US-01");
        assert_eq!(stats.total_suppressed(), 3);
        assert_eq!(stats.take_node_suppressed("🇺🇸US-01"), 2);
        assert_eq!(stats.take_node_suppressed("🇺🇸US-01"), 0);

        let drained = stats
            .drain_period_summary()
            .expect("周期内存在冷却静默应产出汇总");
        assert_eq!(drained, (3, 3, 2));
        // 排空后无新静默则返回 None，总累计保持不变
        assert!(stats.drain_period_summary().is_none());
        assert_eq!(stats.total_suppressed(), 3);
    }

    #[test]
    fn quota_sync_hourly_counters_tracks_triggers_debounce_merges_and_statusline_skips() {
        let mut counters = super::QuotaSyncHourlyCounters::new(10);
        // 首次触发挂起防抖，后续 2 次连续写入被 20s 防抖合并
        counters.record_event(false);
        counters.record_event(true);
        counters.record_event(true);
        counters.record_debounce_fire(true);
        // 另一次触发但到期时指纹还原未变
        counters.record_event(false);
        counters.record_debounce_fire(false);

        let h1 = counters.roll_hourly_snapshot(27);
        assert_eq!(h1.event_triggers, 4);
        assert_eq!(h1.debounce_merged, 2);
        assert_eq!(h1.sync_executed, 1);
        assert_eq!(h1.debounce_noop_skips, 1);
        assert_eq!(h1.statusline_same_value_skips, 17);

        // 下一小时清零；若计数文件被清理重建回落到 3，按 3 计增量不发生下溢
        let h2 = counters.roll_hourly_snapshot(3);
        assert_eq!(h2.event_triggers, 0);
        assert_eq!(h2.debounce_merged, 0);
        assert_eq!(h2.statusline_same_value_skips, 3);
    }

    #[test]
    fn startup_stall_watchdog_threshold_and_stage_transitions() {
        use super::{should_emit_startup_stall, StartupStage, StartupWatchdogState, STARTUP_STALL_THRESHOLD_MS};

        assert!(!should_emit_startup_stall(false, 0, STARTUP_STALL_THRESHOLD_MS));
        assert!(!should_emit_startup_stall(false, 29_999, STARTUP_STALL_THRESHOLD_MS));
        assert!(should_emit_startup_stall(false, 30_000, STARTUP_STALL_THRESHOLD_MS));
        assert!(should_emit_startup_stall(false, 406_000, STARTUP_STALL_THRESHOLD_MS));
        // 已完成启动则绝不误报 startup_stall
        assert!(!should_emit_startup_stall(true, 60_000, STARTUP_STALL_THRESHOLD_MS));

        let st = StartupWatchdogState::new(std::time::Instant::now());
        assert_eq!(st.current_stage(), StartupStage::ProcessInit);
        assert!(!st.is_completed());
        st.set_stage(StartupStage::TauriBuilderInit);
        assert_eq!(st.current_stage().as_str(), "tauri_builder_webview_init");
        st.set_stage(StartupStage::WindowsInit);
        assert_eq!(st.current_stage().as_str(), "windows_and_tray_init");
        st.mark_completed();
        assert!(st.is_completed());
        assert_eq!(st.current_stage(), StartupStage::Completed);
    }
}
