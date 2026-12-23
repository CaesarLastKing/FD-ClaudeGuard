//! 锁定节点唯一真源（`AppConfig.locked_node_for_ip`）对账引擎。
//!
//! 用户在 FD 内「切换锁定」写入的节点是 `Claude-Fixed` 的唯一权威选择：
//! - Clash Verge 重启 / 订阅刷新 / 外部手动切换导致 `Claude-Fixed` 偏离锁定节点时，自动切回锁定节点并提醒；
//! - 绝不把漂移后的节点反向写成新的锁定值，仅本工具主动切换（含一键修复换节点）或首次建立基线时才更新锁定值；
//! - 锁定节点已不在订阅或落入禁区时保留锁定值不覆盖，仅提醒用户重新选择。

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tauri::{AppHandle, Emitter, Manager};

use crate::killswitch::obs;
use crate::mihomo::is_unsafe_mihomo_terminal_node;

/// 节点锁定子系统失败留痕（节流：同 event|reason|scope 60 秒一次）；`err` 为 mihomo/preflight 返回的 String 错误
fn lock_fail(event: &str, scope: &str, err: &str) {
    obs::failure("node_lock", event, obs::classify(err), scope, None, err);
}

/// 对账早退（非错误）的状态留痕：记录「为何本轮没有动作」，同 scope 60 秒节流
fn lock_skip(scope: &str, message: &str) {
    obs::note("INFO", "node_lock", "reconcile_skipped", scope, None, message, None);
}

/// 本工具内显式主动切换的目标节点与时间戳（15 秒内视为合法切换，豁免 ND-02 偷换告警并允许锁定值跟随）
static LAST_INTENTIONAL_NODE_SWITCH: OnceLock<Mutex<Option<(String, Instant)>>> = OnceLock::new();
/// B2：深测/DNS 重载失败后临时回退原节点的独立豁免槽（只豁免 ND-02/漂移告警，绝不参与改锁或写入 `FIX_TX_NODE_SWITCH`）
static LAST_TEMPORARY_FALLBACK_RESTORE: OnceLock<Mutex<Option<(String, Instant)>>> = OnceLock::new();
/// 修复事务内（`fix_preflight_item` / `one_click_fix_all` 持 `preflight_gate` 期间）主动切换记录（不依赖 15s 短 TTL）：
/// `(in_fix_tx, switched_node)`，确保弱网/多项修复+复测超 15 秒时仍确定性落盘且串行步骤间不会反切回旧磁盘锁
static FIX_TX_NODE_SWITCH: OnceLock<Mutex<(bool, Option<String>)>> = OnceLock::new();
/// 仅当当前修复事务确实会改写 `Script.js` 或触发 Clash 热重载/重启时置为 `true`（与节点切换追踪解耦，防止 `node_geo` 等无重载项丢失追踪或误开宽限）
static FIX_RELOAD_TX_ACTIVE: AtomicBool = AtomicBool::new(false);
/// 任意修复切点事务活跃计数与结束时刻（含 `node_geo` 等无 Clash 重载项），仅供弱网主动切点延长豁免，绝不扩大 `is_internal_reload_exempt()`
static FIX_SWITCH_TX_ACTIVE: AtomicUsize = AtomicUsize::new(0);
static FIX_SWITCH_TX_LAST_END: OnceLock<Mutex<Option<Instant>>> = OnceLock::new();

fn fix_switch_tx_end_slot() -> &'static Mutex<Option<Instant>> { FIX_SWITCH_TX_LAST_END.get_or_init(|| Mutex::new(None)) }
fn intentional_slot() -> &'static Mutex<Option<(String, Instant)>> { LAST_INTENTIONAL_NODE_SWITCH.get_or_init(|| Mutex::new(None)) }
fn temporary_fallback_slot() -> &'static Mutex<Option<(String, Instant)>> { LAST_TEMPORARY_FALLBACK_RESTORE.get_or_init(|| Mutex::new(None)) }
fn fix_tx_slot() -> &'static Mutex<(bool, Option<String>)> { FIX_TX_NODE_SWITCH.get_or_init(|| Mutex::new((false, None))) }

/// 修复事务作用域守卫（Drop 自动复位，防异常/提前返回残留状态）
pub struct FixNodeSwitchTxGuard { grant_reload_grace: bool }

impl Drop for FixNodeSwitchTxGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = fix_tx_slot().lock() { *guard = (false, None); }
        if FIX_SWITCH_TX_ACTIVE.fetch_sub(1, Ordering::SeqCst) == 0 { FIX_SWITCH_TX_ACTIVE.store(0, Ordering::SeqCst); }
        if let Ok(mut sw_end) = fix_switch_tx_end_slot().lock() { *sw_end = Some(Instant::now()); }
        if self.grant_reload_grace {
            FIX_RELOAD_TX_ACTIVE.store(false, Ordering::SeqCst);
            // 事务结束时登记时间戳：Clash 热重载后的节点抖动/回落可能晚于事务返回数百毫秒才被 1s 雷达看到
            if let Ok(mut end) = fix_tx_end_slot().lock() { *end = Some(Instant::now()); }
        }
    }
}

/// 纯函数：判定单个预检修复项是否会改写 `Script.js` 或触发 Clash 重载/重启
/// （仅此类修复允许开启 ND-02 10s 内部热重载宽限，系统项/环境变量/自启/防火墙等绝不豁免）
pub fn fix_item_triggers_clash_reload(item_id: &str) -> bool {
    matches!(item_id, "node_group" | "node_tun" | "node_dns" | "node_proxy")
}

/// ND-02：Claude 运行中检测到非本工具主动发起的 `Claude-Fixed` 节点跳变（如机场订阅刷新回落或外部误切）分级处置
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnexpectedNodeSwitchAction {
    /// 空闲态或本工具主动切换：允许按常规刷新锁定基线
    AllowBaselineUpdate,
    /// 运行中非预期同国变更（或未开自动熔断）：拒绝静默覆盖基线，立即告警并触发出口复核
    WarnAndAudit(String),
    /// 运行中跨国跳变或 24h 冷静期内非预期变更且已开自动熔断：立即 4 层热熔断防会话漂移
    HotKillSwitch(String),
}

/// ND-02 纯函数：判定运行中 `Claude-Fixed` 节点名变动是否属于非预期外部/订阅偷换
#[allow(clippy::too_many_arguments)]
pub fn evaluate_unexpected_runtime_node_switch(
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

/// 纯函数：仅在非主动切换但处于软件内部热重载窗口（写 Script.js + 重载 Clash 及 10s 宽限）时豁免瞬时抖动并阻止覆写基线；
/// 若本轮本身是修复流程主动切换目标节点（`intentional_recent == true`），不走抖动豁免，正常允许锁定值与落地 IP 基线跟随。
pub fn should_exempt_internal_reload_jitter(intentional_recent: bool, internal_reload: bool) -> bool {
    !intentional_recent && internal_reload
}

/// ND-02 宽限期满后的强制复核裁决结果
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GraceRecheckOutcome {
    /// 无需动作（无待复核节点、代理离线、当前节点为空，或仍处于热重载宽限期内）
    Noop,
    /// 已恢复原节点、属于合法主动切换或已落入禁区（由主热熔断链路处理）：安全清空待复核记录
    Clear,
    /// 宽限期已满但仍滞留在非原节点且非主动切换：清空待复核记录并以 `(orig_node, cur_node)` 强制执行 ND-02 裁决
    TriggerRecheck { orig_node: String },
}

/// 纯函数：解析 ND-02 比较所用的上一有效在线节点；当 Clash 重启经历短暂离线使 `prev_sig_node` 变为空串时，
/// 回退到雷达保留的 `last_known_online_node`，防止离线重启洗白基线导致绕过宽限满复核
pub fn resolve_nd02_prev_node(prev_sig_node: &str, last_known_online_node: Option<&str>) -> String {
    let direct = prev_sig_node.trim();
    if !direct.is_empty() {
        return direct.to_string();
    }
    last_known_online_node
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("")
        .to_string()
}

/// 纯函数：统一 ND-02 初判与 800ms 瞬断自愈复核的节点变更判定口径，严禁两处分叉
pub fn has_node_changed_for_nd02(effective_prev_node: &str, cur_node: &str) -> bool {
    !effective_prev_node.is_empty() && !cur_node.is_empty() && effective_prev_node != cur_node
}

/// 纯函数：热重载宽限跳过 ND-02 时登记首次偏离前的原节点（已有 `Some` 时不覆写，防止多次抖动冲掉初始节点）
pub fn record_pending_nd02_recheck(pending: &mut Option<String>, prev_node: &str) {
    if pending.is_none() && !prev_node.trim().is_empty() {
        *pending = Some(prev_node.to_string());
    }
}

/// 纯函数：雷达每拍检查宽限期跳过的待复核节点；宽限结束后立即决定清空或触发强制 ND-02 复核，消除永久失明
pub fn evaluate_pending_nd02_grace_recheck(
    pending: &mut Option<String>,
    clash_online: bool,
    cur_node: &str,
    internal_reload_exempt: bool,
    intentional_recent: bool,
    cur_is_blocked: bool,
) -> GraceRecheckOutcome {
    if pending.is_none() || !clash_online || cur_node.trim().is_empty() || internal_reload_exempt {
        return GraceRecheckOutcome::Noop;
    }
    let Some(orig_node) = pending.take() else {
        return GraceRecheckOutcome::Noop;
    };
    if cur_node == orig_node || intentional_recent || cur_is_blocked {
        GraceRecheckOutcome::Clear
    } else {
        GraceRecheckOutcome::TriggerRecheck { orig_node }
    }
}

/// 修复事务结束后的 ND-02 宽限秒数（覆盖 Clash 热重载落定 + 1s 雷达采样滞后）
pub const INTERNAL_RELOAD_GRACE_SECS: u64 = 10;

/// 最近一次修复事务结束时刻（仅用于宽限窗口判定）
static FIX_TX_LAST_END: OnceLock<Mutex<Option<Instant>>> = OnceLock::new();

fn fix_tx_end_slot() -> &'static Mutex<Option<Instant>> {
    FIX_TX_LAST_END.get_or_init(|| Mutex::new(None))
}

/// 纯函数：修复事务进行中，或事务结束后 `grace` 内，视为软件内部热重载豁免窗口
pub fn internal_reload_window_open(tx_active: bool, since_tx_end: Option<Duration>, grace: Duration) -> bool {
    tx_active || since_tx_end.is_some_and(|d| d <= grace)
}

/// ND-02 豁免判定：本工具 `fix_preflight_item` / `one_click_fix_all` 写入 Script.js 并热重载 Clash 期间
/// （含事务结束后的短宽限），`Claude-Fixed` 的瞬时抖动不是外部偷换，绝不触发告警/热熔断。
/// 豁免只跳过裁决，不覆写基线；节点是否恢复为锁定节点仍由 `maybe_spawn_reconcile` 对账切回并校验，
/// 宽限结束后任何仍与锁定值不符的跳变会重新受 ND-02 监测。
pub fn is_internal_reload_exempt() -> bool {
    let tx_active = FIX_RELOAD_TX_ACTIVE.load(Ordering::SeqCst);
    let since_end = fix_tx_end_slot().lock().ok().and_then(|g| g.map(|t| t.elapsed()));
    let since_fallback = temporary_fallback_slot().lock().ok().and_then(|g| g.as_ref().map(|(_, t)| t.elapsed()));
    let effective_since = match (since_end, since_fallback) { (Some(a), Some(b)) => Some(a.min(b)), (a, b) => a.or(b) };
    internal_reload_window_open(tx_active, effective_since, Duration::from_secs(INTERNAL_RELOAD_GRACE_SECS))
}

/// 开启修复事务内的节点切换追踪，并按需决定是否同时授予 ND-02 Clash 热重载 10s 宽限（须在持有 `preflight_gate` 时调用）
pub fn begin_fix_node_switch_tx_with_reload_grace(grant_reload_grace: bool) -> FixNodeSwitchTxGuard {
    if let Ok(mut guard) = fix_tx_slot().lock() { *guard = (true, None); }
    FIX_SWITCH_TX_ACTIVE.fetch_add(1, Ordering::SeqCst);
    if grant_reload_grace { FIX_RELOAD_TX_ACTIVE.store(true, Ordering::SeqCst); }
    FixNodeSwitchTxGuard { grant_reload_grace }
}

/// 开启修复事务内的节点切换追踪并授予 Clash 热重载宽限（默认用于 `one_click_fix_all` 与重载类修复）
pub fn begin_fix_node_switch_tx() -> FixNodeSwitchTxGuard { begin_fix_node_switch_tx_with_reload_grace(true) }

/// 读取当前修复事务内已记录的主动切换目标（若存在，优先级高于尚未落盘的磁盘旧锁）
pub fn current_fix_tx_switched_node() -> Option<String> {
    fix_tx_slot().lock().ok().and_then(|g| if g.0 { g.1.clone() } else { None })
}

/// 记录本工具主动把 `Claude-Fixed` 切到 `node_name`（切换前调用）
pub fn record_intentional_node_switch(node_name: &str) {
    if let Ok(mut guard) = intentional_slot().lock() { *guard = Some((node_name.to_string(), Instant::now())); }
    if let Ok(mut tx) = fix_tx_slot().lock() { if tx.0 { tx.1 = Some(node_name.to_string()); } }
}

/// 当主动切换目标节点失败时清理被污染的豁免槽与修复事务记录，避免残余错误目标阻断后续校验或误落盘
pub fn clear_intentional_node_switch_if(node_name: &str) {
    if let Ok(mut guard) = intentional_slot().lock() {
        if guard.as_ref().map(|(n, _)| n.as_str()) == Some(node_name) { *guard = None; }
    }
    if let Ok(mut tx) = fix_tx_slot().lock() {
        if tx.1.as_deref() == Some(node_name) { tx.1 = None; }
    }
}

/// 纯函数：判断同一目标节点的主动切换是否仍在有效窗口（15s 常规 TTL，或修复事务/宽限复核期且距事务结束 ≤ 60s）
pub(crate) fn is_intentional_switch_within_window(
    elapsed: Duration, tx_active: bool, since_tx_end: Option<Duration>,
) -> bool {
    if elapsed <= Duration::from_secs(15) { return true; }
    if tx_active { return elapsed <= Duration::from_secs(60); }
    since_tx_end.is_some_and(|after| {
        elapsed >= after && after <= Duration::from_secs(INTERNAL_RELOAD_GRACE_SECS + 5) && elapsed.saturating_sub(after) <= Duration::from_secs(60)
    })
}

pub fn is_recent_intentional_node_switch(node_name: &str) -> bool {
    let elapsed = match intentional_slot().lock() {
        Ok(g) => match *g { Some((ref t, ts)) if t == node_name => ts.elapsed(), _ => return false },
        Err(_) => return false,
    };
    let tx_active = FIX_SWITCH_TX_ACTIVE.load(Ordering::SeqCst) > 0
        || FIX_RELOAD_TX_ACTIVE.load(Ordering::SeqCst);
    let sw_end = match fix_switch_tx_end_slot().lock() { Ok(g) => g.map(|t| t.elapsed()), Err(_) => None };
    let rl_end = match fix_tx_end_slot().lock() { Ok(g) => g.map(|t| t.elapsed()), Err(_) => None };
    let since_end = match (sw_end, rl_end) { (Some(a), Some(b)) => Some(a.min(b)), (a, b) => a.or(b) };
    is_intentional_switch_within_window(elapsed, tx_active, since_end)
}

/// B2：登记临时恢复/回退节点（仅用于豁免 ND-02 / 漂移短时告警，绝不改写主动切换槽与修复事务槽，禁止改锁）
pub fn record_temporary_fallback_restore(node_name: &str) {
    if let Ok(mut guard) = temporary_fallback_slot().lock() { *guard = Some((node_name.to_string(), Instant::now())); }
}

/// 临时恢复切换失败时清理豁免槽
pub fn clear_temporary_fallback_restore_if(node_name: &str) {
    if let Ok(mut guard) = temporary_fallback_slot().lock() {
        if guard.as_ref().map(|(n, _)| n.as_str()) == Some(node_name) { *guard = None; }
    }
}

/// 判断目标节点是否处于 15s 临时恢复回退告警豁免窗口（绝不用于改锁）
pub fn is_recent_temporary_fallback_restore(node_name: &str) -> bool {
    match temporary_fallback_slot().lock() {
        Ok(g) => matches!(*g, Some((ref t, ts)) if t == node_name && ts.elapsed() <= Duration::from_secs(15)),
        Err(_) => false,
    }
}

/// 判断目标节点是否处于告警豁免窗口（包含主动切换与临时回退，严禁用于改锁决策）
pub fn is_recent_alert_exempt_node_switch(node_name: &str) -> bool {
    is_recent_intentional_node_switch(node_name) || is_recent_temporary_fallback_restore(node_name)
}

pub fn is_any_recent_intentional_node_switch() -> bool {
    let intentional = intentional_slot()
        .lock()
        .ok()
        .and_then(|g| g.as_ref().map(|(_, ts)| ts.elapsed() <= Duration::from_secs(18)))
        .unwrap_or(false);
    let fallback = temporary_fallback_slot()
        .lock()
        .ok()
        .and_then(|g| g.as_ref().map(|(_, ts)| ts.elapsed() <= Duration::from_secs(18)))
        .unwrap_or(false);
    intentional || fallback
}

/// 锁定节点对账决策
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeLockDecision {
    /// 无需处理（已一致 / 深测临时切换中 / 当前节点为空或无效且无可恢复锁定）
    Keep,
    /// 本工具主动切换或首次建立基线：锁定值跟随当前节点
    AdoptCurrent,
    /// 外部漂移且锁定节点仍在订阅内可用：切回锁定节点
    RestoreLocked(String),
    /// 锁定节点已不在订阅或落入禁区：保留锁定值不覆盖，仅提醒用户重新选择
    LockedUnavailable(String),
}

fn is_adoptable_node(name: &str) -> bool {
    !is_unsafe_mihomo_terminal_node(name)
}

/// 纯函数：根据锁定值、`Claude-Fixed` 当前节点、组内候选与锁定节点测速连通性，决定对账动作。
/// `locked_reachable`：
/// - `None`：尚未执行网络测速（仅做静态候选判定）；
/// - `Some(true)`：锁定节点延迟探测通过，允许切回；
/// - `Some(false)`：锁定节点已失效/测速超时，转入 `LockedUnavailable` 提醒而不反复切回。
pub fn decide_node_lock_with_health(
    locked: Option<&str>,
    current: &str,
    group_all: &[String],
    intentional_current: bool,
    deep_audit_running: bool,
    locked_reachable: Option<bool>,
) -> NodeLockDecision {
    let current = current.trim();
    if deep_audit_running || current.is_empty() {
        return NodeLockDecision::Keep;
    }
    let locked = locked.map(str::trim).filter(|s| !s.is_empty());
    if locked == Some(current) {
        return NodeLockDecision::Keep;
    }
    if intentional_current || locked.is_none() {
        return if is_adoptable_node(current) {
            NodeLockDecision::AdoptCurrent
        } else {
            NodeLockDecision::Keep
        };
    }
    let locked = locked.unwrap_or_default();
    if is_adoptable_node(locked)
        && group_all.iter().any(|n| n == locked)
        && locked_reachable != Some(false)
    {
        NodeLockDecision::RestoreLocked(locked.to_string())
    } else {
        NodeLockDecision::LockedUnavailable(locked.to_string())
    }
}

/// 纯函数：根据锁定值、`Claude-Fixed` 当前节点与组内候选，决定静态对账动作
pub fn decide_node_lock(
    locked: Option<&str>,
    current: &str,
    group_all: &[String],
    intentional_current: bool,
    deep_audit_running: bool,
) -> NodeLockDecision {
    decide_node_lock_with_health(
        locked,
        current,
        group_all,
        intentional_current,
        deep_audit_running,
        None,
    )
}

/// 切回锁定节点前的连通性探测 URL（Mihomo `/proxies/{name}/delay`）
const LOCKED_NODE_PROBE_URL: &str = "http://cp.cloudflare.com/generate_204";
/// 切回锁定节点前的延迟探测超时（3 秒）
const LOCKED_NODE_PROBE_TIMEOUT_MS: u32 = 3_000;
/// 锁定节点测速失败后的探测冷却窗口（60 秒，避免死节点每 8 秒重复发起 3s 测速）
const PROBE_FAIL_COOLDOWN: Duration = Duration::from_secs(60);
/// `node_lock:restored` 通知对同一组 `(漂移节点, 锁定节点)` 的去重冷却窗口（10 分钟）
const RESTORED_NOTICE_COOLDOWN: Duration = Duration::from_secs(10 * 60);

/// 纯函数：判断 `(target, current)` 是否仍处于锁定节点探测失败冷却窗口内
pub fn is_probe_in_failure_cooldown(
    history: &mut HashMap<(String, String), Instant>,
    target: &str,
    current: &str,
    now: Instant,
) -> bool {
    history.retain(|_, ts| now.saturating_duration_since(*ts) < PROBE_FAIL_COOLDOWN);
    let key = (target.trim().to_string(), current.trim().to_string());
    history.contains_key(&key)
}

fn record_probe_failure(
    history: &mut HashMap<(String, String), Instant>,
    target: &str,
    current: &str,
    now: Instant,
) {
    history.retain(|_, ts| now.saturating_duration_since(*ts) < PROBE_FAIL_COOLDOWN);
    if history.len() >= 32 {
        history.clear();
    }
    history.insert((target.trim().to_string(), current.trim().to_string()), now);
}

fn failed_probe_history() -> &'static Mutex<HashMap<(String, String), Instant>> {
    static HISTORY: OnceLock<Mutex<HashMap<(String, String), Instant>>> = OnceLock::new();
    HISTORY.get_or_init(|| Mutex::new(HashMap::new()))
}

/// 纯函数：判定同一组 `(drifted, target)` 的 `node_lock:restored` 通知是否允许弹出（10 分钟内仅弹一次）
pub fn should_emit_restored_notice(
    history: &mut HashMap<(String, String), Instant>,
    drifted: &str,
    target: &str,
    now: Instant,
) -> bool {
    history.retain(|_, ts| now.saturating_duration_since(*ts) < RESTORED_NOTICE_COOLDOWN);
    let key = (drifted.trim().to_string(), target.trim().to_string());
    if history.contains_key(&key) {
        return false;
    }
    if history.len() >= 32 {
        history.clear();
    }
    history.insert(key, now);
    true
}

fn restored_notice_history() -> &'static Mutex<HashMap<(String, String), Instant>> {
    static HISTORY: OnceLock<Mutex<HashMap<(String, String), Instant>>> = OnceLock::new();
    HISTORY.get_or_init(|| Mutex::new(HashMap::new()))
}

/// 两次真实对账之间的最小间隔（防雷达每拍重复拉取节点表）
const RECONCILE_MIN_INTERVAL_MS: u64 = 8_000;
/// 预检闸门被占用时的快速重试间隔
const RECONCILE_BUSY_RETRY_MS: u64 = 2_000;

fn last_attempt_ms() -> &'static AtomicU64 {
    static LAST: OnceLock<AtomicU64> = OnceLock::new();
    LAST.get_or_init(|| AtomicU64::new(0))
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// 过滤出可采纳的合规非禁区候选节点列表
pub fn filter_adoptable_nodes(all: &[String]) -> Vec<String> {
    all.iter().filter(|n| is_adoptable_node(n)).cloned().collect()
}

/// 纯函数：在用户锁定节点与回退候选之间按优先级选出首个合规且（若提供候选表）在表中的节点
pub fn select_locked_or_fallback(
    saved_lock: Option<&str>,
    fallback: Option<&str>,
    allowed: Option<&[String]>,
) -> Option<String> {
    [saved_lock, fallback]
        .into_iter()
        .flatten()
        .map(str::trim)
        .find(|n| is_adoptable_node(n) && allowed.map(|all| all.iter().any(|a| a == n)).unwrap_or(true))
        .map(str::to_string)
}

/// 读取持久化锁定节点并优先于回退节点返回合规目标（若正处于修复事务中已主动切换，优先保留事务内新节点，防串行修复反切旧磁盘锁）
pub fn pick_locked_or_fallback_node(
    fallback: Option<&str>,
    allowed: Option<&[String]>,
) -> Option<String> {
    if let Some(tx_node) = current_fix_tx_switched_node() {
        if let Some(chosen) = select_locked_or_fallback(Some(&tx_node), fallback, allowed) {
            return Some(chosen);
        }
    }
    let saved_lock =
        crate::config::load_config(&crate::config::default_config_path()).locked_node_for_ip;
    select_locked_or_fallback(saved_lock.as_deref(), fallback, allowed)
}

/// DNS 热重载后恢复合规节点：拉取当前 `Claude-Fixed.all` 作为白名单，优先保留修复事务内新节点或持久化锁定值，失败自动清豁免槽并临时回退 `prev_selected`（B2：临时回退只豁免告警、绝不改锁或覆写 profiles.yaml）
pub async fn restore_node_after_dns_reload(
    ep: &crate::mihomo::MihomoEndpoint,
    prev_selected: Option<&str>,
) {
    let allowed = crate::mihomo::fetch_proxies_raw(ep)
        .await
        .inspect_err(|e| lock_fail("restore_after_dns_reload_failed", "fetch_proxies", e))
        .ok()
        .and_then(|p| crate::mihomo::extract_proxy_group(&p, "Claude-Fixed"))
        .map(|g| g.all);
    if let Some(target) = pick_locked_or_fallback_node(prev_selected, allowed.as_deref()) {
        if let Err(e) = crate::preflight::sync_clash_selection_everywhere(ep, &target).await {
            lock_fail("restore_after_dns_reload_failed", "switch_target", &e);
            if let Some(prev) = prev_selected.filter(|p| *p != target) {
                // B2：回退到 prev 仅作临时恢复（只豁免告警，绝不写主动切换槽或覆写 profiles.yaml 改锁）
                record_temporary_fallback_restore(prev);
                if let Err(e2) = crate::mihomo::select_proxy_in_group(ep, "Claude-Fixed", prev).await {
                    lock_fail("restore_after_dns_reload_failed", "switch_prev", &e2);
                    clear_temporary_fallback_restore_if(prev);
                }
            }
        }
    }
}

/// 深度核验结束/中止后恢复节点：拉取 `Claude-Fixed.all` 校验有效锁定值（防止把启动前外部漂移节点覆写成锁定值），失败自动清豁免槽并临时回退 `original_node`（B2：临时回退只豁免告警、绝不改锁）
pub async fn restore_node_after_deep_audit(
    ep: &crate::mihomo::MihomoEndpoint,
    original_node: &str,
) {
    let allowed = crate::mihomo::fetch_proxies_raw(ep)
        .await
        .inspect_err(|e| lock_fail("restore_after_deep_audit_failed", "fetch_proxies", e))
        .ok()
        .and_then(|p| crate::mihomo::extract_proxy_group(&p, "Claude-Fixed"))
        .map(|g| g.all);
    let target = pick_locked_or_fallback_node(Some(original_node), allowed.as_deref())
        .unwrap_or_else(|| original_node.to_string());
    record_intentional_node_switch(&target);
    if let Err(e) = crate::mihomo::select_proxy_in_group(ep, "Claude-Fixed", &target).await {
        lock_fail("restore_after_deep_audit_failed", "select_target", &e);
        clear_intentional_node_switch_if(&target);
        if target != original_node {
            record_temporary_fallback_restore(original_node);
            if let Err(e) = crate::mihomo::select_proxy_in_group(ep, "Claude-Fixed", original_node).await {
                lock_fail("restore_after_deep_audit_failed", "select_original", &e);
                clear_temporary_fallback_restore_if(original_node);
            }
        }
    }
}

/// 纯函数：判断当前守卫冻结/恢复态是否必须屏蔽后台节点对账，避免与熔断、事务锁、深度测速或唤醒窗并发冲突
pub fn is_reconcile_blocked_by_guard_state(
    deep_audit_running: bool,
    killswitch_active: bool,
    kill_hold_tx_locked: bool,
    wake_recovery_active: bool,
) -> bool {
    deep_audit_running || killswitch_active || kill_hold_tx_locked || wake_recovery_active
}

fn guard_blocks_reconcile(st: &crate::state::AppState) -> bool {
    let ks_active = st.killswitch.read().map(|k| k.active).unwrap_or(true);
    let tx_locked = st
        .kill_hold
        .read()
        .map(|h| h.is_active_at(Instant::now()))
        .unwrap_or(true);
    let (deep, wake) = (crate::mihomo::is_deep_audit_running(), crate::killswitch::is_wake_recovery_active());
    let blocked = is_reconcile_blocked_by_guard_state(deep, ks_active, tx_locked, wake);
    if blocked {
        obs::note(
            "INFO", "node_lock", "reconcile_blocked", &format!("{deep}|{ks_active}|{tx_locked}|{wake}"), None,
            "节点对账被守卫态屏蔽",
            Some(serde_json::json!({ "deepAudit": deep, "killswitchActive": ks_active, "killHoldTx": tx_locked, "wakeRecovery": wake })),
        );
    }
    blocked
}

/// 当修复事务（单项修复或一键处理）内发生过本工具主动切换合规节点时，在仍持有 `preflight_gate` 期间无条件同步落盘锁定值，
/// 完全不依赖 15s 墙钟 TTL，彻底消除弱网/多步修复耗时超 15 秒后被后台对账抢回旧故障节点的竞态。
pub fn commit_intentional_lock_if_recent(
    app: Option<&AppHandle>,
    st: &crate::state::AppState,
    current_node: &str,
) {
    let tx_switched = current_fix_tx_switched_node();
    let cur = current_node.trim();
    let target = tx_switched
        .as_deref()
        .map(str::trim)
        .filter(|n| is_adoptable_node(n))
        .or_else(|| {
            if is_adoptable_node(cur) && is_recent_intentional_node_switch(cur) {
                Some(cur)
            } else {
                None
            }
        });
    let Some(target) = target else {
        return;
    };
    let already_same = st
        .config
        .read()
        .ok()
        .and_then(|c| c.locked_node_for_ip.clone())
        .as_deref()
        == Some(target);
    if !already_same {
        adopt_current_as_lock(app, st, target);
    }
}

/// 雷达每拍调用：`Claude-Fixed` 当前节点与锁定值不一致时（节流）派发后台对账任务；一致或处于冻结/恢复/深测态时零开销返回
pub fn maybe_spawn_reconcile(app: &AppHandle, current_node: &str) {
    let current = current_node.trim();
    if current.is_empty() {
        return;
    }
    let Some(state) = app.try_state::<crate::state::AppState>() else {
        return;
    };
    if guard_blocks_reconcile(&state) {
        return;
    }
    let locked = state
        .config
        .read()
        .ok()
        .and_then(|c| c.locked_node_for_ip.clone());
    // 尚无锁定值时由体检基线落盘流程负责首次建立，此处不介入
    let Some(locked) = locked else {
        return;
    };
    if locked.trim() == current {
        return;
    }
    let now = now_ms();
    if now.saturating_sub(last_attempt_ms().load(Ordering::SeqCst)) < RECONCILE_MIN_INTERVAL_MS {
        return;
    }
    last_attempt_ms().store(now, Ordering::SeqCst);
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        reconcile_locked_node(&app).await;
    });
}

/// 上一次已提醒过的「锁定节点不可用」组合（锁定值, 当前节点），避免节流周期内重复刷日志与通知
fn last_unavailable_notice() -> &'static Mutex<Option<(String, String)>> {
    static LAST: OnceLock<Mutex<Option<(String, String)>>> = OnceLock::new();
    LAST.get_or_init(|| Mutex::new(None))
}

async fn reconcile_locked_node(app: &AppHandle) {
    let Some(st) = app.try_state::<crate::state::AppState>() else {
        return;
    };
    let (ep, probe_candidate) = {
        // 阶段 1：短持 preflight_gate 读取初始静态决策，绝不持锁等待 3s 网络探测
        let Ok(_gate) = st.preflight_gate.try_lock() else {
            let retry_at =
                now_ms().saturating_sub(RECONCILE_MIN_INTERVAL_MS - RECONCILE_BUSY_RETRY_MS);
            last_attempt_ms().store(retry_at, Ordering::SeqCst);
            return;
        };
        if guard_blocks_reconcile(&st) {
            return;
        }
        let Some(ep) = crate::mihomo::discover_endpoint().await else {
            lock_skip("no_endpoint", "未发现 Mihomo 端点，本轮节点对账跳过");
            return;
        };
        let proxies = match crate::mihomo::fetch_proxies_raw(&ep).await {
            Ok(p) => p,
            Err(e) => {
                lock_fail("reconcile_failed", "fetch_proxies_phase1", &e);
                return;
            }
        };
        let Some(group) = crate::mihomo::extract_proxy_group(&proxies, "Claude-Fixed") else {
            lock_skip("no_group", "代理列表中无 Claude-Fixed 组，本轮节点对账跳过");
            return;
        };
        let locked = st
            .config
            .read()
            .ok()
            .and_then(|c| c.locked_node_for_ip.clone());
        let initial_decision = decide_node_lock(
            locked.as_deref(),
            &group.now,
            &group.all,
            is_recent_intentional_node_switch(&group.now),
            crate::mihomo::is_deep_audit_running(),
        );
        match initial_decision {
            NodeLockDecision::Keep => return,
            NodeLockDecision::AdoptCurrent => {
                adopt_current_as_lock(Some(app), &st, &group.now);
                return;
            }
            NodeLockDecision::LockedUnavailable(target) => {
                notify_locked_unavailable(app, &st, &group.now, &target, false);
                return;
            }
            NodeLockDecision::RestoreLocked(candidate) => {
                // 同一 (锁定节点, 当前节点) 60s 内已测速失败则直接跳过重复 3s 探测
                let in_cooldown = failed_probe_history()
                    .lock()
                    .map(|mut h| {
                        is_probe_in_failure_cooldown(&mut h, &candidate, &group.now, Instant::now())
                    })
                    .unwrap_or(false);
                if in_cooldown {
                    lock_skip("probe_cooldown", "同一 (锁定节点, 当前节点) 60s 内已测速失败，跳过重复探测");
                    return;
                }
                (ep, candidate)
            }
        }
    };

    // 阶段 2（无锁）：切回前对锁定节点做 3s Mihomo `/proxies/{name}/delay` 连通性探测，不阻塞前台体检/修复
    let probe_ok = crate::mihomo::probe_node_delay_via_mihomo(
        &ep,
        &probe_candidate,
        LOCKED_NODE_PROBE_URL,
        LOCKED_NODE_PROBE_TIMEOUT_MS,
        "204",
    )
    .await
    .is_some();
    if !probe_ok {
        obs::failure("node_lock", "locked_node_probe_failed", "probe_unreachable", "", None, "锁定节点连通性测速失败/超时（3s 204 探测无响应）");
    }

    // 阶段 3：重新获取 preflight_gate，二次复核熔断/唤醒态并重读最新配置与组状态，杜绝 3s 窗口 TOCTOU 竞态
    let Ok(_gate) = st.preflight_gate.try_lock() else {
        return;
    };
    if guard_blocks_reconcile(&st) {
        return;
    }
    let proxies = match crate::mihomo::fetch_proxies_raw(&ep).await {
        Ok(p) => p,
        Err(e) => {
            lock_fail("reconcile_failed", "fetch_proxies_phase3", &e);
            return;
        }
    };
    let Some(group) = crate::mihomo::extract_proxy_group(&proxies, "Claude-Fixed") else {
        lock_skip("no_group_phase3", "复核阶段代理列表中无 Claude-Fixed 组，探测结论作废");
        return;
    };
    let locked = st
        .config
        .read()
        .ok()
        .and_then(|c| c.locked_node_for_ip.clone());
    // 若 3s 探测期间锁定值已变更为其他节点，本次探测结论作废，等待下轮重新评估
    if locked.as_deref().map(str::trim) != Some(probe_candidate.as_str()) {
        lock_skip("lock_changed", "探测期间锁定值已变更，本次探测结论作废");
        return;
    }
    let final_decision = decide_node_lock_with_health(
        locked.as_deref(),
        &group.now,
        &group.all,
        is_recent_intentional_node_switch(&group.now),
        crate::mihomo::is_deep_audit_running(),
        Some(probe_ok),
    );
    match final_decision {
        NodeLockDecision::RestoreLocked(target) => {
            if let Ok(mut h) = failed_probe_history().lock() {
                h.remove(&(target.clone(), group.now.clone()));
            }
            restore_locked_node(app, &st, &ep, &group.now, &target).await;
        }
        NodeLockDecision::LockedUnavailable(target) => {
            if !probe_ok {
                if let Ok(mut h) = failed_probe_history().lock() {
                    record_probe_failure(&mut h, &target, &group.now, Instant::now());
                }
            }
            notify_locked_unavailable(app, &st, &group.now, &target, !probe_ok);
        }
        NodeLockDecision::Keep => {}
        NodeLockDecision::AdoptCurrent => adopt_current_as_lock(Some(app), &st, &group.now),
    }
}

fn adopt_current_as_lock(
    app: Option<&AppHandle>,
    st: &crate::state::AppState,
    current: &str,
) {
    match crate::config::tx::mutate_config_and_save(
        &st.config,
        &st.config_path,
        "adopt_current_as_lock",
        |cfg| {
            let next_node = Some(current.to_string());
            if cfg.locked_node_for_ip == next_node && cfg.locked_landing_ip.is_none() {
                return (false, ());
            }
            cfg.locked_node_for_ip = next_node;
            cfg.locked_landing_ip = None;
            (true, ())
        },
    ) {
        Ok((Some(updated_cfg), ())) => {
            crate::mihomo::reset_node_drift_history(current);
            if let Some(ah) = app {
                crate::cmd_obs::swallow(
                    "node_lock",
                    "adopt_current_as_lock",
                    "guard://config-changed",
                    ah.emit("guard://config-changed", updated_cfg),
                );
            }
            crate::logger::log_info(
                "node_lock",
                format!("本工具主动切换节点，锁定值已跟随更新为「{current}」"),
            );
        }
        Ok((None, ())) => {}
        Err(e) => {
            obs::failure(
                "node_lock",
                "adopt_lock_save_failed",
                obs::classify(&e),
                "",
                None,
                format!("锁定值写盘失败，已保持内存原值: {e}"),
            );
        }
    }
}

async fn restore_locked_node(
    app: &AppHandle,
    st: &crate::state::AppState,
    ep: &crate::mihomo::MihomoEndpoint,
    drifted: &str,
    target: &str,
) {
    // sync_clash_selection_everywhere 内部先切 Claude-Fixed，失败即直接返回 Err（绝不误写 profiles.yaml、不掐连接、不弹假恢复通知）
    if let Err(err) = crate::preflight::sync_clash_selection_everywhere(ep, target).await {
        lock_fail("restore_locked_failed", "sync_selection", &err);
        crate::logger::log_warn(
            "node_lock",
            format!("尝试将 Claude-Fixed 从「{drifted}」切回锁定节点「{target}」失败，已保留现场等待下次重试: {err}"),
        );
        if let Ok(cfg) = st.config.read().map(|c| c.clone()) {
            if cfg.telemetry_tool_diag_enabled {
                let snap = st.snapshot.snapshot_clone();
                let tev = crate::telemetry::diag_trail::build_node_lock_restore_failed_event(
                    drifted,
                    target,
                    &err,
                    &snap.region_code,
                    chrono::Utc::now(),
                );
                let api_ep = crate::telemetry::telemetry_api_endpoint();
                let inst = crate::telemetry::anonymous_install_short_id();
                tauri::async_runtime::spawn(async move {
                    crate::telemetry::flush_telemetry_events_if_enabled(
                        &cfg,
                        api_ep.as_deref(),
                        &inst,
                        &snap,
                        &[],
                        vec![tev],
                    )
                    .await;
                });
            }
        }
        return;
    }
    if let Ok(cfg) = st.config.read().map(|c| c.clone()) {
        if cfg.telemetry_tool_diag_enabled {
            let snap = st.snapshot.snapshot_clone();
            let api_ep = crate::telemetry::telemetry_api_endpoint();
            let inst = crate::telemetry::anonymous_install_short_id();
            tauri::async_runtime::spawn(async move {
                let now_unix = chrono::Utc::now().timestamp();
                let cfg_for_ledger = cfg.clone();
                let evs = tokio::task::spawn_blocking(move || {
                    crate::telemetry::incidents::collect_resolved_incident_for_single_tag(
                        &cfg_for_ledger,
                        "node_lock",
                        crate::telemetry::incidents::ResolutionTriggerSource::AutoFix,
                        now_unix,
                    )
                })
                .await
                .unwrap_or_default(); // swallow-ok: spawn_blocking 线程取消/异常时回退空列表
                if !evs.is_empty() {
                    crate::telemetry::flush_telemetry_events_if_enabled(
                        &cfg,
                        api_ep.as_deref(),
                        &inst,
                        &snap,
                        &[],
                        evs,
                    )
                    .await;
                }
            });
        }
    }
    let closed =
        crate::killswitch::close_all_live_claude_connections_except_node_on(ep, Some(target)).await;
    if let Ok(mut slot) = last_unavailable_notice().lock() {
        *slot = None;
    }
    crate::logger::log_warn(
        "node_lock",
        format!(
            "Claude-Fixed 被外部改为「{drifted}」，已自动切回锁定节点「{target}」（掐断旧节点残留连接 {closed} 条）"
        ),
    );
    let emit_alert = restored_notice_history()
        .lock()
        .map(|mut h| should_emit_restored_notice(&mut h, drifted, target, Instant::now()))
        .unwrap_or(true);
    if emit_alert {
        crate::dispatch_native_alert(
            app,
            st,
            "node_lock:restored",
            false,
            "已恢复你锁定的节点",
            &format!(
                "Claude-Fixed 被 Clash 重启/订阅更新/外部切换改成了「{drifted}」，已自动切回你锁定的「{target}」。如需更换节点，请在 FD「节点流量」页切换锁定。"
            ),
        );
    }
}

fn notify_locked_unavailable(
    app: &AppHandle,
    st: &crate::state::AppState,
    current: &str,
    target: &str,
    failed_health_probe: bool,
) {
    let pair = (target.to_string(), current.to_string());
    if let Ok(mut slot) = last_unavailable_notice().lock() {
        if slot.as_ref() == Some(&pair) {
            return;
        }
        *slot = Some(pair);
    }
    let reason = if failed_health_probe {
        "连通性测速失败/超时（可能已失效）"
    } else {
        "已不在当前订阅中或被判为禁区"
    };
    crate::logger::log_warn(
        "node_lock",
        format!("锁定节点「{target}」{reason}，Claude-Fixed 当前为「{current}」，暂不切回并保留锁定值待用户重新选择"),
    );
    crate::dispatch_native_alert(
        app,
        st,
        "node_lock:unavailable",
        false,
        "锁定节点不可用",
        &format!(
            "你锁定的「{target}」{reason}，已保持当前节点「{current}」不强行切回。请在 FD「节点流量」页重新选择并锁定节点。"
        ),
    );
}

#[cfg(test)]
#[path = "node_lock_tests.rs"]
mod tests;
