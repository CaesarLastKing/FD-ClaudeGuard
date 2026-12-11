//! 锁定节点唯一真源（`AppConfig.locked_node_for_ip`）对账引擎。
//!
//! 用户在 FD 内「切换锁定」写入的节点是 `Claude-Fixed` 的唯一权威选择：
//! - Clash Verge 重启 / 订阅刷新 / 外部手动切换导致 `Claude-Fixed` 偏离锁定节点时，自动切回锁定节点并提醒；
//! - 绝不把漂移后的节点反向写成新的锁定值，仅本工具主动切换（含一键修复换节点）或首次建立基线时才更新锁定值；
//! - 锁定节点已不在订阅或落入禁区时保留锁定值不覆盖，仅提醒用户重新选择。

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tauri::{AppHandle, Manager};

use crate::mihomo::is_blocked_node_name;

/// 本工具内显式主动切换的目标节点与时间戳（15 秒内视为合法切换，豁免 ND-02 偷换告警并允许锁定值跟随）
static LAST_INTENTIONAL_NODE_SWITCH: OnceLock<Mutex<Option<(String, Instant)>>> = OnceLock::new();
/// 修复事务内（`fix_preflight_item` / `one_click_fix_all` 持 `preflight_gate` 期间）主动切换记录（不依赖 15s 短 TTL）：
/// `(in_fix_tx, switched_node)`，确保弱网/多项修复+复测超 15 秒时仍确定性落盘且串行步骤间不会反切回旧磁盘锁
static FIX_TX_NODE_SWITCH: OnceLock<Mutex<(bool, Option<String>)>> = OnceLock::new();

fn intentional_slot() -> &'static Mutex<Option<(String, Instant)>> {
    LAST_INTENTIONAL_NODE_SWITCH.get_or_init(|| Mutex::new(None))
}

fn fix_tx_slot() -> &'static Mutex<(bool, Option<String>)> {
    FIX_TX_NODE_SWITCH.get_or_init(|| Mutex::new((false, None)))
}

/// 修复事务作用域守卫（Drop 自动复位，防异常/提前返回残留状态）
pub struct FixNodeSwitchTxGuard;

impl Drop for FixNodeSwitchTxGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = fix_tx_slot().lock() {
            *guard = (false, None);
        }
    }
}

/// 开启修复事务内的节点切换追踪（须在持有 `preflight_gate` 时调用）
pub fn begin_fix_node_switch_tx() -> FixNodeSwitchTxGuard {
    if let Ok(mut guard) = fix_tx_slot().lock() {
        *guard = (true, None);
    }
    FixNodeSwitchTxGuard
}

/// 读取当前修复事务内已记录的主动切换目标（若存在，优先级高于尚未落盘的磁盘旧锁）
pub fn current_fix_tx_switched_node() -> Option<String> {
    fix_tx_slot()
        .lock()
        .ok()
        .and_then(|g| if g.0 { g.1.clone() } else { None })
}

/// 记录本工具主动把 `Claude-Fixed` 切到 `node_name`（切换前调用）
pub fn record_intentional_node_switch(node_name: &str) {
    if let Ok(mut guard) = intentional_slot().lock() {
        *guard = Some((node_name.to_string(), Instant::now()));
    }
    if let Ok(mut tx) = fix_tx_slot().lock() {
        if tx.0 {
            tx.1 = Some(node_name.to_string());
        }
    }
}

/// 当主动切换目标节点失败时清理被污染的豁免槽与修复事务记录，避免残余错误目标阻断后续校验或误落盘
pub fn clear_intentional_node_switch_if(node_name: &str) {
    if let Ok(mut guard) = intentional_slot().lock() {
        if guard.as_ref().map(|(n, _)| n.as_str()) == Some(node_name) {
            *guard = None;
        }
    }
    if let Ok(mut tx) = fix_tx_slot().lock() {
        if tx.1.as_deref() == Some(node_name) {
            tx.1 = None;
        }
    }
}

pub fn is_recent_intentional_node_switch(node_name: &str) -> bool {
    if let Ok(guard) = intentional_slot().lock() {
        if let Some((ref target, ts)) = *guard {
            return target == node_name && ts.elapsed() <= Duration::from_secs(15);
        }
    }
    false
}

pub fn is_any_recent_intentional_node_switch() -> bool {
    if let Ok(guard) = intentional_slot().lock() {
        if let Some((_, ts)) = *guard {
            return ts.elapsed() <= Duration::from_secs(18);
        }
    }
    false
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
    let n = name.trim();
    !n.is_empty()
        && !is_blocked_node_name(n)
        && !n.eq_ignore_ascii_case("DIRECT")
        && !n.eq_ignore_ascii_case("REJECT")
        && !n.eq_ignore_ascii_case("REJECT-DROP")
        && !n.eq_ignore_ascii_case("COMPATIBLE")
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

/// DNS 热重载后恢复合规节点：拉取当前 `Claude-Fixed.all` 作为白名单，优先保留修复事务内新节点或持久化锁定值，失败自动清豁免槽并回退 `prev_selected`
pub async fn restore_node_after_dns_reload(
    ep: &crate::mihomo::MihomoEndpoint,
    prev_selected: Option<&str>,
) {
    let allowed = crate::mihomo::fetch_proxies_raw(ep)
        .await
        .ok()
        .and_then(|p| crate::mihomo::extract_proxy_group(&p, "Claude-Fixed"))
        .map(|g| g.all);
    if let Some(target) = pick_locked_or_fallback_node(prev_selected, allowed.as_deref()) {
        if crate::preflight::sync_clash_selection_everywhere(ep, &target)
            .await
            .is_err()
        {
            if let Some(prev) = prev_selected.filter(|p| *p != target) {
                let _ = crate::preflight::sync_clash_selection_everywhere(ep, prev).await;
            }
        }
    }
}

/// 深度核验结束/中止后恢复节点：拉取 `Claude-Fixed.all` 校验有效锁定值（防止把启动前外部漂移节点覆写成锁定值），失败自动清豁免槽并回退 `original_node`
pub async fn restore_node_after_deep_audit(
    ep: &crate::mihomo::MihomoEndpoint,
    original_node: &str,
) {
    let allowed = crate::mihomo::fetch_proxies_raw(ep)
        .await
        .ok()
        .and_then(|p| crate::mihomo::extract_proxy_group(&p, "Claude-Fixed"))
        .map(|g| g.all);
    let target = pick_locked_or_fallback_node(Some(original_node), allowed.as_deref())
        .unwrap_or_else(|| original_node.to_string());
    record_intentional_node_switch(&target);
    if crate::mihomo::select_proxy_in_group(ep, "Claude-Fixed", &target)
        .await
        .is_err()
    {
        clear_intentional_node_switch_if(&target);
        if target != original_node {
            record_intentional_node_switch(original_node);
            if crate::mihomo::select_proxy_in_group(ep, "Claude-Fixed", original_node)
                .await
                .is_err()
            {
                clear_intentional_node_switch_if(original_node);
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
    is_reconcile_blocked_by_guard_state(
        crate::mihomo::is_deep_audit_running(),
        ks_active,
        tx_locked,
        crate::killswitch::is_wake_recovery_active(),
    )
}

/// 当修复事务（单项修复或一键处理）内发生过本工具主动切换合规节点时，在仍持有 `preflight_gate` 期间无条件同步落盘锁定值，
/// 完全不依赖 15s 墙钟 TTL，彻底消除弱网/多步修复耗时超 15 秒后被后台对账抢回旧故障节点的竞态。
pub fn commit_intentional_lock_if_recent(st: &crate::state::AppState, current_node: &str) {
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
        adopt_current_as_lock(st, target);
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
            return;
        };
        let Ok(proxies) = crate::mihomo::fetch_proxies_raw(&ep).await else {
            return;
        };
        let Some(group) = crate::mihomo::extract_proxy_group(&proxies, "Claude-Fixed") else {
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
                adopt_current_as_lock(&st, &group.now);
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

    // 阶段 3：重新获取 preflight_gate，二次复核熔断/唤醒态并重读最新配置与组状态，杜绝 3s 窗口 TOCTOU 竞态
    let Ok(_gate) = st.preflight_gate.try_lock() else {
        return;
    };
    if guard_blocks_reconcile(&st) {
        return;
    }
    let Ok(proxies) = crate::mihomo::fetch_proxies_raw(&ep).await else {
        return;
    };
    let Some(group) = crate::mihomo::extract_proxy_group(&proxies, "Claude-Fixed") else {
        return;
    };
    let locked = st
        .config
        .read()
        .ok()
        .and_then(|c| c.locked_node_for_ip.clone());
    // 若 3s 探测期间锁定值已变更为其他节点，本次探测结论作废，等待下轮重新评估
    if locked.as_deref().map(str::trim) != Some(probe_candidate.as_str()) {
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
        NodeLockDecision::AdoptCurrent => adopt_current_as_lock(&st, &group.now),
    }
}

fn adopt_current_as_lock(st: &crate::state::AppState, current: &str) {
    crate::mihomo::reset_node_drift_history(current);
    if let Ok(mut guard) = st.config.write() {
        guard.locked_node_for_ip = Some(current.to_string());
        guard.locked_landing_ip = None;
        let _ = crate::config::save_config(&st.config_path, &guard);
    }
    crate::logger::log_info(
        "node_lock",
        format!("本工具主动切换节点，锁定值已跟随更新为「{current}」"),
    );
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
        crate::logger::log_warn(
            "node_lock",
            format!("尝试将 Claude-Fixed 从「{drifted}」切回锁定节点「{target}」失败，已保留现场等待下次重试: {err}"),
        );
        return;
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
mod tests {
    use super::*;

    fn group(names: &[&str]) -> Vec<String> {
        names.iter().map(|s| s.to_string()).collect()
    }

    const US1: &str = "🇺🇸 UnitedStates 01";
    const US2: &str = "🇺🇸 UnitedStates 02";

    #[test]
    fn external_drift_restores_locked_node_instead_of_adopting() {
        // 实测复现：锁定 02，开机后 Clash 回落到 01，必须切回 02 而不是把锁定值改成 01
        let all = group(&[US1, US2]);
        assert_eq!(
            decide_node_lock(Some(US2), US1, &all, false, false),
            NodeLockDecision::RestoreLocked(US2.to_string())
        );
    }

    #[test]
    fn intentional_switch_inside_fd_updates_lock() {
        let all = group(&[US1, US2]);
        assert_eq!(
            decide_node_lock(Some(US2), US1, &all, true, false),
            NodeLockDecision::AdoptCurrent
        );
    }

    #[test]
    fn consistent_or_deep_audit_is_noop() {
        let all = group(&[US1, US2]);
        assert_eq!(decide_node_lock(Some(US2), US2, &all, false, false), NodeLockDecision::Keep);
        assert_eq!(decide_node_lock(Some(US2), US1, &all, false, true), NodeLockDecision::Keep);
        assert_eq!(decide_node_lock(Some(US2), "", &all, false, false), NodeLockDecision::Keep);
    }

    #[test]
    fn missing_or_blocked_lock_is_never_silently_overwritten() {
        let all = group(&[US1]);
        assert_eq!(
            decide_node_lock(Some(US2), US1, &all, false, false),
            NodeLockDecision::LockedUnavailable(US2.to_string())
        );
        let all_hk = group(&[US1, "🇭🇰香港1|流媒体AI"]);
        assert_eq!(
            decide_node_lock(Some("🇭🇰香港1|流媒体AI"), US1, &all_hk, false, false),
            NodeLockDecision::LockedUnavailable("🇭🇰香港1|流媒体AI".to_string())
        );
    }

    #[test]
    fn first_baseline_adopts_only_valid_nodes() {
        let all = group(&[US1, "DIRECT", "🇭🇰香港1|流媒体AI"]);
        assert_eq!(decide_node_lock(None, US1, &all, false, false), NodeLockDecision::AdoptCurrent);
        assert_eq!(decide_node_lock(None, "DIRECT", &all, false, false), NodeLockDecision::Keep);
        assert_eq!(
            decide_node_lock(None, "🇭🇰香港1|流媒体AI", &all, false, false),
            NodeLockDecision::Keep
        );
        // 主动切到禁区（强制忽略风险）也只保持现状，不会回切旧锁定值与用户抢节点
        assert_eq!(
            decide_node_lock(Some(US2), "🇭🇰香港1|流媒体AI", &all, true, false),
            NodeLockDecision::Keep
        );
    }

    #[test]
    fn drift_to_blocked_or_direct_restores_lock() {
        let all = group(&[US1, US2, "DIRECT"]);
        assert_eq!(
            decide_node_lock(Some(US2), "DIRECT", &all, false, false),
            NodeLockDecision::RestoreLocked(US2.to_string())
        );
    }

    #[test]
    fn intentional_slot_matches_only_target_node() {
        record_intentional_node_switch("node-lock-test-A");
        assert!(is_recent_intentional_node_switch("node-lock-test-A"));
        assert!(!is_recent_intentional_node_switch("node-lock-test-B"));
        assert!(is_any_recent_intentional_node_switch());
    }

    #[test]
    fn select_locked_or_fallback_prefers_valid_lock_and_rejects_direct_or_blocked() {
        let all = group(&[US1, US2, "DIRECT"]);
        assert_eq!(
            select_locked_or_fallback(Some(US2), Some(US1), Some(&all)).as_deref(),
            Some(US2)
        );
        assert_eq!(
            select_locked_or_fallback(Some("🇺🇸 Missing"), Some(US1), Some(&all)).as_deref(),
            Some(US1)
        );
        assert_eq!(
            select_locked_or_fallback(Some("DIRECT"), Some("🇭🇰香港1|流媒体AI"), Some(&all)),
            None
        );
    }

    #[test]
    fn guard_state_blocks_reconcile_during_freeze_or_recovery() {
        assert!(!is_reconcile_blocked_by_guard_state(false, false, false, false));
        assert!(is_reconcile_blocked_by_guard_state(true, false, false, false));
        assert!(is_reconcile_blocked_by_guard_state(false, true, false, false));
        assert!(is_reconcile_blocked_by_guard_state(false, false, true, false));
        assert!(is_reconcile_blocked_by_guard_state(false, false, false, true));
    }

    #[test]
    fn fix_tx_tracks_switched_node_independently_of_ttl_and_clears_on_failure_or_drop() {
        {
            let _tx = begin_fix_node_switch_tx();
            assert_eq!(current_fix_tx_switched_node(), None);
            record_intentional_node_switch(US2);
            assert_eq!(current_fix_tx_switched_node().as_deref(), Some(US2));
            clear_intentional_node_switch_if(US2);
            assert_eq!(current_fix_tx_switched_node(), None);
            assert!(!is_recent_intentional_node_switch(US2));
            record_intentional_node_switch(US1);
            assert_eq!(current_fix_tx_switched_node().as_deref(), Some(US1));
        }
        // Drop 自动清理事务状态
        assert_eq!(current_fix_tx_switched_node(), None);
    }

    #[test]
    fn f8_unreachable_locked_node_does_not_restore_and_healthy_node_restores_normally() {
        let all = group(&[US1, US2]);
        // 锁定节点仍在 group.all 中但测速失效：不得切回，转为 LockedUnavailable 提醒
        assert_eq!(
            decide_node_lock_with_health(Some(US2), US1, &all, false, false, Some(false)),
            NodeLockDecision::LockedUnavailable(US2.to_string())
        );
        // 锁定节点测速正常：照常切回
        assert_eq!(
            decide_node_lock_with_health(Some(US2), US1, &all, false, false, Some(true)),
            NodeLockDecision::RestoreLocked(US2.to_string())
        );
    }

    #[test]
    fn f8_restored_notice_deduplicates_same_pair_for_ten_minutes() {
        let mut history = HashMap::new();
        let t0 = Instant::now();
        assert!(should_emit_restored_notice(&mut history, US1, US2, t0));
        // 同一组 (drifted, target) 在 10 分钟内静默
        assert!(!should_emit_restored_notice(
            &mut history,
            US1,
            US2,
            t0 + Duration::from_secs(599)
        ));
        // 不同漂移节点或不同锁定节点不受影响
        assert!(should_emit_restored_notice(
            &mut history,
            "🇯🇵 Japan 01",
            US2,
            t0 + Duration::from_secs(10)
        ));
        // 满 10 分钟后允许再次弹出
        assert!(should_emit_restored_notice(
            &mut history,
            US1,
            US2,
            t0 + Duration::from_secs(600)
        ));
    }

    #[test]
    fn f8_failed_probe_cooldown_prevents_repeated_dead_node_probing() {
        let mut history = HashMap::new();
        let t0 = Instant::now();
        assert!(!is_probe_in_failure_cooldown(&mut history, US2, US1, t0));
        record_probe_failure(&mut history, US2, US1, t0);
        assert!(is_probe_in_failure_cooldown(
            &mut history,
            US2,
            US1,
            t0 + Duration::from_secs(59)
        ));
        assert!(!is_probe_in_failure_cooldown(
            &mut history,
            US2,
            US1,
            t0 + Duration::from_secs(60)
        ));
    }
}
