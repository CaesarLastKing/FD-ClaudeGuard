//! 节点健康评估、断连分级、时间衰减自愈与 AGY 实测评分策略（方案 B1/B2 + A2）。
//!
//! 职责边界：
//! - 兼容保留 `crate::protocol` 四维基准函数（`calculate_node_quality_score`、`DROP_RATE_REDLINE = 7.8`、`LATENCY_WARN_MS = 133`），
//!   生产主路径为五维安全优先评分 `evaluate_strict_node_grade_v2`（28/28/18/14/12 权重）；
//! - 解耦「安全红线硬隔离」与「网络偶发波动 / 单次超时软降权」；
//! - 统一承载 `evaluate_strict_node_grade_v2` / `compute_recent_drop_stats_timed` / `count_24h_landing_drifts` 等纯函数。

use super::{
    effective_offline_rounds, has_streaming_pool_name_hint, NodeStabilityRecord, VerifiedNodeRecord,
};

/// 24 小时漂移与断连衰减统计窗口（秒）
pub const DRIFT_WINDOW_SECS: i64 = 24 * 3600;
/// 近期失败样本 24 小时衰减窗口（秒）
pub const DROP_DECAY_WINDOW_SECS: i64 = 24 * 3600;
/// 允许的最大未来时钟偏移容差（秒），防止未来时间戳绕过过期/衰减判断
pub const MAX_FUTURE_CLOCK_SKEW_SECS: i64 = 300;
/// 严重断连隔离比例分母（20% = 1/5，使用精确整数交叉乘法避免浮点边界漂移）
pub(super) const SEVERE_DROP_DENOM: usize = 5;
/// 与 `crate::protocol::DROP_WARN_MIN_PCT`（0.5%）精确等价的千分比整数分子（5/1000）
pub(super) const DROP_WARN_MIN_PER_MILLE: usize = 5;

/// 纯函数：校验时间戳 `ts` 是否落在有效窗口 `[now_secs - window_secs, now_secs + 300]` 内
/// （防 `ts <= 0`、异常未来时间戳与 `i64::MIN` 裸减法溢出）
pub fn is_within_time_window(ts: i64, now_secs: i64, window_secs: i64) -> bool {
    ts > 0
        && ts <= now_secs.saturating_add(MAX_FUTURE_CLOCK_SKEW_SECS)
        && now_secs.saturating_sub(ts) <= window_secs
}

/// 纯函数：判断单节点深度探测结果是否应计入 Anthropic 可达样本
/// （当 Anthropic 真实探测离线/超时时返回 `None`，避免被 `cp.cloudflare.com/generate_204` 掩盖）
pub fn resolve_anthropic_probe_sample_rtt(
    claude_status: &str,
    claude_delay_ms: Option<u32>,
    effective_rtt: Option<u32>,
) -> Option<u32> {
    let reachable = claude_status != "offline"
        && !(claude_delay_ms.is_none() && claude_status == "unknown");
    if reachable {
        effective_rtt
    } else {
        None
    }
}

/// 节点断连健康分级（严禁修改底层 protocol::DROP_RATE_REDLINE = 7.8）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropHealthTier {
    Healthy,
    FlakyWarn,
    SevereIsolate,
}

/// 节点近期断连统计明细（含 24h 时间衰减、末尾连续失败与连续成功自愈计数）
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct RecentDropStats {
    pub drop_rate_pct: f64,
    pub sample_count: usize,
    pub fail_count: usize,
    pub consecutive_recent_fails: usize,
    pub tail_consecutive_oks: usize,
    /// 最近 1 次单点失败前的连续成功次数（用于防 Healthy 自愈后单次失败直接回弹 SevereIsolate 的震荡）
    pub oks_before_last_single_fail: usize,
}

/// 五维安全优先节点评分拆解明细（供前端质量评分悬浮提示与断链黄/红分级单一真源使用）
#[derive(Debug, Clone)]
pub struct NodeGradeBreakdown {
    pub node_unusable: bool,
    pub score: u32,
    pub recommendation: String,
    /// 向后兼容字段：不可与 `ip_delta`/`attr_delta`/`plat_delta` 加总还原五维 `score`，UI 与日志统一以 `score_detail` 为准
    pub base_score: u32,
    /// 向后兼容字段（IP 维相对偏移），不可加总还原五维 `score`，UI 与日志统一以 `score_detail` 为准
    pub ip_delta: i32,
    /// 向后兼容字段（出口属性维相对偏移），不可加总还原五维 `score`，UI 与日志统一以 `score_detail` 为准
    pub attr_delta: i32,
    /// 向后兼容字段（平台准入维相对偏移），不可加总还原五维 `score`，UI 与日志统一以 `score_detail` 为准
    pub plat_delta: i32,
    /// 网络偶发波动或首次单次超时软降级标记（`flaky_drop || soft_offline_retest`），与 `drop_severity` 正交
    pub network_flaky_warn: bool,
    /// 历史断连率严重度单一真源（仅反映历史断连率黄/红，不含单次超时，与 `network_flaky_warn` 正交）：
    /// `"ok"`（健康/低比例已自愈）| `"warn"`（观察期波动或历史高断连 `>= 20%` 已自愈，标黄）| `"bad"`（严重断连，标红）
    pub drop_severity: &'static str,
    /// 五维评分人类可读拆解明细（28/28/18/14/12），为 UI 展示与日志审计的唯一权威来源
    pub score_detail: String,
}

/// 扩展节点评分输入参数（支持五维安全权重、分级断连、连续离线轮次、AGY 推理验真/限区与 AGY 服务端分流）
#[derive(Debug, Clone, Copy)]
pub struct NodeGradeInput<'a> {
    pub node_name: &'a str,
    pub raw_score: u32,
    pub delay_ms: Option<u32>,
    pub jitter_ms: u32,
    pub drop_rate_pct: f64,
    pub has_fresh_verified: bool,
    pub asn_verified_blocked: bool,
    pub cf_blocked: bool,
    pub claude_status: &'a str,
    pub gemini_status: &'a str,
    pub agy_auth_status: &'a str,
    pub agy_infer_verified: bool,
    pub agy_infer_restricted: bool,
    pub agy_split_cross_region: bool,
    pub dual_ai_ok: bool,
    pub drop_tier: DropHealthTier,
    pub consecutive_offline_rounds: u8,
    pub risk_level: &'a str,
    pub web_cf_challenge: bool,
    pub multi_ip_pool: bool,
    pub ipv6_leak_risk: bool,
    pub ipv6_leak_detail: &'a str,
    pub drift_count_24h: u32,
    pub exit_trace_success_count: u8,
    pub agy_country_known: bool,
    pub jitter_sample_count: u16,
}

/// 纯函数：判断国家码是否为合法两字 ASCII 字母且非 `"GL"`/`"XX"` 且非禁区国码
pub fn is_valid_non_blocked_country_code(cc: &str) -> bool {
    let c = cc.trim().to_ascii_uppercase();
    c.len() == 2 && c.bytes().all(|b| b.is_ascii_alphabetic()) && c != "GL" && c != "XX" && !super::is_blocked_country(&c)
}

/// 纯函数：出口完整性唯一真源（供 `NodeItem.exit_integrity_verified` 与单测共用）
#[allow(clippy::too_many_arguments)]
pub fn is_exit_integrity_verified(
    multi_ip_pool: bool, ipv6_leak_risk: bool, agy_split_cross_region: bool, agy_country_known: bool,
    exit_trace_success_count: u8, multi_ip_sample_count: u8, asn_verified_blocked: bool, cf_blocked: bool,
    claude_status: &str, drift_count_24h: u32, risk_level: &str,
) -> bool {
    !multi_ip_pool && !ipv6_leak_risk && !agy_split_cross_region && agy_country_known
        && exit_trace_success_count >= 3 && multi_ip_sample_count == 1 && !asn_verified_blocked
        && !cf_blocked && claude_status == "ok" && drift_count_24h == 0 && matches!(risk_level, "isp" | "hosting")
}

/// 纯函数：按真实 RTT 样本与 Mihomo 历史延迟解析抖动与来源（零/单样本绝不伪造 4ms 假抖动）
pub fn resolve_node_jitter(probe_rtt_samples: &[u32], mihomo_non_zero: &[u32]) -> (u32, u16, &'static str) {
    if probe_rtt_samples.len() >= 2 {
        if let Some(j) = super::compute_real_jitter_ms(probe_rtt_samples) {
            return (j, probe_rtt_samples.len().min(u16::MAX as usize) as u16, "probe");
        }
    }
    if mihomo_non_zero.len() >= 2 {
        let (max_d, min_d) = (*mihomo_non_zero.iter().max().unwrap_or(&0), *mihomo_non_zero.iter().min().unwrap_or(&0));
        return ((max_d - min_d) / 2, mihomo_non_zero.len().min(u16::MAX as usize) as u16, "mihomo");
    }
    (0, probe_rtt_samples.len().max(mihomo_non_zero.len()).min(u16::MAX as usize) as u16, "none")
}

/// 纯函数：判断 Google/AGY 识别归属国与节点常规出口国是否存在服务端跨区分流
pub fn is_agy_split_cross_region(regular_cc: &str, agy_cc: &str) -> bool {
    let r = regular_cc.trim().to_ascii_uppercase();
    let a = agy_cc.trim().to_ascii_uppercase();
    if a.len() != 2 || !a.bytes().all(|b| b.is_ascii_alphabetic()) || a == "GL" {
        return false;
    }
    if r.len() != 2 || !r.bytes().all(|b| b.is_ascii_alphabetic()) || r == "GL" {
        return false;
    }
    r != a
}

/// 计算 24 小时内同一节点落地 IP 切换次数（纯函数，供单测与生产共用）
pub fn count_24h_landing_drifts(history: &[(i64, String)], now_secs: i64) -> u32 {
    let mut prev: Option<&str> = None;
    let mut drifts: u32 = 0;
    for (ts, sig) in history {
        if !is_within_time_window(*ts, now_secs, DRIFT_WINDOW_SECS) {
            continue;
        }
        if let Some(p) = prev {
            if p != sig.as_str() {
                drifts += 1;
            }
        }
        prev = Some(sig.as_str());
    }
    drifts
}

fn summarize_outcomes_slice(outcomes: &[bool]) -> RecentDropStats {
    if outcomes.is_empty() {
        return RecentDropStats::default();
    }
    let sample_count = outcomes.len();
    let fail_count = outcomes.iter().filter(|&&ok| !ok).count();
    let drop_rate_pct = ((fail_count as f64 / sample_count as f64) * 1000.0).round() / 10.0;
    let consecutive_recent_fails = outcomes.iter().rev().take_while(|&&ok| !ok).count();
    let tail_consecutive_oks = outcomes.iter().rev().take_while(|&&ok| ok).count();
    // 若末尾为单次失败，或在最近若干次恢复成功之前紧邻单次失败，统计该次单点失败之前的连续成功次数
    let oks_before_last_single_fail = if consecutive_recent_fails == 1 {
        outcomes[..sample_count - 1]
            .iter()
            .rev()
            .take_while(|&&ok| ok)
            .count()
    } else if consecutive_recent_fails == 0 && tail_consecutive_oks > 0 {
        let before_tail = &outcomes[..sample_count - tail_consecutive_oks];
        let fail_run = before_tail.iter().rev().take_while(|&&ok| !ok).count();
        if fail_run == 1 {
            before_tail[..before_tail.len() - 1]
                .iter()
                .rev()
                .take_while(|&&ok| ok)
                .count()
        } else {
            0
        }
    } else {
        0
    };
    RecentDropStats {
        drop_rate_pct,
        sample_count,
        fail_count,
        consecutive_recent_fails,
        tail_consecutive_oks,
        oks_before_last_single_fail,
    }
}

/// 计算节点近期滑动窗口断连率与样本数（兼容既有签名，供旧单测与生产共用）
pub fn compute_recent_drop_stats(
    recent_outcomes: &[bool],
    fallback_total: u32,
    fallback_failures: u32,
) -> (f64, usize) {
    let s = compute_recent_drop_stats_timed(&[], recent_outcomes, fallback_total, fallback_failures, 0);
    (s.drop_rate_pct, s.sample_count)
}

/// 计算带 24h 时间衰减与末尾连续成功/失败统计的近期断连快照
pub fn compute_recent_drop_stats_timed(
    recent_timed_outcomes: &[(i64, bool)],
    legacy_outcomes: &[bool],
    fallback_total: u32,
    fallback_failures: u32,
    now_secs: i64,
) -> RecentDropStats {
    if !recent_timed_outcomes.is_empty() {
        let active: Vec<bool> = recent_timed_outcomes
            .iter()
            .filter(|(ts, _)| is_within_time_window(*ts, now_secs, DROP_DECAY_WINDOW_SECS))
            .map(|(_, ok)| *ok)
            .collect();
        return summarize_outcomes_slice(&active);
    }
    if !legacy_outcomes.is_empty() {
        return summarize_outcomes_slice(legacy_outcomes);
    }
    if fallback_total > 0 {
        let sample_count = fallback_total as usize;
        let fail_count = fallback_failures as usize;
        let drop_rate_pct = ((fail_count as f64 / sample_count as f64) * 1000.0).round() / 10.0;
        let consecutive_recent_fails = if fallback_failures >= 2 && fallback_failures == fallback_total {
            2
        } else if fallback_failures == 1 && fallback_total == 1 {
            1
        } else {
            0
        };
        return RecentDropStats {
            drop_rate_pct,
            sample_count,
            fail_count,
            consecutive_recent_fails,
            tail_consecutive_oks: 0,
            oks_before_last_single_fail: 0,
        };
    }
    RecentDropStats::default()
}

/// 纯函数：断连健康分级（修复 `1/12 = 8.3%` 单次偶发误杀，使用精确整数交叉乘法防浮点边界漂移）
pub fn classify_drop_health(
    sample_count: usize,
    fail_count: usize,
    _drop_rate_pct: f64,
    consecutive_recent_fails: usize,
) -> DropHealthTier {
    if consecutive_recent_fails >= 2
        || (sample_count >= 6
            && fail_count >= 3
            && fail_count.saturating_mul(SEVERE_DROP_DENOM) >= sample_count)
    {
        DropHealthTier::SevereIsolate
    } else if fail_count >= 1
        && (consecutive_recent_fails == 1
            || (sample_count > 0
                && fail_count.saturating_mul(1000)
                    > sample_count.saturating_mul(DROP_WARN_MIN_PER_MILLE)))
    {
        DropHealthTier::FlakyWarn
    } else {
        DropHealthTier::Healthy
    }
}

/// 纯函数：在分级判据基础上叠加阶梯自愈与单点失败防震荡规则
/// （高断连 3 连成先降权观察，6 连成完全回归健康；自愈后单次失败先降 `FlakyWarn` 观察，连续 2 次或再败进 `SevereIsolate`）
pub fn classify_drop_health_with_healing(stats: RecentDropStats) -> DropHealthTier {
    let raw = classify_drop_health(
        stats.sample_count,
        stats.fail_count,
        stats.drop_rate_pct,
        stats.consecutive_recent_fails,
    );
    match raw {
        DropHealthTier::SevereIsolate => {
            if stats.tail_consecutive_oks >= 6 {
                DropHealthTier::Healthy
            } else if stats.tail_consecutive_oks >= 3
                || (stats.consecutive_recent_fails <= 1 && stats.oks_before_last_single_fail >= 6)
            {
                DropHealthTier::FlakyWarn
            } else {
                DropHealthTier::SevereIsolate
            }
        }
        DropHealthTier::FlakyWarn => {
            if stats.tail_consecutive_oks >= 3 {
                DropHealthTier::Healthy
            } else {
                DropHealthTier::FlakyWarn
            }
        }
        DropHealthTier::Healthy => DropHealthTier::Healthy,
    }
}

/// 纯函数：判定节点 AGY 是否处于有效限区状态（匿名限区 / 实测限区 / 运行时推理 400 限区）
pub fn is_agy_effective_restricted(
    gemini_status: &str,
    agy_auth_status: &str,
    agy_infer_restricted: bool,
) -> bool {
    agy_infer_restricted
        || agy_auth_status == "infer_restricted"
        || agy_auth_status == "verified_restricted"
        || matches!(gemini_status, "restricted" | "cn_redirect")
}

/// `pick_best_verified_node` 候选节点排序键（数值越小越优先）
pub type BestNodeRankKey = (u8, u8, u8, u8, u8, u8, u8, u8, u8, u8, u8, u32);

/// `build_best_node_rank_key` 排序输入参数
#[derive(Debug, Clone, Copy)]
pub struct BestNodeRankInput<'a> {
    pub drift_count_24h: u32,
    pub web_cf_challenge: bool,
    pub drop_flaky_warn: bool,
    pub drop_rate_pct: f64,
    pub jitter_ms: u32,
    pub risk_level: &'a str,
    pub gemini_status: &'a str,
    pub agy_auth_status: &'a str,
    pub agy_infer_restricted: bool,
    pub agy_split_cross_region: bool,
    pub node_name: &'a str,
    pub claude_delay_ms: Option<u32>,
}

/// 纯函数：构造 `pick_best_verified_node` 候选排序键（与新五维安全评分对齐：断连/抖动/ISP/无延迟全部纳入优先级）
pub fn build_best_node_rank_key(inp: &BestNodeRankInput<'_>) -> BestNodeRankKey {
    let drift_tier: u8 = if inp.drift_count_24h == 0 {
        0
    } else if inp.drift_count_24h == 1 {
        1
    } else {
        2
    };
    let cf_tier: u8 = if inp.web_cf_challenge { 1 } else { 0 };
    let agy_restricted_tier: u8 = if is_agy_effective_restricted(
        inp.gemini_status,
        inp.agy_auth_status,
        inp.agy_infer_restricted,
    ) {
        1
    } else {
        0
    };
    let agy_split_tier: u8 = if inp.agy_split_cross_region { 1 } else { 0 };
    let drop_flaky_tier: u8 = if inp.drop_flaky_warn { 1 } else { 0 };
    let historical_high_drop_tier: u8 =
        if sanitize_drop_rate_pct(inp.drop_rate_pct) >= crate::protocol::DROP_SEVERE_PCT {
            1
        } else {
            0
        };
    let jitter_tier: u8 = if inp.jitter_ms >= crate::protocol::JITTER_BAD_MS {
        2
    } else if inp.jitter_ms >= crate::protocol::JITTER_WARN_MS {
        1
    } else {
        0
    };
    let isp_tier: u8 = if inp.risk_level == "isp" { 0 } else { 1 };
    let agy_dual_tier: u8 = if agy_restricted_tier == 0 && inp.gemini_status == "ok" {
        0
    } else {
        1
    };
    let clean_name_tier: u8 = if has_streaming_pool_name_hint(inp.node_name) { 1 } else { 0 };
    let no_delay_tier: u8 = if inp.claude_delay_ms.is_none() { 1 } else { 0 };
    let rtt = inp.claude_delay_ms.unwrap_or(9999);
    (
        drift_tier,
        cf_tier,
        agy_restricted_tier,
        agy_split_tier,
        drop_flaky_tier,
        historical_high_drop_tier,
        jitter_tier,
        isp_tier,
        agy_dual_tier,
        clean_name_tier,
        no_delay_tier,
        rtt,
    )
}

/// SCORE-02 兼容入口（保持旧 16 参数签名零破坏）
#[allow(clippy::too_many_arguments)]
pub fn evaluate_strict_node_grade(
    node_name: &str,
    raw_score: u32,
    delay_ms: Option<u32>,
    has_fresh_verified: bool,
    asn_verified_blocked: bool,
    cf_blocked: bool,
    claude_status: &str,
    gemini_status: &str,
    dual_ai_ok: bool,
    high_drop_unusable: bool,
    risk_level: &str,
    web_cf_challenge: bool,
    multi_ip_pool: bool,
    ipv6_leak_risk: bool,
    ipv6_leak_detail: &str,
    drift_count_24h: u32,
) -> NodeGradeBreakdown {
    let input = NodeGradeInput {
        node_name,
        raw_score,
        delay_ms,
        jitter_ms: 8,
        drop_rate_pct: if high_drop_unusable { 25.0 } else { 0.0 },
        has_fresh_verified,
        asn_verified_blocked,
        cf_blocked,
        claude_status,
        gemini_status,
        agy_auth_status: "",
        agy_infer_verified: false,
        agy_infer_restricted: false,
        agy_split_cross_region: false,
        dual_ai_ok,
        drop_tier: if high_drop_unusable {
            DropHealthTier::SevereIsolate
        } else {
            DropHealthTier::Healthy
        },
        consecutive_offline_rounds: if claude_status == "offline" { 2 } else { 0 },
        risk_level,
        web_cf_challenge,
        multi_ip_pool,
        ipv6_leak_risk,
        ipv6_leak_detail,
        drift_count_24h,
        exit_trace_success_count: if has_fresh_verified && !multi_ip_pool { 3 } else { 0 },
        agy_country_known: has_fresh_verified && gemini_status != "unknown",
        jitter_sample_count: 3,
    };
    evaluate_strict_node_grade_v2(&input)
}

/// 纯函数：将原始断连率归一化到 `[0.0, 100.0]`，过滤 `NaN` / 无穷大
fn sanitize_drop_rate_pct(drop_rate_pct: f64) -> f64 {
    if drop_rate_pct.is_finite() {
        drop_rate_pct.clamp(0.0, 100.0)
    } else {
        0.0
    }
}

/// 纯函数：断连稳定子分（0 ~ 100），解耦「隔离资格」与「连续单调扣分」
///
/// - `SevereIsolate` => `0.0`；
/// - `Healthy && rate <= 0.0` => `100.0`；
/// - 连续单调基础分 `base = (100.0 - rate * 2.0).clamp(20.0, 100.0)`；
/// - `FlakyWarn`（观察期）=> `base.min(DROP_FLAKY_SCORE_CAP)`；
/// - `Healthy && rate > 0.0`（已自愈但 24h 窗口内仍有历史断连）=> `100.0 - (100.0 - base) * DROP_HEALED_PENALTY_RETENTION`。
pub fn calculate_drop_stability_score(drop_rate_pct: f64, drop_tier: DropHealthTier) -> f64 {
    let rate = sanitize_drop_rate_pct(drop_rate_pct);
    match drop_tier {
        DropHealthTier::SevereIsolate => 0.0,
        DropHealthTier::FlakyWarn => {
            let base = (100.0 - rate * 2.0).clamp(20.0, 100.0);
            base.min(crate::protocol::DROP_FLAKY_SCORE_CAP)
        }
        DropHealthTier::Healthy => {
            if rate <= 0.0 {
                100.0
            } else {
                let base = (100.0 - rate * 2.0).clamp(20.0, 100.0);
                100.0 - (100.0 - base) * crate::protocol::DROP_HEALED_PENALTY_RETENTION
            }
        }
    }
}

/// 纯函数：由断连分级与历史断连率映射到前端颜色严重度单一真源（"ok" 常规 | "warn" 标黄 | "bad" 标红）
///
/// 即使历史高断连节点已连续 6 次成功自愈回归 `Healthy`，只要 24h 窗口内历史断连率仍 `>= DROP_SEVERE_PCT`（20%），
/// 前端仍统一标黄（`"warn"`）；低比例已自愈（如 `8.3%`）维持 `"ok"` 灰字并仅通过连续扣分体现差异。
pub fn resolve_drop_severity(tier: DropHealthTier, drop_rate_pct: f64) -> &'static str {
    let rate = sanitize_drop_rate_pct(drop_rate_pct);
    match tier {
        DropHealthTier::SevereIsolate => "bad",
        DropHealthTier::FlakyWarn => "warn",
        DropHealthTier::Healthy if rate >= crate::protocol::DROP_SEVERE_PCT => "warn",
        DropHealthTier::Healthy => "ok",
    }
}

/// 纯函数：兼容旧签名，仅依据断连分级映射严重度（生产主路径请使用 `resolve_drop_severity`）
pub fn drop_tier_to_severity(tier: DropHealthTier) -> &'static str {
    resolve_drop_severity(tier, 0.0)
}

/// 非隔离节点综合分封顶护栏（统一收口超时、弹盾、机房、动态池、漂移、高抖动、未核验与历史高断连封顶）
fn apply_usable_score_caps(
    mut computed: u32,
    inp: &NodeGradeInput<'_>,
    drop_rate: f64,
    soft_offline_retest: bool,
    flaky_drop: bool,
    is_verified_known: bool,
) -> u32 {
    if soft_offline_retest {
        computed = computed.min(52);
    }
    if inp.web_cf_challenge {
        computed = computed.min(75);
    }
    if inp.risk_level == "hosting" {
        computed = computed.min(crate::protocol::NODE_SCORE_HOSTING_CAP);
    }
    if inp.multi_ip_pool && inp.ipv6_leak_risk {
        computed = computed.min(crate::protocol::NODE_SCORE_CROSS_REGION_POOL_CAP);
    } else if inp.multi_ip_pool {
        computed = computed.min(crate::protocol::NODE_SCORE_SAME_REGION_POOL_CAP);
    }
    if !inp.multi_ip_pool {
        if inp.drift_count_24h >= 2 {
            computed = computed.min(76);
        } else if inp.drift_count_24h == 1 {
            computed = computed.min(crate::protocol::NODE_SCORE_DRIFT_ONCE_CAP);
        }
    }
    if inp.jitter_ms >= crate::protocol::JITTER_BAD_MS {
        computed = computed.min(crate::protocol::NODE_SCORE_JITTER_BAD_CAP);
    } else if inp.jitter_ms >= crate::protocol::JITTER_WARN_MS {
        computed = computed.min(crate::protocol::NODE_SCORE_JITTER_WARN_CAP);
    }
    if !is_verified_known && !soft_offline_retest {
        computed = computed.min(if has_streaming_pool_name_hint(inp.node_name) { 76 } else { 80 });
    }
    if is_verified_known && !inp.multi_ip_pool && !inp.ipv6_leak_risk {
        if inp.exit_trace_success_count == 0 {
            computed = computed.min(82);
        } else if inp.exit_trace_success_count < 3 || !inp.agy_country_known {
            computed = computed.min(86);
        }
    }
    if drop_rate >= crate::protocol::DROP_SEVERE_PCT {
        let cap = if flaky_drop {
            crate::protocol::NODE_SCORE_HIGH_FLAKY_DROP_CAP
        } else {
            crate::protocol::NODE_SCORE_HIGH_HISTORICAL_DROP_CAP
        };
        computed = computed.min(cap);
    }
    computed
}

/// 生成非隔离节点五维评分拆解明细（28/28/18/14/12，附高断连/高抖动/常规机房封顶说明）
#[allow(clippy::too_many_arguments)]
fn format_usable_score_detail(
    exit_pts: f64,
    ip_pts: f64,
    plat_pts: f64,
    drop_pts: f64,
    net_pts: f64,
    drop_tier: DropHealthTier,
    drop_rate: f64,
    jitter_ms: u32,
    risk_level: &str,
) -> String {
    let mut notes: Vec<&'static str> = Vec::new();
    if drop_tier == DropHealthTier::Healthy && drop_rate >= crate::protocol::DROP_SEVERE_PCT {
        notes.push("历史高断连已自愈，封顶 85 分");
    } else if drop_tier == DropHealthTier::FlakyWarn
        && drop_rate >= crate::protocol::DROP_SEVERE_PCT
    {
        notes.push("历史高断连观察期，封顶 80 分");
    } else if drop_tier == DropHealthTier::Healthy && drop_rate > 0.0 {
        notes.push("含历史断连折减");
    }
    if jitter_ms >= crate::protocol::JITTER_BAD_MS {
        notes.push("高抖动封顶 78 分");
    } else if jitter_ms >= crate::protocol::JITTER_WARN_MS {
        notes.push("抖动偏高封顶 88 分");
    }
    if risk_level == "hosting" {
        notes.push("常规机房封顶 86 分");
    }
    let suffix = if notes.is_empty() {
        String::new()
    } else {
        format!("（{}）", notes.join("；"))
    };
    format!(
        "出口固定/分流 {:.1}/28 · IP纯净 {:.1}/28 · 平台准入 {:.1}/18 · 断连稳定 {:.1}/14 · 延迟抖动 {:.1}/12{}",
        exit_pts, ip_pts, plat_pts, drop_pts, net_pts, suffix
    )
}

fn build_isolated_node_grade(
    inp: &NodeGradeInput<'_>,
    ipv6_blocked_leak: bool,
    severe_drop: bool,
    sustained_offline: bool,
    drop_severity: &'static str,
) -> NodeGradeBreakdown {
    let cap = if inp.asn_verified_blocked || ipv6_blocked_leak {
        crate::protocol::NODE_SCORE_ISOLATED_BLOCKED_CAP
    } else {
        crate::protocol::NODE_SCORE_ISOLATED_CAP
    };
    let rec = if ipv6_blocked_leak {
        "双栈禁区不可用"
    } else if inp.asn_verified_blocked {
        "禁区不可用"
    } else if inp.cf_blocked {
        "拉黑不可用"
    } else if severe_drop {
        "高断连不可用"
    } else if sustained_offline {
        if inp.delay_ms.is_some() { "Anthropic 连续超时" } else { "持续离线不可用" }
    } else if inp.risk_level == "abuser" {
        "高危滥用不可用"
    } else {
        "共享代理不可用"
    };
    let capped = inp.raw_score.min(cap);
    NodeGradeBreakdown {
        node_unusable: true,
        score: capped,
        recommendation: rec.to_string(),
        base_score: inp.raw_score,
        ip_delta: 0,
        attr_delta: (capped as i32) - (inp.raw_score as i32),
        plat_delta: 0,
        network_flaky_warn: false,
        drop_severity,
        score_detail: format!("安全/异常隔离封顶 {capped} 分（{rec}）"),
    }
}

/// SCORE-02 v4：全维度安全优先评分（28% 出口固定/分流一致 + 28% IP 纯净度 + 18% 平台准入 + 14% 断连稳定 + 12% 延迟抖动）
pub fn evaluate_strict_node_grade_v2(inp: &NodeGradeInput<'_>) -> NodeGradeBreakdown {
    let drop_rate = sanitize_drop_rate_pct(inp.drop_rate_pct);
    let ipv6_blocked_leak = inp.ipv6_leak_risk && inp.ipv6_leak_detail.contains("禁区");
    let sustained_offline = inp.claude_status == "offline" && inp.consecutive_offline_rounds >= 2;
    let soft_offline_retest = inp.claude_status == "offline" && !sustained_offline;
    let severe_drop = inp.drop_tier == DropHealthTier::SevereIsolate;
    let flaky_drop = inp.drop_tier == DropHealthTier::FlakyWarn;
    let drop_severity = resolve_drop_severity(inp.drop_tier, drop_rate);

    let node_unusable = inp.asn_verified_blocked
        || ipv6_blocked_leak
        || inp.cf_blocked
        || sustained_offline
        || severe_drop
        || matches!(inp.risk_level, "abuser" | "proxy");

    if node_unusable {
        return build_isolated_node_grade(
            inp,
            ipv6_blocked_leak,
            severe_drop,
            sustained_offline,
            drop_severity,
        );
    }

    let is_verified_known = inp.has_fresh_verified && inp.claude_status != "unknown" && !matches!(inp.risk_level, "unknown" | "");
    let is_fixed_single_ip = is_verified_known
        && inp.claude_status == "ok" && !inp.multi_ip_pool && !inp.ipv6_leak_risk
        && !inp.agy_split_cross_region && inp.exit_trace_success_count >= 3
        && inp.agy_country_known && inp.drift_count_24h == 0;

    // 1. 出口固定与分流一致性（28%：仅 3 次成功采样且 AGY 归属国明确才拿 100 满分）
    let mut exit_sub: f64 = if inp.multi_ip_pool && inp.ipv6_leak_risk { 55.0 }
        else if inp.ipv6_leak_risk { 60.0 }
        else if inp.multi_ip_pool { 68.0 }
        else if !is_verified_known { 60.0 }
        else if inp.exit_trace_success_count == 0 { 65.0 }
        else if inp.exit_trace_success_count < 3 || !inp.agy_country_known { 78.0 }
        else { 100.0 };
    if inp.agy_split_cross_region { exit_sub = (exit_sub - 12.0).max(20.0); }
    if !inp.multi_ip_pool {
        if inp.drift_count_24h >= 2 { exit_sub = (exit_sub - 40.0).max(20.0); }
        else if inp.drift_count_24h == 1 { exit_sub = (exit_sub - 20.0).max(20.0); }
    }

    // 2. IP 纯净度与类型（28%：ISP 28.0 vs 机房 16.8，拉开 11.2 分硬档差）
    let ip_sub: f64 = match inp.risk_level {
        "isp" => 100.0,
        "hosting" => 60.0,
        _ => 50.0,
    };

    // 3. 平台准入与可用性（18%：仅真实通过最小推理验真拿满分 100，旧配额缓存与普通连通统一 92 消除倒挂）
    let is_agy_infer_restricted =
        inp.agy_infer_restricted || inp.agy_auth_status == "infer_restricted";
    let agy_restricted = is_agy_effective_restricted(
        inp.gemini_status,
        inp.agy_auth_status,
        inp.agy_infer_restricted,
    );
    let mut plat_sub: f64 = if soft_offline_retest {
        40.0
    } else if inp.claude_status == "unknown" {
        70.0
    } else if is_agy_infer_restricted {
        40.0
    } else if agy_restricted {
        55.0
    } else if inp.agy_infer_verified {
        100.0
    } else {
        92.0
    };
    if inp.web_cf_challenge {
        plat_sub = (plat_sub - 35.0).max(20.0);
    }

    // 4. 断连稳定表现（14%，连续单调扣分 + 自愈 60% 历史扣分折减，解耦隔离资格与评分）
    let drop_sub = calculate_drop_stability_score(drop_rate, inp.drop_tier);

    // 5. 延迟与抖动体验（12% = 延迟 6% + 抖动 6%；抖动样本不足 2 轮取中性 55 分，真实 2+ 样本 0ms 保留满分）
    let (lat_sub, raw_jit_sub) = crate::protocol::calculate_network_experience_score(
        inp.delay_ms,
        inp.jitter_ms as f64,
    );
    let jit_sub = if inp.jitter_sample_count < 2 { 55.0 } else { raw_jit_sub };

    let exit_pts = exit_sub * crate::protocol::WEIGHT_EXIT_TOPOLOGY;
    let ip_pts = ip_sub * crate::protocol::WEIGHT_IP_PURITY;
    let plat_pts = plat_sub * crate::protocol::WEIGHT_PLATFORM_ACCESS;
    let drop_pts = drop_sub * crate::protocol::WEIGHT_DROP_STABILITY;
    let net_pts = lat_sub * crate::protocol::WEIGHT_NET_LATENCY
        + jit_sub * crate::protocol::WEIGHT_NET_JITTER;

    let raw_computed = (exit_pts + ip_pts + plat_pts + drop_pts + net_pts)
        .round()
        .clamp(
            crate::protocol::NODE_SCORE_NON_ISOLATED_MIN as f64,
            crate::protocol::NODE_SCORE_NON_ISOLATED_MAX as f64,
        ) as u32;
    let computed = apply_usable_score_caps(
        raw_computed,
        inp,
        drop_rate,
        soft_offline_retest,
        flaky_drop,
        is_verified_known,
    );

    let recommendation = resolve_usable_node_recommendation(
        inp,
        drop_rate,
        soft_offline_retest,
        flaky_drop,
        is_agy_infer_restricted,
        agy_restricted,
        is_verified_known,
        is_fixed_single_ip,
    );

    let score_detail = format_usable_score_detail(
        exit_pts,
        ip_pts,
        plat_pts,
        drop_pts,
        net_pts,
        inp.drop_tier,
        drop_rate,
        inp.jitter_ms,
        inp.risk_level,
    );

    NodeGradeBreakdown {
        node_unusable: false,
        score: computed,
        recommendation: recommendation.to_string(),
        base_score: ((drop_pts + net_pts)
            / (crate::protocol::WEIGHT_DROP_STABILITY + crate::protocol::WEIGHT_NET_QUALITY))
            .round()
            .clamp(0.0, 100.0) as u32,
        ip_delta: (ip_pts - 60.0 * crate::protocol::WEIGHT_IP_PURITY).round() as i32,
        attr_delta: (exit_pts - 70.0 * crate::protocol::WEIGHT_EXIT_TOPOLOGY).round() as i32,
        plat_delta: (plat_pts - 92.0 * crate::protocol::WEIGHT_PLATFORM_ACCESS).round() as i32,
        network_flaky_warn: flaky_drop || soft_offline_retest,
        drop_severity,
        score_detail,
    }
}

#[allow(clippy::too_many_arguments)]
fn resolve_usable_node_recommendation(
    inp: &NodeGradeInput<'_>,
    drop_rate: f64,
    soft_offline_retest: bool,
    flaky_drop: bool,
    is_agy_infer_restricted: bool,
    agy_restricted: bool,
    is_verified_known: bool,
    is_fixed_single_ip: bool,
) -> &'static str {
    if soft_offline_retest {
        "超时待复测"
    } else if inp.web_cf_challenge {
        "网页弹盾"
    } else if flaky_drop {
        if is_agy_infer_restricted {
            "偶发波动 · AGY 推理限区"
        } else if agy_restricted {
            "偶发波动 · AGY 限区"
        } else {
            "偶发波动"
        }
    } else if inp.jitter_ms >= crate::protocol::JITTER_BAD_MS {
        "抖动偏高"
    } else if is_agy_infer_restricted {
        "仅 Claude · AGY 推理限区"
    } else if agy_restricted {
        "仅 Claude · AGY 限区"
    } else if inp.multi_ip_pool && inp.ipv6_leak_risk {
        "合规动态池"
    } else if inp.multi_ip_pool {
        "同区动态池"
    } else if inp.ipv6_leak_risk {
        "合规跨区分流"
    } else if !is_verified_known {
        "待深度核验"
    } else if inp.drift_count_24h >= 2 {
        "近期多次漂移"
    } else if inp.drift_count_24h == 1 {
        "近期偶发漂移"
    } else if inp.agy_split_cross_region {
        "AGY 跨区分流"
    } else if is_verified_known && (inp.exit_trace_success_count < 3 || !inp.agy_country_known) {
        "出口待复核"
    } else if is_fixed_single_ip && inp.risk_level == "isp" {
        if !inp.dual_ai_ok {
            "固定单 IP · 仅 Claude"
        } else if inp.jitter_ms >= crate::protocol::JITTER_WARN_MS {
            "偶发抖动"
        } else if drop_rate < crate::protocol::DROP_PREFERRED_MAX_PCT {
            "固定首选"
        } else {
            "稳定可用"
        }
    } else if is_fixed_single_ip && inp.risk_level == "hosting" {
        if inp.jitter_ms >= crate::protocol::JITTER_WARN_MS {
            "偶发抖动"
        } else if drop_rate >= crate::protocol::DROP_PREFERRED_MAX_PCT {
            "稳定可用"
        } else if inp.dual_ai_ok {
            "常规固定"
        } else {
            "固定单 IP"
        }
    } else if is_fixed_single_ip {
        if inp.jitter_ms >= crate::protocol::JITTER_WARN_MS {
            "偶发抖动"
        } else if drop_rate >= crate::protocol::DROP_PREFERRED_MAX_PCT {
            "稳定可用"
        } else {
            "固定单 IP"
        }
    } else if inp.jitter_ms >= crate::protocol::JITTER_WARN_MS {
        "偶发抖动"
    } else if inp.delay_ms.map(|d| d > crate::protocol::LATENCY_WARN_MS).unwrap_or(false) {
        "高延迟备选"
    } else {
        "可用备选"
    }
}

/// 纯函数：融合本地稳定性记录与 Mihomo 原生 `history` 计算近期断连统计
/// （仅当 `stab_rec` 至少包含有效断连样本来源时优先采用，否则回退 Mihomo 原生 `history`）
pub(super) fn resolve_node_drop_stats(
    stab_rec: Option<&super::NodeStabilityRecord>,
    history: &[u32],
    now_secs: i64,
) -> RecentDropStats {
    if let Some(r) = stab_rec.filter(|r| {
        !r.recent_timed_outcomes.is_empty()
            || !r.recent_outcomes.is_empty()
            || r.probe_total > 0
    }) {
        return compute_recent_drop_stats_timed(
            &r.recent_timed_outcomes,
            &r.recent_outcomes,
            r.probe_total,
            r.probe_failures,
            now_secs,
        );
    }
    if history.is_empty() {
        return RecentDropStats::default();
    }
    let outcomes: Vec<bool> = history.iter().map(|&d| d > 0).collect();
    let fail_cnt = outcomes.iter().filter(|&&ok| !ok).count() as u32;
    compute_recent_drop_stats_timed(&[], &outcomes, outcomes.len() as u32, fail_cnt, now_secs)
}

/// 纯函数：融合本地稳定性记录与磁盘核验记录的连续离线轮次
/// （`stab_rec` 存在时以其实时有效轮次为准，防实时 `ok` 清零后被旧磁盘值复活钉死 30 分钟；仅缺失时回退磁盘值）
pub(super) fn resolve_effective_offline_rounds(
    stab_rec: Option<&NodeStabilityRecord>,
    disk_verified: Option<&VerifiedNodeRecord>,
    now_secs: i64,
    expire_secs: i64,
) -> u8 {
    if let Some(rec) = stab_rec {
        return effective_offline_rounds(rec, now_secs);
    }
    disk_verified
        .filter(|r| is_within_time_window(r.verified_at_unix, now_secs, expire_secs))
        .map(|r| r.consecutive_offline_rounds)
        .unwrap_or(0)
}

/// 纯函数：单调护栏判定——决定异步返回的 `live` 双平台探测结果是否允许合并回写磁盘缓存
/// - 若磁盘记录（或独立 Claude 探针时间戳 `latest_claude_probe_ts`）已有更新时间戳（`> probe_ts`），拒绝覆写；
/// - 若本次探测结果为 `offline`，但 `stability_cache` 最新有效离线轮次已为 `0` 且磁盘当前状态为 `ok`，拒绝覆写。
pub(crate) fn should_accept_dual_ai_disk_merge_with_claude_ts(
    existing: Option<&VerifiedNodeRecord>,
    probe_ts: i64,
    live_claude_status: &str,
    latest_stab_offline_rounds: Option<u8>,
    latest_claude_probe_ts: Option<i64>,
) -> bool {
    let Some(cur) = existing else {
        return true;
    };
    let latest_ts = cur
        .effective_ai_probed_at_unix()
        .max(latest_claude_probe_ts.unwrap_or(0));
    if latest_ts > probe_ts {
        return false;
    }
    if live_claude_status == "offline"
        && latest_stab_offline_rounds == Some(0)
        && cur.claude_status == "ok"
    {
        return false;
    }
    true
}

/// 兼容 4 参数入口（委托 `should_accept_dual_ai_disk_merge_with_claude_ts`）。
pub(crate) fn should_accept_dual_ai_disk_merge(
    existing: Option<&VerifiedNodeRecord>,
    probe_ts: i64,
    live_claude_status: &str,
    latest_stab_offline_rounds: Option<u8>,
) -> bool {
    should_accept_dual_ai_disk_merge_with_claude_ts(
        existing,
        probe_ts,
        live_claude_status,
        latest_stab_offline_rounds,
        None,
    )
}
