//! 本地扫描辅助原语（D5 日志时间窗、D8 JSONL 去重、D9 URL 安全主机、D12 LRU 缓存）。

use super::local_scan::{DesktopLogsSummary, JsonlTurnRecord, LocalLogSample};
use regex::Regex;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// 高敏日志事件窗口：24 小时（如 `plan_changed`）
pub const HIGH_RISK_LOG_WINDOW_MS: i64 = 24 * 3_600_000;
/// 429 与 403 / 断连 / 高并发日志窗口：7 天
pub const SIGNAL_LOG_WINDOW_MS: i64 = 7 * 86_400_000;
/// JSONL 增量缓存最大条目数
pub const JSONL_CACHE_CAPACITY: usize = 512;

/// D5：判断一条日志命中是否在指定时间窗内。
///
/// 返回 `(should_count, conservative_no_ts)`：
/// - 有明确时间戳：若 `ts_ms >= now_ms.saturating_sub(window_ms)` 则计入（容忍轻度时钟超前）；过窗则忽略；
/// - 无时间戳（`None`）：按保守策略计入（`conservative_no_ts = true`），由调用方附带说明，绝不静默漏报。
pub(crate) fn evaluate_log_window(
    ts_ms: Option<i64>,
    now_ms: i64,
    window_ms: i64,
) -> (bool, bool) {
    match ts_ms {
        Some(ts) => (ts >= now_ms.saturating_sub(window_ms), false),
        None => (true, true),
    }
}

/// D8：提取 `.jsonl` 单行的 `message.id` 与 `requestId` 去重键。
///
/// - 只要两者中至少存在一个非空标识，返回 `Some(composite_key)`；
/// - 两者都缺失时返回 `None`，调用方保持逐行计数以兼容无标识样本。
pub(crate) fn extract_jsonl_dedup_key(obj: &Value) -> Option<String> {
    let msg_id = obj
        .get("message")
        .and_then(|m| m.get("id"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let req_id = obj
        .get("requestId")
        .or_else(|| obj.get("request_id"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    match (msg_id, req_id) {
        (None, None) => None,
        (m, r) => Some(format!("{}|{}", m.unwrap_or(""), r.unwrap_or(""))),
    }
}

/// D8：向 `turns` 追加或按去重键原地更新同一回复轮次。
///
/// 流式内容块多行共享同一 `message.id` + `requestId` 时：
/// - 仅计为 1 个轮次，避免重复统计；
/// - 保留各 token 字段的最大值（兼容先写估算值、末块写最终值的流式格式），并更新 `is_sidechain` 与最新时间戳。
pub(crate) fn record_jsonl_turn_dedup(
    turns: &mut Vec<JsonlTurnRecord>,
    seen: &mut HashMap<String, usize>,
    dedup_key: Option<String>,
    rec: JsonlTurnRecord,
) {
    if let Some(key) = dedup_key {
        if let Some(&idx) = seen.get(&key) {
            if let Some(prev) = turns.get_mut(idx) {
                prev.ts_ms = prev.ts_ms.max(rec.ts_ms);
                prev.is_sidechain = prev.is_sidechain || rec.is_sidechain;
                prev.in_tok = prev.in_tok.max(rec.in_tok);
                prev.out_tok = prev.out_tok.max(rec.out_tok);
                prev.cache_read = prev.cache_read.max(rec.cache_read);
                return;
            }
        }
        let idx = turns.len();
        seen.insert(key, idx);
    }
    turns.push(rec);
}

/// D9：使用标准 URL 解析安全提取主机与端口，绝不回显 query、path、fragment 或凭据密码；
/// 解析失败统一返回固定占位 `"custom"`。
pub(crate) fn extract_safe_host_strict(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
    {
        return "custom".to_string();
    }
    let parsed = if trimmed.contains("://") {
        reqwest::Url::parse(trimmed)
    } else {
        // 不含 scheme 时拒绝冒号-路径式伪 scheme 或孤立 user:pass，仅在加 https:// 后严格按标准 URL 解析
        reqwest::Url::parse(&format!("https://{trimmed}"))
    };
    let Ok(url) = parsed else {
        return "custom".to_string();
    };
    let Some(host) = url.host_str() else {
        return "custom".to_string();
    };
    if host.is_empty() {
        return "custom".to_string();
    }
    match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_string(),
    }
}

/// D12：带单调访问序的逐项 LRU 淘汰缓存，避免超过上限时整表清空导致缓存抖动。
#[derive(Debug, Default)]
pub(crate) struct BoundedLruCache<V> {
    seq: u64,
    entries: HashMap<PathBuf, (u64, V)>,
}

impl<V> BoundedLruCache<V> {
    pub(crate) fn new() -> Self {
        Self {
            seq: 0,
            entries: HashMap::new(),
        }
    }

    /// 命中并刷新访问序号。
    pub(crate) fn get_touch(&mut self, key: &PathBuf) -> Option<&V> {
        self.seq = self.seq.saturating_add(1);
        let next_seq = self.seq;
        if let Some((last_used, val)) = self.entries.get_mut(key) {
            *last_used = next_seq;
            return Some(val);
        }
        None
    }

    /// 插入或更新条目；达到 `capacity` 上限时仅逐项淘汰最久未访问的 1 条，绝不整表清空。
    pub(crate) fn insert_bounded(&mut self, key: PathBuf, val: V, capacity: usize) {
        let cap = capacity.max(1);
        self.seq = self.seq.saturating_add(1);
        let next_seq = self.seq;
        if let Some(slot) = self.entries.get_mut(&key) {
            *slot = (next_seq, val);
            return;
        }
        while self.entries.len() >= cap {
            let oldest_key = self
                .entries
                .iter()
                .min_by_key(|(_, (used, _))| *used)
                .map(|(k, _)| k.clone());
            match oldest_key {
                Some(k) => {
                    self.entries.remove(&k);
                }
                None => break,
            }
        }
        self.entries.insert(key, (next_seq, val));
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    #[cfg(test)]
    pub(crate) fn contains_key(&self, key: &PathBuf) -> bool {
        self.entries.contains_key(key)
    }
}

/// D12：专供 HUD 轻量刷新的本地扫描，跳过注册表/Shell/IDE/telemetry/scheduled-tasks/backups 与全量 JSONL 行为扫描。
pub(crate) fn scan_local_profile_for_hud_at(
    ctx: &super::local_scan::ProfileContext,
    now_ms: i64,
) -> super::local_scan::LocalAccountAudit {
    use super::local_scan::{
        scan_claude_json, scan_credentials_meta, scan_desktop_logs_at,
        scan_statusline_quota_from, LocalAccountAudit,
    };
    use std::collections::BTreeSet;

    let claude_json = scan_claude_json(ctx.claude_json_path.as_deref(), now_ms);
    let credentials = scan_credentials_meta(ctx.cli_config_dir.as_deref(), now_ms);
    let desktop = scan_desktop_logs_at(&ctx.desktop_data_dirs, now_ms);
    let statusline_usage = if ctx.scan_system_env {
        scan_statusline_quota_from(&super::statusline_bridge::default_statusline_quota_path())
    } else {
        None
    };
    let orca_usage = if ctx.scan_system_env {
        let active_org = desktop
            .latest_active_org_prefix
            .as_deref()
            .or_else(|| desktop.org_id_prefixes.first().map(String::as_str))
            .or(claude_json.org_uuid_prefix8.as_deref());
        super::orca_quota::probe_orca_claude_usage_for_org(
            active_org,
            ctx.claude_json_path.as_deref(),
        )
    } else {
        None
    };

    let cli_org = claude_json.org_uuid_prefix8.as_deref();
    let cross_client_org_mismatch = match cli_org {
        Some(cli) if !desktop.org_id_prefixes.is_empty() => {
            desktop.org_id_prefixes.iter().any(|d| d != cli)
        }
        _ => false,
    };
    let mut all_orgs: BTreeSet<String> = BTreeSet::new();
    if let Some(c) = cli_org {
        all_orgs.insert(c.to_string());
    }
    for d in &desktop.org_id_prefixes {
        all_orgs.insert(d.clone());
    }

    LocalAccountAudit {
        profile_id: ctx.profile_id.clone(),
        scanned_at_ms: now_ms,
        claude_json,
        credentials,
        hygiene: Default::default(),
        behavior: Default::default(),
        desktop,
        statusline_usage,
        orca_usage,
        cross_client_org_mismatch,
        all_observed_org_prefixes: all_orgs.into_iter().collect(),
    }
}

/// D5：桌面端日志扫描跨文件共享状态
pub(crate) struct DesktopLogScanState {
    pub(crate) summary: DesktopLogsSummary,
    pub(crate) org_set: BTreeSet<String>,
    pub(crate) account_set: BTreeSet<String>,
    pub(crate) latest_log_org: Option<(i64, String)>,
    pub(crate) latest_signed_plan: Option<(i64, String)>,
    pub(crate) sample_map: BTreeMap<String, LocalLogSample>,
}

impl DesktopLogScanState {
    pub(crate) fn new() -> Self {
        Self {
            summary: DesktopLogsSummary::default(),
            org_set: BTreeSet::new(),
            account_set: BTreeSet::new(),
            latest_log_org: None,
            latest_signed_plan: None,
            sample_map: BTreeMap::new(),
        }
    }
}

fn desktop_log_regexes() -> (&'static Regex, &'static Regex, &'static Regex, &'static Regex) {
    static RE_ORG: OnceLock<Regex> = OnceLock::new();
    static RE_429: OnceLock<Regex> = OnceLock::new();
    static RE_SIDE: OnceLock<Regex> = OnceLock::new();
    static RE_SIGNED_PLAN: OnceLock<Regex> = OnceLock::new();
    let re_org = RE_ORG.get_or_init(|| {
        Regex::new(
            r#"(?i)(?:(?:orgId|organization_uuid|organizationId|[?&]org)["'=:\s]+|/organizations/)([a-f0-9-]{8,36})"#,
        )
        .expect("re_org")
    });
    let re_429 = RE_429
        .get_or_init(|| Regex::new(r#"(?i)(?:http[/\s]+|status[_\s:=]+["']?)429\b"#).expect("re_429"));
    let re_side =
        RE_SIDE.get_or_init(|| Regex::new(r"(?i)sidesessions?\s*[:=]\s*(\d+)").expect("re_side"));
    let re_signed_plan = RE_SIGNED_PLAN.get_or_init(|| {
        Regex::new(r"(?i)the signed-in plan\s*\(\s*([a-z0-9_ -]{2,32}?)\s*\)").expect("re_plan")
    });
    (re_org, re_429, re_side, re_signed_plan)
}

fn push_desktop_sample(
    sample_map: &mut BTreeMap<String, LocalLogSample>,
    fname: &str,
    line_no: usize,
    last_ts: &str,
    cat: &str,
    sample_line: &str,
    no_ts_note: bool,
) {
    let key = format!("{cat}:{fname}");
    let sanitized = crate::maintenance::sanitize_sensitive_text(sample_line);
    let time_text = if !last_ts.is_empty() {
        last_ts.to_string()
    } else if no_ts_note {
        "无时间戳(保守计入)".into()
    } else {
        "近期".into()
    };
    let entry = sample_map.entry(key).or_insert(LocalLogSample {
        id: format!("audit-sample-{cat}-{fname}"),
        category: cat.to_string(),
        time: time_text.clone(),
        file_ref: format!("{fname}:{line_no}"),
        raw_sanitized: sanitized.clone(),
        count: 0,
    });
    entry.count += 1;
    entry.raw_sanitized = sanitized;
    entry.time = time_text;
    entry.file_ref = format!("{fname}:{line_no}");
}

struct LogLineCtx<'a> {
    trimmed: &'a str,
    lower: &'a str,
    fname: &'a str,
    line_no: usize,
    last_ts: &'a str,
    last_ts_ms: Option<i64>,
    line_ts_ms: Option<i64>,
}

fn record_ban_and_portal_signals(
    state: &mut DesktopLogScanState,
    re_org: &Regex,
    ctx: &LogLineCtx<'_>,
) {
    let (trimmed, lower, fname, line_no, last_ts, last_ts_ms) = (
        ctx.trimmed,
        ctx.lower,
        ctx.fname,
        ctx.line_no,
        ctx.last_ts,
        ctx.last_ts_ms,
    );
    let line_cls = super::log_line_classifier::classify_claude_log_line(trimmed);
    if line_cls.is_confirmed_account_ban {
        state.summary.account_banned_hits += 1;
        if line_cls.is_organization_disabled {
            state.summary.organization_disabled_hits += 1;
        }
        let line_orgs = super::log_line_classifier::extract_line_org_prefixes8(trimmed);
        if line_orgs.is_empty() {
            state.summary.unattributed_ban_hits += 1;
        } else {
            let hit_ts = last_ts_ms.unwrap_or(0);
            for org_p8 in line_orgs {
                state
                    .summary
                    .banned_org_hits
                    .entry(org_p8)
                    .and_modify(|prev| {
                        if (*prev <= 0 && hit_ts > 0) || (hit_ts > 0 && hit_ts < *prev) {
                            *prev = hit_ts;
                        }
                    })
                    .or_insert(hit_ts);
            }
        }
        push_desktop_sample(&mut state.sample_map, fname, line_no, last_ts, "account_banned", trimmed, false);
    }
    if !line_cls.verify_confirmed_tags.is_empty() {
        // 云端消解只认可事件本行时间，不借用前序日志。
        let last_ts_ms = ctx.line_ts_ms;
        state.summary.portal_verify_hits += 1;
        if let Some(ts_ms) = last_ts_ms {
            if state.summary.portal_latest_at_ms.map(|prev| ts_ms > prev).unwrap_or(true) {
                state.summary.portal_latest_at_ms = Some(ts_ms);
            }
        } else {
            state.summary.portal_has_unparsed_ts = true;
        }
        let mut matched_portal_org = false;
        for caps in re_org.captures_iter(trimmed) {
            if let Some(m) = caps.get(1) {
                let p8_low: String = m.as_str().chars().take(8).collect::<String>().to_ascii_lowercase();
                if p8_low.len() == 8 {
                    matched_portal_org = true;
                    if !state.summary.portal_org_prefixes.contains(&p8_low) {
                        state.summary.portal_org_prefixes.push(p8_low.clone());
                    }
                    if let Some(ts_ms) = last_ts_ms {
                        let prev = state.summary.portal_org_latest_at_ms.get(&p8_low).copied().unwrap_or(0);
                        if ts_ms > prev {
                            state.summary.portal_org_latest_at_ms.insert(p8_low, ts_ms);
                        }
                    } else if !state.summary.portal_org_unparsed_ts.contains(&p8_low) {
                        state.summary.portal_org_unparsed_ts.push(p8_low);
                    }
                }
            }
        }
        if !matched_portal_org {
            state.summary.unattributed_portal_hits += 1;
            if let Some(ts_ms) = last_ts_ms {
                if state.summary.unattributed_portal_latest_at_ms.map(|prev| ts_ms > prev).unwrap_or(true) {
                    state.summary.unattributed_portal_latest_at_ms = Some(ts_ms);
                }
            }
        }
        push_desktop_sample(&mut state.sample_map, fname, line_no, last_ts, "portal_verify", trimmed, false);
    } else if line_cls.is_weak_persona_clue {
        state.summary.weak_persona_clue_hits += 1;
    }
    if crate::watchdog::cross_account_match::is_cross_account_org_404_line(lower) {
        state.summary.cross_org_404_hits += 1;
        push_desktop_sample(&mut state.sample_map, fname, line_no, last_ts, "cross_org_404", trimmed, false);
    }
}

fn record_windowed_signals(
    state: &mut DesktopLogScanState,
    pending_ws_1006: &mut Vec<(Option<i64>, String, usize, String, bool)>,
    ctx: &LogLineCtx<'_>,
    now_ms: i64,
    in_local_preview_ctx: bool,
) {
    let (trimmed, lower, fname, line_no, last_ts, last_ts_ms) = (
        ctx.trimmed,
        ctx.lower,
        ctx.fname,
        ctx.line_no,
        ctx.last_ts,
        ctx.last_ts_ms,
    );
    let (_, re_429, re_side, re_signed_plan) = desktop_log_regexes();
    let (in_signal_7d, no_ts_signal) = evaluate_log_window(last_ts_ms, now_ms, SIGNAL_LOG_WINDOW_MS);
    let (in_high_risk_24h, _) = evaluate_log_window(last_ts_ms, now_ms, HIGH_RISK_LOG_WINDOW_MS);

    if in_signal_7d
        && (((lower.contains("authorize returned 403") || lower.contains("oauth failed"))
            && super::log_line_classifier::has_affirmative_keyword(lower, "permission_error"))
            || (super::log_line_classifier::has_affirmative_keyword(lower, "permission_error")
                && (super::log_line_classifier::has_exact_len_token(lower, 164)
                    || super::log_line_classifier::has_exact_len_token(lower, 156))))
    {
        state.summary.oauth_403_hits += 1;
        push_desktop_sample(&mut state.sample_map, fname, line_no, last_ts, "oauth_403", trimmed, no_ts_signal);
    }
    if super::disambiguate::is_credentialed_403_log_line(lower)
        && !lower.contains("credential: none")
    {
        for item in pending_ws_1006.iter_mut() {
            item.4 = true;
        }
        if in_signal_7d {
            state.summary.cookie_403_hits += 1;
            push_desktop_sample(&mut state.sample_map, fname, line_no, last_ts, "cookie_403", trimmed, no_ts_signal);
        }
    }
    if lower.contains("navigation to https://claude.ai/ failed with status code 403") {
        for item in pending_ws_1006.iter_mut() {
            item.4 = true;
        }
        if in_signal_7d {
            state.summary.cf_shield_403_hits += 1;
            push_desktop_sample(&mut state.sample_map, fname, line_no, last_ts, "cf_403", trimmed, no_ts_signal);
        }
    }
    if in_signal_7d && (re_429.is_match(lower) || lower.contains("rate_limit_error")) {
        state.summary.rate_limit_429_hits += 1;
        push_desktop_sample(&mut state.sample_map, fname, line_no, last_ts, "rate_429", trimmed, no_ts_signal);
    }
    if in_high_risk_24h && lower.contains("plan_changed") {
        state.summary.plan_changed_hits += 1;
    }
    if let Some(caps) = re_signed_plan.captures(trimmed) {
        if let Some(raw_plan) = caps.get(1).map(|m| m.as_str()) {
            if let Some(norm_plan) = super::local_scan::normalize_plan_label(Some(raw_plan), None, None) {
                let ts_val = last_ts_ms.unwrap_or(0);
                if state.latest_signed_plan.as_ref().map(|(p, _)| ts_val >= *p).unwrap_or(true) {
                    state.latest_signed_plan = Some((ts_val, norm_plan));
                }
            }
        }
    }
    if in_signal_7d && (lower.contains("5-hour limit") || lower.contains("hit your 5-hour")) {
        state.summary.five_hour_soft_lock_hits += 1;
    }
    if crate::watchdog::is_remote_tools_ws_authenticated_line(lower) {
        if let Some(rec_ms) = last_ts_ms {
            pending_ws_1006.retain(|(prev_ms, _, _, _, had_403)| {
                if *had_403 {
                    return true;
                }
                match prev_ms {
                    Some(p_ms) => !(0..=30_000).contains(&(rec_ms - *p_ms)),
                    None => true,
                }
            });
        }
    }
    if in_signal_7d
        && (lower.contains("err_connection_closed")
            || lower.contains("err_connection_reset")
            || lower.contains("socket closed: 1006"))
        && !crate::watchdog::is_local_preview_disconnect_line(lower, in_local_preview_ctx)
    {
        if crate::watchdog::is_remote_tools_ws_1006_line(lower) {
            let disp = if !last_ts.is_empty() {
                last_ts.to_string()
            } else if no_ts_signal {
                "无时间戳(保守计入)".into()
            } else {
                "近期".into()
            };
            pending_ws_1006.push((last_ts_ms, disp, line_no, trimmed.to_string(), false));
        } else {
            state.summary.disconnect_hits += 1;
            push_desktop_sample(&mut state.sample_map, fname, line_no, last_ts, "disconnect", trimmed, no_ts_signal);
        }
    }
    if in_signal_7d {
        if let Some(caps) = re_side.captures(lower) {
            if let Some(n) = caps.get(1).and_then(|m| m.as_str().parse::<u32>().ok()) {
                if n > state.summary.max_side_sessions_seen {
                    state.summary.max_side_sessions_seen = n;
                }
                if n >= 3 {
                    state.summary.high_side_session_hits += 1;
                }
            }
        }
    }
}

/// D5：扫描单个桌面端日志文件并聚合到共享状态（受时间窗与 MCP 隔离约束）
pub(crate) fn scan_single_desktop_log_file(
    path: &Path,
    fname: &str,
    now_ms: i64,
    state: &mut DesktopLogScanState,
) {
    let (re_org, _, _, _) = desktop_log_regexes();
    let is_mcp_log = super::log_line_classifier::is_mcp_log_filename(fname);
    let Ok(text) = super::obs::read_tail(path, super::local_scan::MAX_LOG_TAIL_BYTES) else {
        return;
    };
    state.summary.scanned_log_files += 1;
    if !is_mcp_log {
        super::local_scan::collect_non_mcp_log_orgs_and_accounts(
            &text,
            re_org,
            &mut state.org_set,
            &mut state.account_set,
        );
    }

    let mut last_ts = String::new();
    let mut last_ts_ms: Option<i64> = None;
    let mut lines_since_ts: usize = 0;
    let mut preview_tracker = crate::watchdog::LocalPreviewBlockTracker::default();
    let mut pending_ws_1006: Vec<(Option<i64>, String, usize, String, bool)> = Vec::new();

    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        let extracted_ts = super::local_scan::extract_log_line_timestamp(trimmed);
        let has_line_ts = extracted_ts.is_some();
        if let Some((disp, ms)) = extracted_ts {
            last_ts = disp;
            last_ts_ms = ms;
            lines_since_ts = 0;
        } else {
            lines_since_ts = lines_since_ts.saturating_add(1);
            if lines_since_ts > 8 {
                last_ts_ms = None;
            }
        }
        let in_local_preview_ctx = preview_tracker.observe_line(trimmed, &lower, has_line_ts);
        let line_no = idx + 1;

        if is_mcp_log {
            if lower.contains("[error]") || lower.contains("error:") {
                state.summary.mcp_error_hits += 1;
            }
            continue;
        }
        if !lower.contains("portal.anthropic.com/verify") {
            for caps in re_org.captures_iter(trimmed) {
                if let Some(m) = caps.get(1) {
                    let p8_low: String = m.as_str().chars().take(8).collect::<String>().to_ascii_lowercase();
                    if p8_low.len() == 8 {
                        let ts_val = last_ts_ms.unwrap_or(0);
                        if state.latest_log_org.as_ref().map(|(p, _)| ts_val >= *p).unwrap_or(true) {
                            state.latest_log_org = Some((ts_val, p8_low));
                        }
                    }
                }
            }
        }
        let line_ctx = LogLineCtx {
            trimmed,
            lower: &lower,
            fname,
            line_no,
            last_ts: &last_ts,
            last_ts_ms,
            line_ts_ms: if has_line_ts { last_ts_ms } else { None },
        };
        record_ban_and_portal_signals(state, re_org, &line_ctx);
        record_windowed_signals(
            state,
            &mut pending_ws_1006,
            &line_ctx,
            now_ms,
            in_local_preview_ctx,
        );
    }

    for (_, disp_ts, ln, raw_line, _) in pending_ws_1006 {
        state.summary.disconnect_hits += 1;
        push_desktop_sample(&mut state.sample_map, fname, ln, &disp_ts, "disconnect", &raw_line, false);
    }
}
