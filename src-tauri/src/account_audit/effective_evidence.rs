//! 账户审计有效证据单一真源（Batch 1 + Batch 2b）。
//! 统一消解本地日志、历史封禁缓存（`#ban_latched` / `#ban_residue_unattributed`）与云端核验快照，
//! 同步驱动 `LocalAccountTopology`、`RiskScoreInput`、`pending_issue_count` 与 `preflight` 单号锁。

use super::cloud_probe::CloudProbeSnapshot;
use super::local_scan::LocalAccountAudit;
use super::{
    collect_cli_stale_reasons, collect_session_dir_orphans, does_local_ban_apply_to_org,
    format_org_account_label, is_cache_ban_latched, is_cache_unattributed_ban_residue,
    log_line_classifier, AccountHygieneState, KnownAccountMeta, LocalAccountTopology,
    ProfileCloudCache,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// 账户拓扑有效证据结构化摘要（随 `LocalAccountTopology.evidence_summary` 下发前端）
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TopologyEvidenceSummary {
    pub cross_org_404_hits: usize,
    pub log_ban_hits: usize,
    pub latched_exact_ban_orgs: Vec<String>,
    #[serde(default)]
    pub unscoped_latched_ban: bool,
    #[serde(default)]
    pub cloud_confirmed_ban: bool,
    #[serde(default)]
    pub cloud_portal_hold: bool,
    pub unattributed_ban_residue: bool,
    pub pending_portal_orgs: Vec<String>,
    pub cleared_portal_orgs: Vec<String>,
    #[serde(default)]
    pub unattributed_portal_pending: bool,
    pub portal_raw_hits: usize,
    pub portal_latest_at_ms: Option<i64>,
    pub weak_persona_clue_hits: usize,
    /// `"none" | "confirmed_ban_or_race" | "portal_pending" | "env_ban_residue" | "mix_or_stale"`
    pub risk_kind: String,
    /// `"none" | "clean_both" | "reverify_portal" | "inspect_residue" | "clean_cli"`
    pub action_hint: String,
}

/// 跨拓扑、评分、待处理计数与 preflight 复用的有效审计证据真源
#[derive(Debug, Clone, Default)]
pub struct EffectiveAuditEvidence {
    pub cross_org_404_hits: usize, pub log_ban_hits: usize,
    pub confirmed_log_ban_orgs: Vec<String>, pub has_unscoped_confirmed_log_ban: bool,
    pub latched_exact_ban_orgs: Vec<String>, pub has_unscoped_latched_ban: bool,
    pub unattributed_ban_residue: bool,
    pub pending_portal_orgs: Vec<String>, pub cleared_portal_orgs: Vec<String>,
    pub unattributed_portal_pending: bool, pub portal_raw_hits: usize,
    pub portal_latest_at_ms: Option<i64>, pub weak_persona_clue_hits: usize,
    pub account_banned: bool, pub cloud_confirmed_ban: bool, pub cloud_portal_hold: bool, pub primary_portal_cleared: bool,
    pub primary_portal_pending: bool, pub portal_hold: bool,
}

struct ExtraEvidence<'a> { extra_confirmed_ban_orgs: &'a [String], extra_portal_orgs: &'a [String] }

/// 供 `preflight::evaluate_single_account_lock` 复用的输入参数
pub struct PreflightLockInput<'a> {
    pub err_code: &'a str, pub topology: &'a LocalAccountTopology,
    pub merged_short_labels: &'a [String], pub desktop_short_labels: &'a [String],
    pub cli_status_text: &'a str, pub detected_count: usize,
    pub has_cross_race: bool, pub race_count: usize,
    pub internal_account_mismatch: bool, pub is_multi_surface_or_count: bool,
}

/// 供 `preflight::evaluate_single_account_lock` 复用的统一原因映射输出
#[derive(Debug, Clone)]
pub struct PreflightLockBranch {
    pub is_fail: bool, pub summary: String, pub guide: String,
    pub fix_label: Option<String>, pub ev_lines: Vec<String>,
}

impl EffectiveAuditEvidence {
    pub fn has_confirmed_ban_or_race(&self) -> bool {
        self.cross_org_404_hits > 0
            || !self.confirmed_log_ban_orgs.is_empty()
            || self.has_unscoped_confirmed_log_ban
            || !self.latched_exact_ban_orgs.is_empty()
            || self.has_unscoped_latched_ban
            || self.cloud_confirmed_ban
    }
    pub fn has_pending_portal(&self) -> bool {
        !self.pending_portal_orgs.is_empty() || self.unattributed_portal_pending
    }
    pub fn has_high_risk_contamination(&self) -> bool {
        self.has_confirmed_ban_or_race() || self.has_pending_portal() || self.unattributed_ban_residue
    }
    pub fn active_restricted_orgs(&self) -> Vec<String> {
        let mut out = Vec::new();
        for o in self.confirmed_log_ban_orgs.iter().chain(&self.latched_exact_ban_orgs).chain(&self.pending_portal_orgs) {
            push_unique_lower(&mut out, o);
        }
        out
    }
    pub fn to_summary(&self, risk_kind: &str, action_hint: &str) -> TopologyEvidenceSummary {
        TopologyEvidenceSummary {
            cross_org_404_hits: self.cross_org_404_hits, log_ban_hits: self.log_ban_hits,
            latched_exact_ban_orgs: self.latched_exact_ban_orgs.clone(),
            unscoped_latched_ban: self.has_unscoped_latched_ban,
            cloud_confirmed_ban: self.cloud_confirmed_ban,
            cloud_portal_hold: self.cloud_portal_hold,
            unattributed_ban_residue: self.unattributed_ban_residue,
            pending_portal_orgs: self.pending_portal_orgs.clone(), cleared_portal_orgs: self.cleared_portal_orgs.clone(),
            unattributed_portal_pending: self.unattributed_portal_pending,
            portal_raw_hits: self.portal_raw_hits, portal_latest_at_ms: self.portal_latest_at_ms,
            weak_persona_clue_hits: self.weak_persona_clue_hits,
            risk_kind: risk_kind.to_string(), action_hint: action_hint.to_string(),
        }
    }
}

fn push_unique_lower(list: &mut Vec<String>, raw: &str) {
    let norm = raw.trim().to_ascii_lowercase();
    if !norm.is_empty() && !list.iter().any(|x| x == &norm) { list.push(norm); }
}

fn norm_opt(raw: Option<&str>) -> Option<String> {
    raw.map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty())
}

/// 逐组织判定 Portal 是否已被严格更晚的同组织健康云端核验消解（早于/等于/无时间戳/探针 unknown/跨组织一律不放行）
fn evaluate_portal_orgs(
    local: &LocalAccountAudit,
    cache: Option<&ProfileCloudCache>,
    cloud_snap: Option<&CloudProbeSnapshot>,
    primary_org: Option<&str>,
    extra_portal_orgs: &[String],
) -> (Vec<String>, Vec<String>, bool, bool, bool) {
    let primary_norm = norm_opt(primary_org);
    let mut candidates = Vec::new();
    for o in local.desktop.portal_org_prefixes.iter().chain(extra_portal_orgs) {
        push_unique_lower(&mut candidates, o);
    }
    let has_unattributed_portal = local.desktop.unattributed_portal_hits > 0
        || (local.desktop.portal_verify_hits > 0 && local.desktop.portal_org_prefixes.is_empty());
    let mut unattributed_portal_pending = false;
    let unattributed_applies_to_primary = has_unattributed_portal
        && local.all_observed_org_prefixes.len() <= 1
        && primary_norm.is_some();
    if has_unattributed_portal {
        if let Some(cur) = primary_norm.as_ref().filter(|_| local.all_observed_org_prefixes.len() <= 1) {
            push_unique_lower(&mut candidates, cur);
        } else {
            unattributed_portal_pending = true;
        }
    }

    let multi = candidates.len() > 1;
    let (mut pending, mut cleared) = (Vec::new(), Vec::new());
    for org in &candidates {
        let cloud_matches_org = cloud_snap.is_some_and(|s| {
            norm_opt(s.org_id_prefix8.as_deref())
                .or_else(|| norm_opt(cache.and_then(|c| c.bound_org_prefix8.as_deref())))
                .as_deref() == Some(org.as_str())
        });
        let merge_unattributed = unattributed_applies_to_primary && primary_norm.as_deref() == Some(org.as_str());
        let portal_ts = if merge_unattributed {
            [
                local.desktop.portal_org_latest_at_ms.get(org).copied(),
                local.desktop.portal_latest_at_ms,
                local.desktop.unattributed_portal_latest_at_ms,
            ]
            .into_iter()
            .flatten()
            .max()
            .unwrap_or(0)
        } else {
            local.desktop.portal_org_latest_at_ms.get(org).copied()
                .or_else(|| (!multi).then_some(local.desktop.portal_latest_at_ms).flatten())
                .unwrap_or(0)
        };
        let unattributed_missing_ts = merge_unattributed
            && (local.desktop.portal_has_unparsed_ts
                || (local.desktop.unattributed_portal_hits > 0
                    && local.desktop.unattributed_portal_latest_at_ms.is_none()));
        let org_unparsed_ts = local.desktop.portal_org_unparsed_ts.iter().any(|o| o.eq_ignore_ascii_case(org))
            || unattributed_missing_ts
            || (local.desktop.portal_has_unparsed_ts && (local.desktop.portal_org_unparsed_ts.is_empty() || !multi));
        let ok = cloud_matches_org
            && !org_unparsed_ts
            && portal_ts > 0
            && cloud_snap.is_some_and(|s| {
                s.portal_state == "clear" && !s.portal_hold && s.chat_available
                    && s.chat_probe_state == "ok" && s.kyc_probe_ok
                    && !super::disambiguate::is_kyc_blocked_status(s.persona_kyc_status.as_deref())
                    && !s.is_banned && s.verified_at_ms > portal_ts
            });
        if ok { cleared.push(org.clone()); } else { pending.push(org.clone()); }
    }

    let primary_cleared = primary_norm.as_deref().is_some_and(|c| cleared.iter().any(|o| o == c));
    let primary_pending = primary_norm.as_deref().is_some_and(|c| pending.iter().any(|o| o == c))
        || (primary_norm.is_none() && unattributed_portal_pending);
    (pending, cleared, unattributed_portal_pending, primary_cleared, primary_pending)
}

/// 单一真源评估入口：联合评估本地扫描、历史缓存与云端快照，并记录脱敏结构化决策事件
pub fn evaluate_effective_evidence(
    local: &LocalAccountAudit,
    cache: Option<&ProfileCloudCache>,
    cloud_snap: Option<&CloudProbeSnapshot>,
    primary_org: Option<&str>,
    bound_org_matches_primary: bool,
    cross_race_hits: usize,
) -> EffectiveAuditEvidence {
    let ev = evaluate_effective_evidence_inner(
        local, cache, cloud_snap, primary_org, bound_org_matches_primary, cross_race_hits,
        ExtraEvidence { extra_confirmed_ban_orgs: &[], extra_portal_orgs: &[] },
    );
    let risk_kind = if ev.has_confirmed_ban_or_race() { "confirmed_ban_or_race" }
        else if ev.has_pending_portal() { "portal_pending" }
        else if ev.unattributed_ban_residue { "env_ban_residue" }
        else { "none" };
    crate::logger::log_event(
        "INFO", "account_audit", "effective_evidence_resolved", None, "账户有效证据消解完成",
        Some(serde_json::json!({
            "primaryOrg": norm_opt(primary_org), "riskKind": risk_kind,
            "crossOrg404": ev.cross_org_404_hits, "logBanHits": ev.log_ban_hits,
            "confirmedLogBanOrgs": ev.confirmed_log_ban_orgs, "latchedExactBanOrgs": ev.latched_exact_ban_orgs,
            "unscopedLatchedBan": ev.has_unscoped_latched_ban,
            "unattributedBanResidue": ev.unattributed_ban_residue, "pendingPortalOrgs": ev.pending_portal_orgs,
            "clearedPortalOrgs": ev.cleared_portal_orgs, "unattributedPortalPending": ev.unattributed_portal_pending,
            "weakPersonaClueHits": ev.weak_persona_clue_hits,
            "accountBanned": ev.account_banned, "portalHold": ev.portal_hold, "hasCloudSnap": cloud_snap.is_some(),
        })),
    );
    ev
}

fn evaluate_effective_evidence_inner(
    local: &LocalAccountAudit,
    cache: Option<&ProfileCloudCache>,
    cloud_snap: Option<&CloudProbeSnapshot>,
    primary_org: Option<&str>,
    bound_org_matches_primary: bool,
    cross_race_hits: usize,
    extra: ExtraEvidence<'_>,
) -> EffectiveAuditEvidence {
    let primary_norm = norm_opt(primary_org);
    let mut confirmed_log_ban_orgs = Vec::new();
    for org in local.desktop.banned_org_hits.keys().map(String::as_str).chain(extra.extra_confirmed_ban_orgs.iter().map(String::as_str)) {
        push_unique_lower(&mut confirmed_log_ban_orgs, org);
    }
    let has_unscoped_confirmed_log_ban = local.desktop.account_banned_hits > 0
        && local.desktop.banned_org_hits.is_empty()
        && local.desktop.unattributed_ban_hits == 0;
    if has_unscoped_confirmed_log_ban && local.all_observed_org_prefixes.len() <= 1 {
        if let Some(ref cur) = primary_norm { push_unique_lower(&mut confirmed_log_ban_orgs, cur); }
    }

    let mut latched_exact_ban_orgs = Vec::new();
    let cache_exact_latched = is_cache_ban_latched(cache);
    let mut has_unscoped_latched_ban = false;
    if cache_exact_latched {
        if let Some(bo) = norm_opt(cache.and_then(|c| c.bound_org_prefix8.as_deref())) {
            let matches_local = bound_org_matches_primary
                || local.all_observed_org_prefixes.iter().chain(&local.desktop.org_id_prefixes).any(|o| o.eq_ignore_ascii_case(&bo));
            if matches_local { push_unique_lower(&mut latched_exact_ban_orgs, &bo); }
        } else if let Some(ref cur) = primary_norm {
            push_unique_lower(&mut latched_exact_ban_orgs, cur);
        } else {
            has_unscoped_latched_ban = true;
        }
    }

    let unattributed_ban_residue =
        local.desktop.unattributed_ban_hits > 0 || is_cache_unattributed_ban_residue(cache);
    let local_ban_for_primary = does_local_ban_apply_to_org(&local.desktop, primary_norm.as_deref(), local.all_observed_org_prefixes.len());
    let latched_ban_for_primary = cache_exact_latched
        && (cache.and_then(|c| c.bound_org_prefix8.as_deref()).is_none() || bound_org_matches_primary);
    let cloud_confirmed_ban = cloud_snap.is_some_and(|s| s.is_banned);
    let account_banned = local_ban_for_primary || latched_ban_for_primary || cloud_confirmed_ban;

    let cloud_portal_hold = cloud_snap.is_some_and(|s| s.portal_hold);
    let (mut pending_portal_orgs, mut cleared_portal_orgs, mut unattributed_portal_pending, primary_portal_cleared, mut primary_portal_pending) =
        evaluate_portal_orgs(local, cache, cloud_snap, primary_norm.as_deref(), extra.extra_portal_orgs);
    if cloud_portal_hold {
        let cloud_hold_org = norm_opt(cloud_snap.and_then(|s| s.org_id_prefix8.as_deref())).or(primary_norm.clone());
        if let Some(org) = cloud_hold_org {
            cleared_portal_orgs.retain(|o| !o.eq_ignore_ascii_case(&org));
            push_unique_lower(&mut pending_portal_orgs, &org);
            if primary_norm.as_deref() == Some(org.as_str()) { primary_portal_pending = true; }
        } else {
            unattributed_portal_pending = true;
        }
    }

    EffectiveAuditEvidence {
        cross_org_404_hits: local.desktop.cross_org_404_hits + cross_race_hits,
        log_ban_hits: local.desktop.account_banned_hits, confirmed_log_ban_orgs,
        has_unscoped_confirmed_log_ban, latched_exact_ban_orgs, has_unscoped_latched_ban,
        unattributed_ban_residue,
        pending_portal_orgs, cleared_portal_orgs, unattributed_portal_pending,
        portal_raw_hits: local.desktop.portal_verify_hits, portal_latest_at_ms: local.desktop.portal_latest_at_ms,
        weak_persona_clue_hits: local.desktop.weak_persona_clue_hits, account_banned, cloud_confirmed_ban, cloud_portal_hold,
        primary_portal_cleared: primary_portal_cleared && !primary_portal_pending, primary_portal_pending,
        portal_hold: cloud_portal_hold || primary_portal_pending || unattributed_portal_pending,
    }
}

fn compose_high_risk_topology(
    ev: &EffectiveAuditEvidence,
    is_mix: bool,
    fmt: &dyn Fn(&str) -> String,
) -> (String, String, &'static str, &'static str) {
    let join_labels = |orgs: &[String]| orgs.iter().map(|o| fmt(o)).collect::<Vec<_>>().join(" / ");
    if ev.has_confirmed_ban_or_race() {
        let mut reasons = Vec::new();
        if ev.cross_org_404_hits > 0 { reasons.push(format!("跨组织竞态 {} 次", ev.cross_org_404_hits)); }
        if !ev.confirmed_log_ban_orgs.is_empty() {
            reasons.push(format!("日志封禁（{}）", join_labels(&ev.confirmed_log_ban_orgs)));
        } else if ev.has_unscoped_confirmed_log_ban {
            reasons.push(format!("日志封禁残留 {} 条", ev.log_ban_hits));
        }
        if !ev.latched_exact_ban_orgs.is_empty() {
            reasons.push(format!("历史封禁缓存（{}）", join_labels(&ev.latched_exact_ban_orgs)));
        } else if ev.has_unscoped_latched_ban {
            reasons.push("历史封禁缓存（未绑定组织）".into());
        }
        if ev.cloud_confirmed_ban { reasons.push("云端核验实锤封禁".into()); }
        if ev.unattributed_ban_residue { reasons.push("存在无归属环境封禁残留".into()); }
        if !ev.pending_portal_orgs.is_empty() {
            reasons.push(format!("待复核身份验证（{}）", join_labels(&ev.pending_portal_orgs)));
        } else if ev.unattributed_portal_pending {
            reasons.push("待复核身份验证（未归属）".into());
        }
        if is_mix { reasons.push("并存在跨端/多号混登".into()); }
        return (
            format!("高危连坐预警：{}，建议立即双端彻底备份清理", reasons.join("，")),
            "检测到实锤封禁记录或跨 orgId 竞态；登录健康新号前请先通过分项清单双端彻底清理残留。".into(),
            "confirmed_ban_or_race",
            "clean_both",
        );
    }
    if ev.has_pending_portal() {
        let is_cloud_only_hold = ev.portal_raw_hits == 0 && ev.cloud_portal_hold;
        let mut headline = if is_cloud_only_hold {
            if !ev.pending_portal_orgs.is_empty() {
                format!("身份验证待复核：云端核验触发 Portal 挂起（{}）", join_labels(&ev.pending_portal_orgs))
            } else {
                "身份验证待复核：云端核验触发 Portal 挂起".into()
            }
        } else if !ev.pending_portal_orgs.is_empty() {
            let dual = if ev.cloud_portal_hold { "（云端与本地均检出挂起）" } else { "" };
            format!("身份验证待复核：含待验证号（{}）{dual}", join_labels(&ev.pending_portal_orgs))
        } else {
            format!("身份验证待复核：本地日志命中 {} 次验证拦截", ev.portal_raw_hits.max(1))
        };
        if ev.unattributed_ban_residue { headline.push_str("，并伴随无归属环境残留"); }
        if is_mix { headline.push_str("，并存在跨端/多号混登"); }
        headline.push_str(if is_cloud_only_hold {
            "，请先完成官方身份验证后再重验云端"
        } else {
            "，请先复核云端状态或完成身份验证"
        });
        let detail = if is_cloud_only_hold {
            "云端核验结果显示当前账号触发官方 Portal 挂起（本地日志无拦截记录），尚未确认永久封禁；请先完成官方身份验证后再复核云端状态，勿误判为永久封禁而盲目清理双端。".into()
        } else {
            "检测到官方身份验证拦截记录且尚无严格更晚的同组织健康云端核验；请先核验云端状态或完成验证，勿误判为永久封禁而盲目清理双端。".into()
        };
        return (headline, detail, "portal_pending", "reverify_portal");
    }
    let mix_suffix = if is_mix { "，并存在跨端/多号混登" } else { "" };
    (
        format!("环境封禁残留提醒：检测到无归属封禁历史残留（未关联当前活跃账号）{mix_suffix}，请排查日志与缓存来源"),
        "历史日志或缓存中存在未绑定具体 orgId 的封禁痕迹，系统未将其归咎于当前活跃账号；请先核查残留来源，或在完成最新同组织云端健康核验后自动消解。".into(),
        "env_ban_residue",
        "inspect_residue",
    )
}

/// 基于唯一 `EffectiveAuditEvidence` 构建完整 `LocalAccountTopology`
pub fn build_topology_from_evidence(
    local: &LocalAccountAudit,
    ev: &EffectiveAuditEvidence,
    known_map: &HashMap<String, KnownAccountMeta>,
) -> LocalAccountTopology {
    let fmt = |o: &str| format_org_account_label(o, local, known_map);
    let desktop_accounts: Vec<String> = local.desktop.org_id_prefixes.iter().map(|o| fmt(o)).collect();
    let desktop_status = match local.desktop.org_id_prefixes.len() { 0 => "empty", 1 => "single", _ => "multi" }.to_string();
    let cli_org = local.claude_json.org_uuid_prefix8.as_deref();
    let cli_account = cli_org.map(fmt);
    let has_cli_presence = cli_org.is_some() || local.credentials.exists || local.claude_json.cached_usage.is_some();
    let has_cli_cleanup_target = has_cli_presence || local.hygiene.backup_file_count > 0;
    let cli_stale_reasons = collect_cli_stale_reasons(local);
    let cli_status = if !has_cli_presence && cli_stale_reasons.is_empty() { "empty" }
        else if !cli_stale_reasons.is_empty() { "stale_or_polluted" } else { "active" }.to_string();
    let session_dir_orphans = collect_session_dir_orphans(local, cli_org);

    let mut merged_orgs = local.desktop.org_id_prefixes.clone();
    if let Some(c) = cli_org {
        if !merged_orgs.iter().any(|x| x.eq_ignore_ascii_case(c)) { merged_orgs.push(c.to_string()); }
    }
    let active_restricted = ev.active_restricted_orgs();
    let same_acct_multi = !ev.has_high_risk_contamination()
        && log_line_classifier::is_verified_same_account_multi_org(
            &merged_orgs, &[], local, &active_restricted, ev.cross_org_404_hits > 0, known_map,
        );
    let is_mix = !same_acct_multi && (local.cross_client_org_mismatch || local.desktop.org_id_prefixes.len() > 1);

    let (hygiene_state, headline, detail, risk_kind, action_hint) = if ev.has_high_risk_contamination() {
        let (h, d, rk, ah) = compose_high_risk_topology(ev, is_mix, &fmt);
        (AccountHygieneState::HighRiskBanContamination, h, d, rk, ah)
    } else if is_mix {
        let desk_str = if desktop_accounts.is_empty() { "无".into() } else { desktop_accounts.join(" / ") };
        let cli_str = cli_account.as_deref().unwrap_or("未登录");
        (
            AccountHygieneState::CrossSurfaceMix,
            format!("跨端混登预警：桌面端 [{desk_str}] 与 CLI [{cli_str}] 账号不一致"),
            "桌面端与 CLI 当前记录属于不同账号；打开分项清理弹窗可默认双端全清，也可取消勾选保留你想留的那一端。".into(),
            "mix_or_stale", "clean_both",
        )
    } else if !cli_stale_reasons.is_empty() {
        let cli_str = cli_account.as_deref().unwrap_or("CLI 旧残留");
        let desk_note = if local.desktop.org_id_prefixes.is_empty() { "桌面端已清空" } else { "桌面端已登录" };
        (
            AccountHygieneState::SingleSurfaceStaleOrPolluted,
            format!("{desk_note}，但 CLI 仍残留失效/跨号旧数据（{cli_str}）：{}", cli_stale_reasons.join("；")),
            "若该 CLI 旧号已停用或封禁，继续在本机登录新号极易触发同机连坐！建议立即点击「清理 CLI 凭据与备份」或打开分项清理彻底洗净。".into(),
            "mix_or_stale", "clean_cli",
        )
    } else if local.desktop.org_id_prefixes.is_empty() && cli_org.is_none() {
        if !session_dir_orphans.is_empty() {
            (
                AccountHygieneState::SingleSurfaceStaleOrPolluted,
                format!("桌面端与 CLI 登录态已清空，但 Claude-Data 仍残留 {} 个历史账号会话目录（{}）", session_dir_orphans.len(), session_dir_orphans.join(" / ")),
                "旧账号绑定的本地会话目录仍携带组织标识；登录新主号前建议打开分项清理勾选「账号绑定会话历史」彻底清空防跨号关联。".into(),
                "mix_or_stale", if has_cli_cleanup_target { "clean_cli" } else { "clean_both" },
            )
        } else {
            (AccountHygieneState::CleanEmpty, "本机桌面端与 CLI 均已清空，无登录态与会话残留，可安全登录新主号".into(), "桌面端与 CLI 均未检测到活跃登录态或污染记录。".into(), "none", "none")
        }
    } else if !local.desktop.org_id_prefixes.is_empty() && cli_org.is_some() {
        let (h, d) = if same_acct_multi {
            (format!("同一账号关联 {} 个工作空间/组织（{}），单号多空间无跨号混登", merged_orgs.len(), desktop_accounts.join(" / ")), "桌面端与 CLI 实证归属同一 accountId 下的多个关联组织（如个人空间与 Team 组织），并非多账号混登。".into())
        } else {
            let lbl = desktop_accounts.first().cloned().or_else(|| cli_account.clone()).unwrap_or_else(|| "单一主号".into());
            (format!("桌面端与 CLI 同号一致（{lbl}），无混登或跨 orgId 竞态"), "双端组织完全一致、无失效凭据与跨号残留。".into())
        };
        (AccountHygieneState::CleanSyncedSingle, h, d, "none", "none")
    } else if !local.desktop.org_id_prefixes.is_empty() {
        let (h, d) = if same_acct_multi {
            (format!("仅桌面端已登录 · 同一账号关联 {} 个组织（{}），单号多空间无混登", merged_orgs.len(), desktop_accounts.join(" / ")), "当前单一 accountId 下关联多个工作空间/组织（如个人空间与 Team 组织），CLI 已清空，无多账号混登风险。".into())
        } else {
            (format!("仅桌面端已登录（{}）· CLI 已清空，单端环境纯净", desktop_accounts[0]), "当前仅桌面端存在单一登录态，CLI 未登录且无残留，无跨端混登风险。".into())
        };
        (AccountHygieneState::SingleSurfaceClean, h, d, "none", "none")
    } else {
        let lbl = cli_account.clone().unwrap_or_else(|| "CLI 账号".into());
        (AccountHygieneState::SingleSurfaceClean, format!("桌面端已清空 · 仅 CLI 保留登录态（{lbl}），如准备换新号请先清理 CLI 旧号"), "桌面端当前无登录态，仅 CLI 仍保留账号记录；若你打算在桌面端登录另一个新号，务必先一键清理 CLI 凭据与旧备份防连坐。".into(), "none", "none")
    };

    LocalAccountTopology {
        hygiene_state, headline, detail, desktop_status, desktop_accounts, cli_status,
        cli_account, cli_stale_reasons, session_dir_orphans, has_cli_cleanup_target,
        evidence_summary: Some(ev.to_summary(risk_kind, action_hint)),
    }
}

/// 缺云端缓存视图（供 `evaluate_account_topology` 复用）：严格保守区分本地待复核验证与实锤封禁
pub fn evaluate_topology_local_only(
    local: &LocalAccountAudit,
    restricted_orgs: &[String],
    cross_race_hits: usize,
    known_map: &HashMap<String, KnownAccountMeta>,
) -> LocalAccountTopology {
    let (mut extra_ban, mut extra_portal) = (Vec::new(), Vec::new());
    let local_has_no_ban = local.desktop.account_banned_hits == 0 && local.desktop.unattributed_ban_hits == 0;
    for org in restricted_orgs {
        let in_portal = local.desktop.portal_org_prefixes.iter().any(|p| p.eq_ignore_ascii_case(org));
        let in_ban = local.desktop.banned_org_hits.keys().any(|b| b.eq_ignore_ascii_case(org));
        if in_portal && !in_ban && local_has_no_ban { push_unique_lower(&mut extra_portal, org); }
        else { push_unique_lower(&mut extra_ban, org); }
    }
    evaluate_topology_local_only_split(local, &extra_ban, &extra_portal, cross_race_hits, known_map)
}

/// 显式分离实锤封禁组织与 Portal 组织的缺云端拓扑评估（供 `preflight::evaluate_single_account_lock` 调用）
pub fn evaluate_topology_local_only_split(
    local: &LocalAccountAudit,
    banned_orgs: &[String],
    portal_orgs: &[String],
    cross_race_hits: usize,
    known_map: &HashMap<String, KnownAccountMeta>,
) -> LocalAccountTopology {
    let primary_org = local.desktop.latest_active_org_prefix.as_deref()
        .or_else(|| local.desktop.org_id_prefixes.first().map(String::as_str))
        .or(local.claude_json.org_uuid_prefix8.as_deref());
    let (mut extra_ban, mut extra_portal) = (Vec::new(), Vec::new());
    for org in banned_orgs { push_unique_lower(&mut extra_ban, org); }
    for org in portal_orgs { push_unique_lower(&mut extra_portal, org); }
    let ev = evaluate_effective_evidence_inner(
        local, None, None, primary_org, false, cross_race_hits,
        ExtraEvidence { extra_confirmed_ban_orgs: &extra_ban, extra_portal_orgs: &extra_portal },
    );
    build_topology_from_evidence(local, &ev, known_map)
}

/// 合并 `watchdog::AccountLogAudit` 的分离列表与兼容 `restricted_org_ids` 并集，并可选接入持久化 `cache`
/// 遵循与 `account_audit::build_account_audit_report_with_known` 100% 一致的同主号校验：
/// - 透传 `cache` 让 `#ban_latched` 与 `#ban_residue_unattributed` 在控制台单号锁中 100% 生效；
/// - 仅当 `cloud_snap` 匹配当前主号且有效时，才作为 C3 Portal 消解依据（绝不跨组织洗白）。
pub fn evaluate_topology_from_watchdog_audit_with_cache(
    local: &LocalAccountAudit,
    cache: Option<&ProfileCloudCache>,
    banned_orgs: &[String],
    portal_orgs: &[String],
    restricted_orgs: &[String],
    cross_race_hits: usize,
    known_map: &HashMap<String, KnownAccountMeta>,
) -> LocalAccountTopology {
    let (mut split_ban, mut split_portal) = (Vec::new(), Vec::new());
    for org in banned_orgs { push_unique_lower(&mut split_ban, org); }
    for org in portal_orgs { push_unique_lower(&mut split_portal, org); }
    let local_has_no_ban = local.desktop.account_banned_hits == 0 && local.desktop.unattributed_ban_hits == 0;
    for org in restricted_orgs {
        if split_ban.iter().any(|b| b.eq_ignore_ascii_case(org))
            || split_portal.iter().any(|p| p.eq_ignore_ascii_case(org))
        {
            continue;
        }
        let in_local_portal = local.desktop.portal_org_prefixes.iter().any(|p| p.eq_ignore_ascii_case(org));
        let in_local_ban = local.desktop.banned_org_hits.keys().any(|b| b.eq_ignore_ascii_case(org));
        if in_local_portal && !in_local_ban && local_has_no_ban {
            push_unique_lower(&mut split_portal, org);
        } else {
            push_unique_lower(&mut split_ban, org);
        }
    }

    let desktop_first_org = local
        .desktop
        .latest_active_org_prefix
        .as_deref()
        .or_else(|| local.desktop.org_id_prefixes.first().map(String::as_str));
    let cli_org = local.claude_json.org_uuid_prefix8.as_deref();
    let raw_snap = cache.and_then(|c| c.last_snapshot.as_ref());
    let cloud_verified = raw_snap.is_some() && cache.and_then(|c| c.last_verified_at_ms).is_some();
    let cloud_org = raw_snap
        .and_then(|s| s.org_id_prefix8.as_deref())
        .or_else(|| cache.and_then(|c| c.bound_org_prefix8.as_deref()));
    let eq_opt = |a: Option<&str>, b: Option<&str>| match (a, b) {
        (Some(x), Some(y)) => x.eq_ignore_ascii_case(y),
        _ => false,
    };
    let bound_org_matches_local_primary = cache
        .and_then(|p| p.bound_org_prefix8.as_deref())
        .map(|bo| {
            desktop_first_org
                .map(|de| bo.eq_ignore_ascii_case(de))
                .unwrap_or_else(|| cli_org.map(|ce| bo.eq_ignore_ascii_case(ce)).unwrap_or(false))
        })
        .unwrap_or(false);
    let unattributed_ban_snap = raw_snap.is_some_and(|s| {
        s.is_banned
            && cloud_org.is_none()
            && (bound_org_matches_local_primary || (desktop_first_org.is_none() && cli_org.is_none()))
    });
    let cloud_applies_to_primary = cloud_verified
        && (unattributed_ban_snap
            || if desktop_first_org.is_some() {
                eq_opt(cloud_org, desktop_first_org)
            } else {
                cli_org.is_none() || eq_opt(cloud_org, cli_org)
            });
    let primary_org = if cloud_applies_to_primary {
        cloud_org.or(desktop_first_org).or(cli_org)
    } else {
        desktop_first_org.or(cli_org)
    };
    let effective_cloud_snap = if cloud_applies_to_primary { raw_snap } else { None };
    let final_bound_org_matches_primary = cache
        .and_then(|p| p.bound_org_prefix8.as_deref())
        .zip(primary_org)
        .map(|(bo, cur)| bo.eq_ignore_ascii_case(cur))
        .unwrap_or(false);
    let ev = evaluate_effective_evidence_inner(
        local,
        cache,
        effective_cloud_snap,
        primary_org,
        final_bound_org_matches_primary,
        cross_race_hits,
        ExtraEvidence {
            extra_confirmed_ban_orgs: &split_ban,
            extra_portal_orgs: &split_portal,
        },
    );
    build_topology_from_evidence(local, &ev, known_map)
}

/// 合并 `watchdog::AccountLogAudit` 的分离列表与兼容 `restricted_org_ids` 并集（无缓存兼容入口）
pub fn evaluate_topology_from_watchdog_audit(
    local: &LocalAccountAudit,
    banned_orgs: &[String],
    portal_orgs: &[String],
    restricted_orgs: &[String],
    cross_race_hits: usize,
    known_map: &HashMap<String, KnownAccountMeta>,
) -> LocalAccountTopology {
    evaluate_topology_from_watchdog_audit_with_cache(
        local, None, banned_orgs, portal_orgs, restricted_orgs, cross_race_hits, known_map,
    )
}

/// 供 `preflight::evaluate_single_account_lock` 共用的高危/多号/待复核原因映射（零 orgId / 零“主号”文案）
pub fn map_preflight_lock_branch(input: &PreflightLockInput<'_>) -> PreflightLockBranch {
    let err_code = input.err_code;
    let risk_kind = input.topology.evidence_summary.as_ref().map(|s| s.risk_kind.as_str()).unwrap_or("none");
    let desc_list = if input.merged_short_labels.is_empty() { "当前账号记录".into() } else { input.merged_short_labels.join(" / ") };
    let desktop_text = if input.desktop_short_labels.is_empty() { "未登录".into() } else { input.desktop_short_labels.join(" / ") };

    if !input.is_multi_surface_or_count && !input.has_cross_race && !input.internal_account_mismatch {
        if risk_kind == "portal_pending" {
            let summary_opt = input.topology.evidence_summary.as_ref();
            let portal_raw_hits = summary_opt.map(|s| s.portal_raw_hits).unwrap_or(0);
            let is_cloud_only_hold = portal_raw_hits == 0 && summary_opt.is_some_and(|s| s.cloud_portal_hold);
            let (summary, guide, status_line) = if is_cloud_only_hold {
                (
                    format!("[{err_code}] 云端核验触发 Portal 挂起/身份验证待复核（{desc_list}）"),
                    "云端核验结果显示当前账号触发官方 Portal 挂起（本地日志无拦截记录），尚未确认永久封禁；请前往「账户审计」查看并完成验证，勿盲目清理双端。".into(),
                    "状态: 云端 Portal 挂起（待完成验证/复核）".into(),
                )
            } else {
                (
                    format!("[{err_code}] 检测到身份验证待复核（{desc_list}），请先复核云端状态"),
                    "本机日志记录了官方身份验证拦截，当前缺少更晚云端核验结果，尚未确认封禁；请前往「账户审计」核验云端状态或完成验证，勿盲目清理双端。".into(),
                    "状态: 身份验证待复核（待云端确认）".into(),
                )
            };
            return PreflightLockBranch {
                is_fail: false, summary, guide, fix_label: None,
                ev_lines: vec![status_line, format!("桌面端: {desktop_text}"), format!("CLI: {}", input.cli_status_text)],
            };
        }
        if risk_kind == "env_ban_residue" {
            return PreflightLockBranch {
                is_fail: false,
                summary: format!("[{err_code}] 环境封禁残留提醒（未关联当前活跃账号），请排查残留来源"),
                guide: "历史日志或缓存中检测到未绑定具体账号的封禁残留，未归咎于当前活跃账号；建议先排查来源，或按需备份清理环境残留。".into(),
                fix_label: Some("清理登录状态（先备份）".into()),
                ev_lines: vec!["状态: 环境封禁残留提醒（未点名当前号）".into(), format!("桌面端: {desktop_text}"), format!("CLI: {}", input.cli_status_text)],
            };
        }
    }

    let (ev_base_lines, sum) = (
        vec![
            if input.is_multi_surface_or_count { "状态: 检出多账号遗留（需清理）".into() } else { "状态: 检出高危封禁/竞态残留（需清理）".into() },
            format!("检出账号数: {} 个", input.detected_count),
            format!("桌面端: {desktop_text}"),
            format!("CLI: {}", input.cli_status_text),
        ],
        match (risk_kind, input.is_multi_surface_or_count, input.has_cross_race) {
            ("confirmed_ban_or_race", true, _) => format!("[{err_code}] 检出多账号遗留且含受限/封禁账号（{desc_list}），请清理登录状态"),
            ("confirmed_ban_or_race", false, true) => format!("[{err_code}] 检出跨账号混合请求（{desc_list}），请清理登录状态"),
            ("confirmed_ban_or_race", false, false) => format!("[{err_code}] 检出实锤封禁残留（{desc_list}），请清理登录状态"),
            ("portal_pending", _, _) => format!("[{err_code}] 检出多账号遗留且含身份验证待复核账号（{desc_list}），请清理登录状态"),
            (_, _, true) => format!("[{err_code}] 检出跨账号混合请求（{desc_list}），请清理登录状态"),
            _ => format!("[{err_code}] 检出 {} 个账号遗留或混登（{desc_list}），请清理登录状态", input.detected_count),
        },
    );
    let mut lines = ev_base_lines;
    if input.race_count > 0 { lines.push(format!("跨号冲突: {} 项", input.race_count)); }
    else if input.internal_account_mismatch { lines.push("终端交叉残留: 是".into()); }
    PreflightLockBranch {
        is_fail: true, summary: sum,
        guide: "当前仅支持单账号安全登录。本机检出多个账号遗留、混登或实锤封禁残留，必须清理登录状态后再仅登录单一健康账号。".into(),
        fix_label: Some("清理登录状态（先备份）".into()), ev_lines: lines,
    }
}
