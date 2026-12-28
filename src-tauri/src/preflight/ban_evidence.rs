use super::{obs, read_file_tail_bytes, ConsoleGuardSessionState};
use crate::account_audit::{
    self,
    effective_evidence::evaluate_topology_from_watchdog_audit_with_cache,
    local_scan::{self, LocalAccountAudit},
    log_line_classifier as classifier, ProfileCloudCache,
};

#[derive(Debug, Clone)]
pub(super) struct Origin {
    org: String,
    latest: i64,
}

impl Origin {
    fn covers(&self, event: &Self) -> bool {
        self.org.eq_ignore_ascii_case(&event.org) && self.latest > event.latest
    }
}

#[derive(Default)]
pub(super) struct Scan {
    pub scanned: usize,
    pub unreadable: usize,
    pub bans: Vec<String>,
    pub verify: Vec<String>,
    pub notice: bool,
    pub(super) pending: Option<Origin>,
    pub(super) cleared: Option<Origin>,
}

fn push_once(tags: &mut Vec<String>, tag: &str) {
    if !tags.iter().any(|s| s == tag) {
        tags.push(tag.into());
    }
}

// 只用单号锁认可的同组织核验。独立扫描的日志范围可能更大，仍须再次比较每行时间。
fn clearance(local: &LocalAccountAudit, cache: &ProfileCloudCache) -> Option<Origin> {
    let snap = cache.last_snapshot.as_ref()?;
    let topo = evaluate_topology_from_watchdog_audit_with_cache(
        local,
        Some(cache),
        &[],
        &[],
        &[],
        0,
        &Default::default(),
    );
    let ev = topo.evidence_summary?;
    let org = ev.cleared_portal_orgs.first()?.clone();
    if cache
        .bound_org_prefix8
        .as_deref()
        .is_some_and(|bound| !bound.eq_ignore_ascii_case(&org))
    {
        return None;
    }
    Some(Origin {
        org,
        latest: snap.verified_at_ms.min(cache.last_verified_at_ms?),
    })
}

impl Scan {
    fn from_local(local: &LocalAccountAudit, cache: Option<&ProfileCloudCache>) -> Self {
        let mut scan = Self::default();
        let Some(cache) = cache else { return scan };
        if account_audit::is_profile_cache_ban_latched(Some(cache)) {
            push_once(&mut scan.bans, "latched_historical_ban");
        }
        if let Some(snap) = &cache.last_snapshot {
            if snap.is_banned {
                push_once(&mut scan.bans, "cloud_confirmed_ban");
            }
            if snap.portal_hold
                || matches!(
                    snap.portal_state.trim().to_ascii_lowercase().as_str(),
                    "hold" | "verify" | "required" | "blocked"
                )
            {
                push_once(&mut scan.verify, "portal_verification");
            }
            if account_audit::disambiguate::is_kyc_blocked_status(
                snap.persona_kyc_status.as_deref(),
            ) {
                push_once(&mut scan.verify, "persona_kyc_verification");
            }
            if !scan.verify.is_empty() && snap.verified_at_ms > 0 {
                scan.pending = snap
                    .org_id_prefix8
                    .as_deref()
                    .filter(|org| {
                        !org.is_empty()
                            && cache
                                .bound_org_prefix8
                                .as_deref()
                                .is_none_or(|bound| bound.eq_ignore_ascii_case(org))
                    })
                    .map(|org| Origin {
                        org: org.to_owned(),
                        latest: snap.verified_at_ms,
                    });
            }
            scan.cleared = clearance(local, cache);
        }
        scan
    }

    fn observe(&mut self, text: &str, single_org: Option<&str>) {
        for line in text.lines() {
            let cls = classifier::classify_claude_log_line(line);
            self.notice |= cls.is_kyc_or_perm_notice;
            for tag in cls.ban_contamination_tags {
                push_once(&mut self.bans, tag);
            }
            if cls.verify_confirmed_tags.is_empty() {
                continue;
            }
            let orgs = classifier::extract_line_org_prefixes8(line);
            let org = match orgs.as_slice() {
                [only] => Some(only.as_str()),
                [] => single_org,
                _ => None,
            };
            let event = org.and_then(|org| {
                let latest = local_scan::extract_log_line_timestamp(line.trim())?.1?;
                (latest > 0).then(|| Origin {
                    org: org.into(),
                    latest,
                })
            });
            if self
                .cleared
                .as_ref()
                .zip(event.as_ref())
                .is_some_and(|(ok, e)| ok.covers(e))
            {
                continue;
            }
            self.pending = if self.verify.is_empty() {
                event
            } else {
                merge(self.pending.take(), event)
            };
            for tag in cls.verify_confirmed_tags {
                push_once(&mut self.verify, tag);
            }
        }
    }

    // 未知来源、混合风险或曾经封禁的标记不能由一次身份核验撤销。
    pub(super) fn update_node(
        &self,
        state: &mut ConsoleGuardSessionState,
        node: &str,
    ) -> Option<String> {
        let node = node.trim();
        if !matches!(node, "" | "未连接" | "正在探测") {
            let same = state.contaminated_node_name.as_deref() == Some(node);
            if !self.bans.is_empty() || !self.verify.is_empty() {
                let source = if self.bans.is_empty() {
                    self.pending.clone()
                } else {
                    None
                };
                state.portal_source = if same {
                    merge(state.portal_source.take(), source)
                } else {
                    source
                };
                state.contaminated_node_name = Some(node.to_owned());
            } else if !same
                || (self.unreadable == 0
                    && self
                        .cleared
                        .as_ref()
                        .zip(state.portal_source.as_ref())
                        .is_some_and(|(ok, e)| ok.covers(e)))
            {
                state.contaminated_node_name = None;
                state.portal_source = None;
            }
        }
        state.contaminated_node_name.clone()
    }
}

fn merge(old: Option<Origin>, next: Option<Origin>) -> Option<Origin> {
    let (mut old, next) = old.zip(next)?;
    if !old.org.eq_ignore_ascii_case(&next.org) {
        return None;
    }
    old.latest = old.latest.max(next.latest);
    Some(old)
}

pub(super) fn scan() -> Scan {
    let ctx = local_scan::ProfileContext::default_local(None, None, None);
    let local = local_scan::scan_local_profile(&ctx);
    let active =
        !local.desktop.org_id_prefixes.is_empty() || local.claude_json.org_uuid_prefix8.is_some();
    let cache = if active {
        account_audit::load_profile_cloud_cache_for_local(
            &account_audit::default_audit_cache_path(),
            "default",
            &local,
        )
    } else {
        None
    };
    let mut result = Scan::from_local(&local, cache.as_ref());
    // 独立扫描额外发现的无归属日志不能借用已通过的其他记录。
    let single_org = match local.all_observed_org_prefixes.as_slice() {
        [org] if local.desktop.unattributed_portal_hits > 0 => Some(org.as_str()),
        _ => None,
    };
    for path in crate::watchdog::discover_claude_log_files() {
        if classifier::is_mcp_log_filename(path.file_name().and_then(|s| s.to_str()).unwrap_or(""))
        {
            continue;
        }
        match read_file_tail_bytes(&path, 2 * 1024 * 1024) {
            Ok(bytes) => {
                result.scanned += 1;
                result.observe(&String::from_utf8_lossy(&bytes), single_org);
            }
            Err(err) => {
                result.unreadable += 1;
                obs::swallow_err("claude_ban_read_log_failed", &err);
            }
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account_audit::{cloud_probe::CloudProbeSnapshot, subscription_label};
    use crate::state::CheckStatus;
    const DEMO_EMAIL_MASKED: &str = "test***@example.test";
    const A: &str = "1b241955";
    const RAW: &str = "2026-12-25T10:00:00Z nav https://portal.anthropic.com/verify?org=1b241955";
    fn make_cloud_snap(org: Option<&str>, verified_at_ms: i64) -> CloudProbeSnapshot {
        CloudProbeSnapshot {
            verified_at_ms,
            checked_at_iso: "2026-12-27T09:00:00Z".into(),
            email_masked: Some(DEMO_EMAIL_MASKED.into()),
            org_id_prefix8: org.map(ToString::to_string),
            plan: "Pro".into(),
            merchant_channel: Some("Stripe 直付".into()),
            workspace_geo: Some("US".into()),
            edge_country: Some("US".into()),
            edge_colo: Some("SJC".into()),
            account_age_days: Some(90),
            account_age_hours: Some(90 * 24),
            account_created_at: None,
            subscription_age_days: Some(30),
            subscription_age_hours: Some(30 * 24),
            subscription_created_at: None,
            subscription_created_at_source: Some(
                subscription_label::SUBSCRIPTION_CREATED_AT_SOURCE_CURRENT_PERIOD.into(),
            ),
            subscription_ends_at: None,
            subscription_ends_at_kind: None,
            chat_available: true,
            chat_probe_state: "ok".into(),
            is_banned: false,
            appeals_redirect_enabled: false,
            has_monitoring_notice: false,
            active_flag_types: Vec::new(),
            warning_summary_zh: None,
            persona_kyc_status: None,
            kyc_probe_ok: true,
            persona_kyc_completed_at: None,
            persona_kyc_age_hours: None,
            portal_hold: false,
            portal_state: "clear".into(),
            five_hour_pct: Some(12.0),
            five_hour_resets_at: None,
            seven_day_pct: Some(25.0),
            seven_day_resets_at: None,
            warnings: Vec::new(),
        }
    }

    fn make_cache(
        org: Option<&str>,
        verified_at_ms: i64,
        snap: CloudProbeSnapshot,
    ) -> ProfileCloudCache {
        ProfileCloudCache {
            profile_id: "default".into(),
            bound_workspace_geo: Some("US".into()),
            bound_org_prefix8: org.map(ToString::to_string),
            verify_count: 1,
            last_verified_at_ms: Some(verified_at_ms),
            last_snapshot: Some(snap),
        }
    }
    fn sample() -> (LocalAccountAudit, ProfileCloudCache) {
        let t = local_scan::extract_log_line_timestamp(RAW)
            .unwrap()
            .1
            .unwrap();
        let mut local = LocalAccountAudit::default();
        local.desktop.org_id_prefixes.push(A.into());
        local.all_observed_org_prefixes.push(A.into());
        local.desktop.portal_verify_hits = 1;
        local.desktop.portal_org_prefixes.push(A.into());
        local.desktop.portal_org_latest_at_ms.insert(A.into(), t);
        local.desktop.portal_latest_at_ms = Some(t);
        (
            local,
            make_cache(Some(A), t + 1, make_cloud_snap(Some(A), t + 1)),
        )
    }

    fn check(scan: &Scan, session: &mut ConsoleGuardSessionState) -> CheckStatus {
        let marked = scan.update_node(session, "test");
        super::super::evaluate_local_ban_contamination_with_io(
            1,
            scan.unreadable,
            &scan.bans,
            &scan.verify,
            scan.notice,
            "test",
            marked.as_deref(),
        )
        .0
        .status
    }

    #[test]
    fn same_org_newer_clear_releases_portal_only_node_and_recheck() {
        let (local, cache) = sample();
        let mut session = ConsoleGuardSessionState::default();
        let mut before = Scan::from_local(&local, None);
        before.observe(RAW, Some(A));
        assert_eq!(check(&before, &mut session), CheckStatus::Fail);
        assert!(session.portal_source.is_some());
        let mut after = Scan::from_local(&local, Some(&cache));
        after.observe(RAW, Some(A));
        assert_eq!(check(&after, &mut session), CheckStatus::Ok);
        assert!(session.contaminated_node_name.is_none());
        assert_eq!(check(&before, &mut session), CheckStatus::Fail);
        let mut hold = cache.clone();
        let snap = hold.last_snapshot.as_mut().unwrap();
        snap.portal_hold = true;
        snap.verified_at_ms -= 1;
        let mut held = Scan::from_local(&local, Some(&hold));
        held.observe(RAW, Some(A));
        assert_eq!(check(&held, &mut session), CheckStatus::Fail);
        assert_eq!(check(&after, &mut session), CheckStatus::Ok);
        assert!(session.contaminated_node_name.is_none());
        let mut ban = Scan::default();
        ban.observe("account_banned", None);
        assert_eq!(check(&ban, &mut session), CheckStatus::Fail);
        check(&after, &mut session);
        assert!(session.contaminated_node_name.is_some());
    }

    #[test]
    fn independent_tail_keeps_foreign_newer_unknown_and_ban() {
        let (local, cache) = sample();
        for other in [
            RAW.replace(A, "9999bbbb"),
            RAW.replace("25T", "26T"),
            RAW.replace("2026-12-25T10:00:00Z ", ""),
            format!("{RAW} orgId=9999bbbb"),
            "withpersona inquiry required".into(),
            "account_banned".into(),
        ] {
            let mut scan = Scan::from_local(&local, Some(&cache));
            scan.observe(RAW, None);
            assert!(scan.verify.is_empty());
            scan.observe(&other, None);
            assert_eq!(
                check(&scan, &mut Default::default()),
                CheckStatus::Fail,
                "{other}"
            );
        }
    }

    #[test]
    fn unhealthy_cloud_or_ambiguous_binding_never_exempts_raw_event() {
        let (local, cache) = sample();
        for case in 0..11 {
            let mut c = cache.clone();
            let snap = c.last_snapshot.as_mut().unwrap();
            match case {
                0 => snap.verified_at_ms -= 1,
                1 => snap.chat_probe_state.clear(),
                2 => snap.chat_probe_state = "unknown".into(),
                3 => snap.is_banned = true,
                4 => snap.portal_hold = true,
                5 => snap.persona_kyc_status = Some("pending".into()),
                6 => c.bound_org_prefix8 = Some("9999bbbb".into()),
                7 => c.last_verified_at_ms = None,
                8 => snap.org_id_prefix8 = Some("9999bbbb".into()),
                9 => snap.kyc_probe_ok = false,
                _ => snap.chat_available = false,
            }
            let mut scan = Scan::from_local(&local, Some(&c));
            scan.observe(
                if case == 9 {
                    "2026-12-25T10:00:00Z withpersona inquiry required orgId=1b241955"
                } else {
                    RAW
                },
                Some(A),
            );
            assert_eq!(
                check(&scan, &mut Default::default()),
                CheckStatus::Fail,
                "{case}"
            );
        }
    }
}
