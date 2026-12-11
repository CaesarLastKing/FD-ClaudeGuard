//! 订阅周期日期提取、内购判定与友好续费标签纯函数子模块。
//!
//! ⚠️ **未观测盲区声明（遵循 `docs/LESSONS.md` 第 1 条）**：
//! 截至 `v0.5.4`，仓库内尚无真实付费账号的 `GET /api/organizations/:id/subscription_details`
//! 完整响应样本（仅实测过 Free 账号返回 `403 Missing permissions`）。
//! 因此以下候选日期字段名均属于**未观测盲区**，待首次抓到真实付费样本后立即按实测 schema 校准：
//! - 下次扣款日语义（`next_charge`）：`next_charge_at`、`next_charge_date`
//! - 周期到期/结束语义（`plan_ending`）：`plan_ending_at`、`plan_ending_before`、
//!   `current_period_end`、`ends_at`、`renewal_date`
//! - 订阅起点语义：`current_period_start`、`start_date`、`created_at`

use super::cloud_probe::CloudProbeSnapshot;
use chrono::{DateTime, NaiveDate, Utc};
use serde_json::Value;

/// 日期语义来源：下次扣款日（仅表示下一次扣款时间，不参与“已过期”判定）
pub const SUBSCRIPTION_DATE_KIND_NEXT_CHARGE: &str = "next_charge";
/// 日期语义来源：周期到期/终止日（可用于“已过期”判定）
pub const SUBSCRIPTION_DATE_KIND_PLAN_ENDING: &str = "plan_ending";

/// 从 `/subscription_details` 中提取订阅起点时间。
/// 仅读取订阅对象自身字段（跳过 `null` 与空白串），**绝不**回落到组织的 `created_at`。
pub fn extract_subscription_created_at(sub_data: Option<&Value>) -> Option<String> {
    let sub = sub_data?;
    for key in ["current_period_start", "start_date", "created_at"] {
        if let Some(val) = sub
            .get(key)
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(val.to_string());
        }
    }
    None
}

/// 严格解析 RFC3339 / ISO 时间串或 `YYYY-MM-DD` / `YYYY/MM/DD` 为友好日期 `YYYY-MM-DD`。
/// 非法占位串（如 `"N/A"` / `"pending"` / `"none"`）返回 `None`，避免吞掉低优先级合法日期。
pub fn parse_friendly_subscription_date(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        return Some(dt.format("%Y-%m-%d").to_string());
    }
    if trimmed.len() >= 10 && trimmed.is_char_boundary(10) {
        let prefix = &trimmed[..10];
        if NaiveDate::parse_from_str(prefix, "%Y-%m-%d").is_ok() {
            return Some(prefix.to_string());
        }
        if let Ok(d) = NaiveDate::parse_from_str(prefix, "%Y/%m/%d") {
            return Some(d.format("%Y-%m-%d").to_string());
        }
    }
    None
}

/// 将任意日期串规整为友好日期 `YYYY-MM-DD`；用于已有可信日期字符串的展示兜底，绝不保留原始 ISO `T...Z` 尾巴。
pub fn format_friendly_subscription_date(raw: &str) -> String {
    parse_friendly_subscription_date(raw).unwrap_or_else(|| raw.trim().to_string())
}

/// 按严格优先级提取 `/subscription_details` 的到期/下次扣款日期及其语义来源。
///
/// 优先级：
/// `next_charge_at` > `next_charge_date` > `plan_ending_at` > `plan_ending_before`
/// > `current_period_end` > `ends_at` > `renewal_date`
///
/// - 跳过 JSON `null` 与空白字符串，避免高优先级键为 `null` 时吞掉后续有效字段；
/// - 全部为 `null` 或缺失时返回 `(None, None)`；
/// - 返回的日期统一规范化为友好 `YYYY-MM-DD`，不保留原始 ISO 时间串。
pub fn extract_subscription_end_date(sub_data: Option<&Value>) -> (Option<String>, Option<String>) {
    let Some(sub) = sub_data else {
        return (None, None);
    };
    // 注：以下字段名均尚未获得真实付费账号 `/subscription_details` 响应实测验证（未观测盲区）
    const CANDIDATES: [(&str, &str); 7] = [
        ("next_charge_at", SUBSCRIPTION_DATE_KIND_NEXT_CHARGE),
        ("next_charge_date", SUBSCRIPTION_DATE_KIND_NEXT_CHARGE),
        ("plan_ending_at", SUBSCRIPTION_DATE_KIND_PLAN_ENDING),
        ("plan_ending_before", SUBSCRIPTION_DATE_KIND_PLAN_ENDING),
        ("current_period_end", SUBSCRIPTION_DATE_KIND_PLAN_ENDING),
        ("ends_at", SUBSCRIPTION_DATE_KIND_PLAN_ENDING),
        ("renewal_date", SUBSCRIPTION_DATE_KIND_PLAN_ENDING),
    ];
    for (key, kind) in CANDIDATES {
        if let Some(raw) = sub
            .get(key)
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if let Some(formatted) = parse_friendly_subscription_date(raw) {
                return (Some(formatted), Some(kind.to_string()));
            }
        }
    }
    (None, None)
}

/// 根据支付渠道返回应用商店内购的托管周期文案：
/// - Apple 渠道 → `Some("周期见 App Store")`
/// - Google 渠道 → `Some("周期见 Google Play")`
/// - 其他（如 Stripe / 未知） → `None`
pub fn store_managed_renew_label(merchant_channel: &str) -> Option<&'static str> {
    let lower = merchant_channel.trim().to_ascii_lowercase();
    if lower.contains("apple") || lower.contains("app store") {
        Some("周期见 App Store")
    } else if lower.contains("google") {
        Some("周期见 Google Play")
    } else {
        None
    }
}

/// 判断当前账号是否属于「云端已核验的应用商店内购，且云端未返回任何订阅起止日期」（用于决定是否展示“周期见 App Store / Google Play”）。
pub fn is_store_managed_without_dates(
    cloud_verified: bool,
    merchant_channel: &str,
    cloud_snap: Option<&CloudProbeSnapshot>,
) -> bool {
    cloud_verified
        && store_managed_renew_label(merchant_channel).is_some()
        && cloud_snap
            .is_none_or(|s| s.subscription_created_at.is_none() && s.subscription_ends_at.is_none())
}

/// 判断是否应禁止借用本地 `~/.claude.json` 的旧订阅时长：
/// 对云端已核验的 Apple / Google 应用商店内购，只要云端未提供 `subscription_created_at`
/// （无论是否返回了 `subscription_ends_at`），均不得回退到本地旧订阅起点推算假天数。
pub fn should_suppress_cli_sub_age(
    cloud_verified: bool,
    merchant_channel: &str,
    cloud_snap: Option<&CloudProbeSnapshot>,
) -> bool {
    cloud_verified
        && store_managed_renew_label(merchant_channel).is_some()
        && cloud_snap.is_none_or(|s| s.subscription_created_at.is_none())
}

/// 按语义来源格式化云端精确订阅日期标签：
/// - `next_charge` → `"下次扣款 {日期}"`
/// - `plan_ending` 或旧缓存 `None` → `"到期 {日期}"`
pub fn format_cloud_subscription_date_label(raw_date: &str, kind: Option<&str>) -> String {
    let friendly = format_friendly_subscription_date(raw_date);
    if kind == Some(SUBSCRIPTION_DATE_KIND_NEXT_CHARGE) {
        format!("下次扣款 {friendly}")
    } else {
        format!("到期 {friendly}")
    }
}

/// 计算给定公历年月的真实天数（含闰年规则）
pub fn days_in_month(year: i32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            let leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
            if leap { 29 } else { 28 }
        }
        _ => 30,
    }
}

/// 基于订阅创建 ISO 时间推算下一次月度预计续费日（`预计续费 ~MM-DD`）
pub fn estimate_next_renew_mmdd(sub_created_iso: Option<&str>, now_ms: i64) -> Option<String> {
    let dt = DateTime::parse_from_rfc3339(sub_created_iso?)
        .ok()?
        .with_timezone(&Utc);
    // P2-3 修复：拒绝未来/时钟倒拨时间戳，防止算出早于订阅创建日的荒谬续费日
    crate::config::elapsed_ms_checked(dt.timestamp_millis(), now_ms)?;
    let day = dt.format("%d").to_string().parse::<u32>().ok()?;
    let now = DateTime::<Utc>::from_timestamp_millis(now_ms)?;
    let (mut y, mut m) = (
        now.format("%Y").to_string().parse::<i32>().ok()?,
        now.format("%m").to_string().parse::<u32>().ok()?,
    );
    let cur_day = now.format("%d").to_string().parse::<u32>().ok()?;
    // P1-5 修复：先按当月真实天数夹逼出当月账单日再比较翻页，防止 31 日订阅在 2 月 28 日或小月 30 日当天卡死不翻月
    let due_day_this_month = day.min(days_in_month(y, m));
    if cur_day >= due_day_this_month {
        m += 1;
        if m > 12 {
            m = 1;
            y += 1;
        }
    }
    let clamped_day = day.min(days_in_month(y, m));
    Some(format!("预计续费 ~{:02}-{:02}", m, clamped_day))
}

/// R2-P1 + R3-P1-2 纯函数：判定云端缓存的 `subscription_ends_at` 是否仍属于当前有效付费周期
pub fn should_trust_cloud_subscription_ends_at(
    local_paid_overrides_cloud_free: bool,
    is_inferred_reupgrade: bool,
    cloud_verified_at_ms: i64,
    inferred_upgrade_at_ms: Option<i64>,
) -> bool {
    if local_paid_overrides_cloud_free {
        return false;
    }
    if is_inferred_reupgrade {
        if let Some(inf_ms) = inferred_upgrade_at_ms {
            if cloud_verified_at_ms < inf_ms {
                return false;
            }
        }
    }
    true
}

/// 纯函数：仅在云端快照仍可信时提取 `(subscription_ends_at, subscription_ends_at_kind)`
pub fn pick_trusted_cloud_subscription_date(
    cloud_snap: Option<&CloudProbeSnapshot>,
    local_paid_overrides_cloud_free: bool,
    is_inferred_reupgrade: bool,
    inferred_upgrade_at_ms: Option<i64>,
) -> Option<(&str, Option<&str>)> {
    let snap = cloud_snap?;
    let ends = snap.subscription_ends_at.as_deref()?;
    should_trust_cloud_subscription_ends_at(
        local_paid_overrides_cloud_free,
        is_inferred_reupgrade,
        snap.verified_at_ms,
        inferred_upgrade_at_ms,
    )
    .then_some((ends, snap.subscription_ends_at_kind.as_deref()))
}

/// 统一组装 `AccountAuditReport` 的 `subscription_renew_label` 与 `subscription_renew_is_estimated`。
pub fn resolve_subscription_renew_label(
    primary_is_free: bool,
    trusted_cloud_date: Option<(&str, Option<&str>)>,
    effective_sub_anchor_iso: Option<&str>,
    is_iap_without_cloud_dates: bool,
    merchant_channel: &str,
    now_ms: i64,
) -> (String, bool) {
    if primary_is_free {
        return ("Free 无订阅".into(), false);
    }
    if let Some((ends, kind)) = trusted_cloud_date {
        return (format_cloud_subscription_date_label(ends, kind), false);
    }
    if let Some(est) = estimate_next_renew_mmdd(effective_sub_anchor_iso, now_ms) {
        return (est, true);
    }
    if is_iap_without_cloud_dates {
        if let Some(store_label) = store_managed_renew_label(merchant_channel) {
            return (store_label.into(), true);
        }
    }
    ("预计续费 未知".into(), true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account_audit::{
        build_account_audit_report_with_known, ProfileCloudCache, RuntimeGuardContext,
    };
    use crate::account_audit::cloud_probe::{assemble_cloud_snapshot, RawHttpResponse};
    use crate::account_audit::local_scan::{
        ClaudeJsonSummary, DesktopLogsSummary, LocalAccountAudit,
    };
    use serde_json::json;
    use std::collections::HashMap;

    fn ok_json(val: Value) -> RawHttpResponse {
        RawHttpResponse {
            ok: true,
            status_code: 200,
            cf_blocked: false,
            network_error: false,
            cf_ray: Some("8a1234567890-SJC".into()),
            data: Some(val),
            error_message: None,
        }
    }

    fn assemble_with_sub(sub_json: Value) -> CloudProbeSnapshot {
        let orgs = ok_json(json!([
            {
                "uuid": "bce33885-1111-4222-8333-444455556666",
                "capabilities": ["chat", "claude_pro"],
                "rate_limit_tier": "default_claude_pro",
                "billing_type": "stripe_subscription",
                "created_at": "2025-01-15T00:00:00Z"
            }
        ]));
        let acct = ok_json(json!({
            "email_address": "tester@example.com",
            "created_at": "2025-01-10T00:00:00Z",
            "memberships": []
        }));
        let sub = ok_json(sub_json);
        let usage = ok_json(json!({}));
        let chat = ok_json(json!([]));
        let kyc = ok_json(json!({ "status": "not_required" }));
        let now_ms = DateTime::parse_from_rfc3339("2026-12-10T00:00:00Z")
            .unwrap()
            .timestamp_millis();

        assemble_cloud_snapshot(
            &orgs,
            Some(&acct),
            Some(&kyc),
            Some(&usage),
            Some(&chat),
            Some(&sub),
            None,
            None,
            true,
            now_ms,
        )
        .expect("assemble_cloud_snapshot 应成功")
    }

    #[test]
    fn assemble_cloud_snapshot_respects_end_date_priority_and_kind() {
        // 完整优先级链：next_charge_at > next_charge_date > plan_ending_at > plan_ending_before > current_period_end > ends_at > renewal_date
        let s1 = assemble_with_sub(json!({
            "next_charge_at": "2027-01-01T10:00:00Z",
            "next_charge_date": "2027-01-02T10:00:00Z",
            "plan_ending_at": "2027-01-03T10:00:00Z",
            "plan_ending_before": "2027-01-04T10:00:00Z",
            "current_period_end": "2027-01-05T10:00:00Z",
            "ends_at": "2027-01-06T10:00:00Z",
            "renewal_date": "2027-01-07T10:00:00Z"
        }));
        assert_eq!(s1.subscription_ends_at.as_deref(), Some("2027-01-01"));
        assert_eq!(
            s1.subscription_ends_at_kind.as_deref(),
            Some(SUBSCRIPTION_DATE_KIND_NEXT_CHARGE)
        );

        let s2 = assemble_with_sub(json!({
            "next_charge_at": null,
            "next_charge_date": "2027-01-02T10:00:00Z",
            "plan_ending_at": "2027-01-03T10:00:00Z"
        }));
        assert_eq!(s2.subscription_ends_at.as_deref(), Some("2027-01-02"));
        assert_eq!(
            s2.subscription_ends_at_kind.as_deref(),
            Some(SUBSCRIPTION_DATE_KIND_NEXT_CHARGE)
        );

        let s3 = assemble_with_sub(json!({
            "next_charge_at": null,
            "next_charge_date": "",
            "plan_ending_at": "2027-01-03T10:00:00Z",
            "plan_ending_before": "2027-01-04T10:00:00Z"
        }));
        assert_eq!(s3.subscription_ends_at.as_deref(), Some("2027-01-03"));
        assert_eq!(
            s3.subscription_ends_at_kind.as_deref(),
            Some(SUBSCRIPTION_DATE_KIND_PLAN_ENDING)
        );

        let s4 = assemble_with_sub(json!({
            "plan_ending_at": null,
            "plan_ending_before": "2027-01-04T10:00:00Z",
            "current_period_end": "2027-01-05T10:00:00Z"
        }));
        assert_eq!(s4.subscription_ends_at.as_deref(), Some("2027-01-04"));
        assert_eq!(
            s4.subscription_ends_at_kind.as_deref(),
            Some(SUBSCRIPTION_DATE_KIND_PLAN_ENDING)
        );

        let s5 = assemble_with_sub(json!({
            "current_period_end": "2027-01-05T10:00:00Z",
            "ends_at": "2027-01-06T10:00:00Z"
        }));
        assert_eq!(s5.subscription_ends_at.as_deref(), Some("2027-01-05"));
        assert_eq!(
            s5.subscription_ends_at_kind.as_deref(),
            Some(SUBSCRIPTION_DATE_KIND_PLAN_ENDING)
        );

        let s6 = assemble_with_sub(json!({
            "ends_at": "2027-01-06T10:00:00Z",
            "renewal_date": "2027-01-07T10:00:00Z"
        }));
        assert_eq!(s6.subscription_ends_at.as_deref(), Some("2027-01-06"));
        assert_eq!(
            s6.subscription_ends_at_kind.as_deref(),
            Some(SUBSCRIPTION_DATE_KIND_PLAN_ENDING)
        );

        let s7 = assemble_with_sub(json!({
            "renewal_date": "2027-01-07T10:00:00Z"
        }));
        assert_eq!(s7.subscription_ends_at.as_deref(), Some("2027-01-07"));
        assert_eq!(
            s7.subscription_ends_at_kind.as_deref(),
            Some(SUBSCRIPTION_DATE_KIND_PLAN_ENDING)
        );

        // 脏占位串（如 "N/A" / "pending"）不得短路吞掉低优先级合法日期
        let s_dirty = assemble_with_sub(json!({
            "next_charge_at": "N/A",
            "next_charge_date": "pending",
            "current_period_end": "2027-02-18T00:00:00Z"
        }));
        assert_eq!(s_dirty.subscription_ends_at.as_deref(), Some("2027-02-18"));
        assert_eq!(
            s_dirty.subscription_ends_at_kind.as_deref(),
            Some(SUBSCRIPTION_DATE_KIND_PLAN_ENDING)
        );
    }

    #[test]
    fn assemble_cloud_snapshot_clears_end_date_for_free_plan() {
        let orgs = ok_json(json!([
            {
                "uuid": "bce33885-1111-4222-8333-444455556666",
                "capabilities": ["chat"],
                "billing_type": "none",
                "created_at": "2025-01-15T00:00:00Z"
            }
        ]));
        let acct = ok_json(json!({
            "email_address": "free@example.com",
            "created_at": "2025-01-10T00:00:00Z",
            "memberships": []
        }));
        let sub = ok_json(json!({
            "current_period_end": "2026-10-01T00:00:00Z"
        }));
        let now_ms = DateTime::parse_from_rfc3339("2026-12-10T00:00:00Z")
            .unwrap()
            .timestamp_millis();
        let snap = assemble_cloud_snapshot(
            &orgs,
            Some(&acct),
            Some(&ok_json(json!({ "status": "not_required" }))),
            Some(&ok_json(json!({}))),
            Some(&ok_json(json!([]))),
            Some(&sub),
            None,
            None,
            true,
            now_ms,
        )
        .expect("Free 账号组装应成功");
        assert_eq!(snap.plan, "Free");
        assert_eq!(snap.subscription_ends_at, None);
        assert_eq!(snap.subscription_ends_at_kind, None);
    }

    #[test]
    fn assemble_cloud_snapshot_returns_none_when_all_dates_null_and_never_falls_back_to_org_created_at()
    {
        // 反例：组织明确有 created_at ("2025-01-15T00:00:00Z")，但 subscription_details 日期全为 null
        let snap = assemble_with_sub(json!({
            "current_period_start": null,
            "start_date": null,
            "created_at": null,
            "next_charge_at": null,
            "next_charge_date": null,
            "plan_ending_at": null,
            "plan_ending_before": null,
            "current_period_end": null,
            "ends_at": null,
            "renewal_date": null
        }));
        assert_eq!(
            snap.subscription_ends_at, None,
            "所有到期/扣款字段均为 null 时 subscription_ends_at 必须为 None"
        );
        assert_eq!(snap.subscription_ends_at_kind, None);
        assert_eq!(
            snap.subscription_created_at, None,
            "subscription_details 缺 created_at 时绝不可回落到组织的 created_at"
        );
        assert_eq!(snap.subscription_age_hours, None);
        assert_eq!(snap.subscription_age_days, None);
        // 账号创建时间仍应正常读取
        assert_eq!(snap.account_created_at.as_deref(), Some("2025-01-10T00:00:00Z"));
    }

    fn make_cloud_snap(
        merchant_channel: &str,
        sub_created_at: Option<&str>,
        sub_ends_at: Option<&str>,
        sub_ends_at_kind: Option<&str>,
        now_ms: i64,
    ) -> CloudProbeSnapshot {
        CloudProbeSnapshot {
            verified_at_ms: now_ms - 60_000,
            checked_at_iso: "2026-12-10T00:00:00Z".into(),
            email_masked: Some("test***@example.com".into()),
            org_id_prefix8: Some("bce33885".into()),
            plan: "Pro".into(),
            merchant_channel: Some(merchant_channel.into()),
            workspace_geo: Some("US".into()),
            edge_country: Some("US".into()),
            edge_colo: Some("SJC".into()),
            account_age_days: Some(120),
            account_age_hours: Some(120 * 24),
            account_created_at: Some("2026-08-12T00:00:00Z".into()),
            subscription_age_days: sub_created_at.map(|_| 15),
            subscription_age_hours: sub_created_at.map(|_| 15 * 24),
            subscription_created_at: sub_created_at.map(str::to_string),
            subscription_ends_at: sub_ends_at.map(str::to_string),
            subscription_ends_at_kind: sub_ends_at_kind.map(str::to_string),
            chat_available: true,
            chat_probe_state: "ok".into(),
            is_banned: false,
            appeals_redirect_enabled: false,
            has_monitoring_notice: false,
            active_flag_types: Vec::new(),
            warning_summary_zh: None,
            persona_kyc_status: Some("not_required".into()),
            kyc_probe_ok: true,
            persona_kyc_completed_at: None,
            persona_kyc_age_hours: None,
            portal_hold: false,
            portal_state: "clear".into(),
            five_hour_pct: Some(10.0),
            five_hour_resets_at: None,
            seven_day_pct: Some(20.0),
            seven_day_resets_at: None,
            warnings: Vec::new(),
        }
    }

    fn make_local_with_cli_old_sub(now_ms: i64) -> LocalAccountAudit {
        LocalAccountAudit {
            scanned_at_ms: now_ms,
            claude_json: ClaudeJsonSummary {
                exists: true,
                org_uuid_prefix8: Some("bce33885".into()),
                email_masked: Some("test***@example.com".into()),
                plan_label: Some("Pro".into()),
                subscription_created_at: Some("2026-06-01T00:00:00Z".into()),
                subscription_age_days: Some(192),
                subscription_age_hours: Some(192 * 24),
                account_created_at: Some("2026-01-01T00:00:00Z".into()),
                account_age_days: Some(343),
                account_age_hours: Some(343 * 24),
                ..Default::default()
            },
            desktop: DesktopLogsSummary {
                org_id_prefixes: vec!["bce33885".into()],
                latest_active_org_prefix: Some("bce33885".into()),
                detected_plan: Some("Pro".into()),
                ..Default::default()
            },
            ..Default::default()
        }
    }

    fn make_cache(snap: CloudProbeSnapshot) -> ProfileCloudCache {
        ProfileCloudCache {
            profile_id: "default".into(),
            verify_count: 1,
            bound_workspace_geo: snap.workspace_geo.clone(),
            bound_org_prefix8: snap.org_id_prefix8.clone(),
            last_verified_at_ms: Some(snap.verified_at_ms),
            last_snapshot: Some(snap),
        }
    }

    fn make_runtime() -> RuntimeGuardContext {
        RuntimeGuardContext {
            exit_country: Some("US".into()),
            exit_colo: Some("SJC".into()),
            ..Default::default()
        }
    }

    #[test]
    fn store_managed_iap_labels_and_cli_sub_isolation() {
        let now_ms = DateTime::parse_from_rfc3339("2026-12-10T12:00:00Z")
            .unwrap()
            .timestamp_millis();
        let known = HashMap::new();
        let rt = make_runtime();

        // 1. Apple 且云端日期全空 → "周期见 App Store"，且绝不采用本地 ~/.claude.json 的旧订阅时长（allow_cli_sub=false）
        let cache_apple = make_cache(make_cloud_snap("Apple 内购", None, None, None, now_ms));
        let rep_apple = build_account_audit_report_with_known(
            make_local_with_cli_old_sub(now_ms),
            Some(&cache_apple),
            &rt,
            &known,
        );
        assert_eq!(rep_apple.subscription_renew_label, "周期见 App Store");
        assert_eq!(
            rep_apple.subscription_age_days, None,
            "Apple 内购云端日期全空时不得借用本地 .claude.json 旧订阅天数"
        );
        assert_eq!(rep_apple.subscription_age_hours, None);

        // 2. Google 且云端日期全空 → "周期见 Google Play"，同样禁用 CLI 旧订阅时长
        let cache_google = make_cache(make_cloud_snap("Google Play", None, None, None, now_ms));
        let rep_google = build_account_audit_report_with_known(
            make_local_with_cli_old_sub(now_ms),
            Some(&cache_google),
            &rt,
            &known,
        );
        assert_eq!(rep_google.subscription_renew_label, "周期见 Google Play");
        assert_eq!(rep_google.subscription_age_days, None);

        // 3. Stripe 且日期全空（且无本地旧订阅起点） → 仍为 "预计续费 未知"
        let cache_stripe = make_cache(make_cloud_snap("Stripe 直付", None, None, None, now_ms));
        let mut local_no_sub = LocalAccountAudit {
            scanned_at_ms: now_ms,
            ..Default::default()
        };
        local_no_sub.desktop.org_id_prefixes = vec!["bce33885".into()];
        local_no_sub.desktop.latest_active_org_prefix = Some("bce33885".into());
        local_no_sub.desktop.detected_plan = Some("Pro".into());
        let rep_stripe = build_account_audit_report_with_known(
            local_no_sub,
            Some(&cache_stripe),
            &rt,
            &known,
        );
        assert_eq!(rep_stripe.subscription_renew_label, "预计续费 未知");

        // 4. 内购但云端有到期日期（甚至传原始 ISO 串）→ 走 "到期 YYYY-MM-DD"（友好日期，不含 T..Z）
        let cache_apple_end = make_cache(make_cloud_snap(
            "Apple 内购",
            None,
            Some("2027-01-15T08:30:00Z"),
            Some(SUBSCRIPTION_DATE_KIND_PLAN_ENDING),
            now_ms,
        ));
        let rep_apple_end = build_account_audit_report_with_known(
            make_local_with_cli_old_sub(now_ms),
            Some(&cache_apple_end),
            &rt,
            &known,
        );
        assert_eq!(rep_apple_end.subscription_renew_label, "到期 2027-01-15");
        assert!(!rep_apple_end.subscription_renew_is_estimated);
        assert_eq!(
            rep_apple_end.subscription_age_days, None,
            "Apple 内购即使云端返回到期日但缺 subscription_created_at，仍不得借用本地 .claude.json 旧订阅天数"
        );

        // 5. 来源为 next_charge_* → 显示 "下次扣款 YYYY-MM-DD"，不显示 "到期"
        let cache_next_charge = make_cache(make_cloud_snap(
            "Stripe 直付",
            Some("2026-11-25T00:00:00Z"),
            Some("2027-01-25T15:45:00Z"),
            Some(SUBSCRIPTION_DATE_KIND_NEXT_CHARGE),
            now_ms,
        ));
        let rep_next_charge = build_account_audit_report_with_known(
            make_local_with_cli_old_sub(now_ms),
            Some(&cache_next_charge),
            &rt,
            &known,
        );
        assert_eq!(
            rep_next_charge.subscription_renew_label,
            "下次扣款 2027-01-25"
        );
        assert!(!rep_next_charge.subscription_renew_is_estimated);
    }
}
