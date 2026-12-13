//! 订阅周期日期提取、内购判定与友好续费标签纯函数子模块。
//!
//! ⚠️ **未观测盲区声明（遵循 `docs/LESSONS.md` 第 1 条）**：
//! 截至 `v0.5.4`，仓库内尚无真实付费账号的 `GET /api/organizations/:id/subscription_details`
//! 完整响应样本（仅实测过 Free 账号返回 `403 Missing permissions`）。
//! 因此以下候选日期字段名均属于**未观测盲区**，待首次抓到真实付费样本后立即按实测 schema 校准：
//! - 下次扣款日语义（`next_charge`）：`next_charge_at`、`next_charge_date`
//! - 周期到期/结束语义（`plan_ending`）：`plan_ending_at`、`plan_ending_before`、
//!   `current_period_end`、`ends_at`、`renewal_date`
//! - 当期周期起点语义：`current_period_start`（严禁混用首次订阅日 `created_at` / `start_date`）

use super::cloud_probe::CloudProbeSnapshot;
use chrono::{DateTime, NaiveDate, Utc};
use serde_json::Value;

/// 日期语义来源：下次扣款日（仅表示下一次扣款时间，不参与“已过期”判定）
pub const SUBSCRIPTION_DATE_KIND_NEXT_CHARGE: &str = "next_charge";
/// 日期语义来源：周期到期/终止日（可用于“已过期”判定）
pub const SUBSCRIPTION_DATE_KIND_PLAN_ENDING: &str = "plan_ending";
/// P2-01：`CloudProbeSnapshot.subscription_created_at` 明确源自官方当期周期起点 `current_period_start` 的标记常量
pub const SUBSCRIPTION_CREATED_AT_SOURCE_CURRENT_PERIOD: &str = "current_period_start";

/// P2-01：清洗历史版本（`<= v0.5.4`）无来源标记或 `Free` 套餐的云端核验快照订阅周期字段。
/// 当套餐为 `Free` 或 `subscription_created_at_source != Some("current_period_start")` 时，
/// 清空可能源自历史首次订阅日（`start_date` / `created_at`）的 `subscription_created_at` 及派生时长，
/// 完整保留套餐、渠道、邮箱掩码、注册时长、KYC、额度与 `subscription_ends_at` 等全部其余有效字段。
pub fn sanitize_legacy_cloud_snapshot_subscription_cycle(snap: &mut CloudProbeSnapshot) {
    if snap.plan.eq_ignore_ascii_case("Free")
        || snap.subscription_created_at_source.as_deref()
            != Some(SUBSCRIPTION_CREATED_AT_SOURCE_CURRENT_PERIOD)
    {
        snap.subscription_created_at = None;
        snap.subscription_created_at_source = None;
        snap.subscription_age_days = None;
        snap.subscription_age_hours = None;
    }
}

/// P2-01 + P2-B：清洗历史归档报告（`AuditCacheStore.account_history`）中的订阅周期字段（双向零误伤）：
/// 1. 先对 `rep.cloud_snapshot`（若有）执行 `sanitize_legacy_cloud_snapshot_subscription_cycle`；
/// 2. 对顶层 `rep.subscription_age_days / subscription_age_hours`：
///    - `Free` 套餐一律清零；
///    - 清洗后云端快照仍含可信当期起点 `subscription_created_at`（即 `source == "current_period_start"`）→ 保留；
///    - `rep.local` 含同号有效本机桌面升级跃迁时间戳（排除跨端异号 CLI 主号冲突，正时间戳且 `<= rep.audited_at_ms`）→ 对齐保留真实本机升级时长；
///    - 其余情况（含 `cloud_snapshot == None` 的旧 CLI 首次订阅日归档、无 `current_period_start` 且无有效同号本机升级跃迁的归档）→ 清零。
pub fn sanitize_historical_audit_report_subscription_cycle(rep: &mut super::AccountAuditReport) {
    if let Some(ref mut snap) = rep.cloud_snapshot {
        sanitize_legacy_cloud_snapshot_subscription_cycle(snap);
    }
    if rep.plan.eq_ignore_ascii_case("Free") {
        rep.subscription_age_days = None;
        rep.subscription_age_hours = None;
        return;
    }
    if rep
        .cloud_snapshot
        .as_ref()
        .and_then(|s| s.subscription_created_at.as_ref())
        .is_some()
    {
        return;
    }
    let upgrade_org_matches = match (
        rep.org_id_prefix8.as_deref(),
        rep.local.desktop.inferred_upgrade_org_prefix8.as_deref(),
    ) {
        (Some(p), Some(u)) if !p.is_empty() && !u.is_empty() => p.eq_ignore_ascii_case(u),
        (Some(_), None) if rep.local.cross_client_org_mismatch && rep.primary_source == "cli" => {
            false
        }
        _ => true,
    };
    let desktop_org_matches = match (
        rep.org_id_prefix8.as_deref(),
        rep.local.desktop.latest_active_org_prefix.as_deref(),
    ) {
        (Some(p), Some(d)) if !p.is_empty() && !d.is_empty() => p.eq_ignore_ascii_case(d),
        (Some(_), None) if rep.local.cross_client_org_mismatch && rep.primary_source == "cli" => {
            false
        }
        _ => !(rep.local.cross_client_org_mismatch && rep.primary_source == "cli"),
    };
    let desktop_has_paid_plan = rep
        .local
        .desktop
        .detected_plan
        .as_deref()
        .is_some_and(|p| {
            let t = p.trim();
            !t.is_empty() && !t.eq_ignore_ascii_case("Free") && t != "未知"
        });
    let valid_ts = |opt_ts: Option<i64>| -> Option<i64> {
        opt_ts.filter(|&ts| ts > 0 && rep.audited_at_ms > 0 && ts <= rep.audited_at_ms)
    };
    let local_upgrade_ts = (upgrade_org_matches
        .then(|| valid_ts(rep.local.desktop.inferred_paid_upgrade_at_ms))
        .flatten())
    .or_else(|| {
        (desktop_org_matches && desktop_has_paid_plan)
            .then(|| valid_ts(rep.local.desktop.detected_plan_at_ms))
            .flatten()
    });
    if let Some(hours) = local_upgrade_ts
        .and_then(|ts| crate::config::elapsed_ms_checked(ts, rep.audited_at_ms))
        .map(|elapsed| elapsed / 3_600_000)
    {
        rep.subscription_age_hours = Some(hours);
        rep.subscription_age_days = Some(hours / 24);
        return;
    }
    rep.subscription_age_days = None;
    rep.subscription_age_hours = None;
}

/// 从 `/subscription_details` 中提取官方**当期计费周期起点**时间。
/// R2-UX-1：仅采信 `current_period_start`（跳过 `null` 与空白串）；
/// **严禁**回落到历史首次订阅日（`created_at` / `start_date`）或组织的 `created_at`，防止断订重订账号算出错误天数。
pub fn extract_subscription_created_at(sub_data: Option<&Value>) -> Option<String> {
    let sub = sub_data?;
    sub.get("current_period_start")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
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
    parse_friendly_subscription_date(raw).unwrap_or_else(|| {
        // 降级：日期串无法规整，按原文展示（原文可能含时间戳，故不入日志，只记原因码）
        super::obs::degrade("subscription_date_degraded", "unparsable_date_shown_raw", serde_json::json!({}));
        raw.trim().to_string()
    })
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
/// R2-UX-1：仅采信官方当期到期/扣款日（`trusted_cloud_date`）；拿不到时绝不用首次订阅日推算 `预计续费 ~MM-DD`，
/// Apple/Google 渠道展示商店托管文案，其余（如 Stripe）诚实展示「续费日未知」。
pub fn resolve_subscription_renew_label(
    primary_is_free: bool,
    trusted_cloud_date: Option<(&str, Option<&str>)>,
    merchant_channel: &str,
) -> (String, bool) {
    if primary_is_free {
        return ("Free 无订阅".into(), false);
    }
    if let Some((ends, kind)) = trusted_cloud_date {
        return (format_cloud_subscription_date_label(ends, kind), false);
    }
    if let Some(store_label) = store_managed_renew_label(merchant_channel) {
        return (store_label.into(), true);
    }
    // 降级：拿不到官方当期到期日且非商店托管渠道，如实展示「续费日未知」（Fail-Closed：绝不用首次订阅日推算）
    super::obs::degrade("subscription_renew_degraded", "renew_date_unknown", serde_json::json!({}));
    ("续费日未知".into(), true)
}

#[cfg(test)]
#[path = "subscription_label_tests.rs"]
mod tests;
