//! 单项修复与一键修复失败的 L2 诊断遥测事件选取与脱敏序列化模块。
//!
//! 设计契约（批次 A3）：
//! - 彻底废除对中文 UI 展示字段 `PreflightItem::mode`（如 `"向导 + 实测验收"` / `"自动一键"`）的字符串匹配；
//! - 依据修复作用域冻结的真实尝试账本（`FrozenDnsFixReport`）、动作执行结果与最终复测状态判定上报资格，
//!   既不漏报真实尝试后复测未通过的 `node_dns`，也不扩大到未尝试或纯人工引导条目；
//! - 一键修复严格沿用「单批单条」策略，按上游优先于下游的固定门禁顺序确定性选取首个失败项；
//! - 仅当选中 `tag == "node_dns"` 时才执行探针行置顶并在具备完整三域有效复测时挂载 `env.dnsProbe`，
//!   严禁在无有效复测时伪造三域数据，也严禁向非 `"node_dns"` 事件附加任何 DNS 专属探针字段。

use crate::maintenance::{sanitize_for_telemetry, sanitize_json_value_for_telemetry};
use crate::preflight::dns_probe::{probe_lines_first, FrozenDnsFixReport, CORE_DOMAINS};
use crate::preflight::{BatchFixResult, FixResult};
use crate::state::{CheckPart, CheckStatus, PreflightItem, PreflightReport};
use crate::telemetry::{build_fix_failed_telemetry_signature, redact_proxy_node_name_in_telemetry};
use chrono::{DateTime, Utc};
use serde_json::{json, Value};

/// 一键修复失败归因的标准门禁固定优先级（上游代理底座优先于下游应用配置）
pub(crate) const ONE_CLICK_PRIORITY_ORDER: [&str; 8] = [
    "node_proxy",
    "node_group",
    "node_tun",
    "node_dns",
    "node_geo",
    "sys_env",
    "claude_endpoint",
    "claude_tel",
];

/// 校验并强脱敏冻结报告中的三域结构化探针快照：
/// 必须恰好覆盖 `CORE_DOMAINS` 三个不同指定域（每域唯一一条且含非空 `outcome`/`reasonCode`），
/// 任何残缺、缺域、重复域或空值一律返回 `None`，严禁伪造三域探针数据。
fn validated_telemetry_dns_probe(raw: Option<&Value>) -> Option<Value> {
    let arr = raw?.as_array()?;
    if arr.len() != CORE_DOMAINS.len() {
        return None;
    }
    let non_empty_str = |entry: &Value, key: &str| {
        entry.get(key).and_then(Value::as_str).is_some_and(|s| !s.trim().is_empty())
    };
    let all_three_valid = CORE_DOMAINS.iter().all(|expected| {
        arr.iter()
            .filter(|e| {
                e.get("host").and_then(Value::as_str) == Some(*expected)
                    && non_empty_str(e, "outcome")
                    && non_empty_str(e, "reasonCode")
            })
            .count()
            == 1
    });
    all_three_valid.then(|| sanitize_json_value_for_telemetry(Value::Array(arr.clone())))
}

/// 先掩码当前私有节点原始名称，再走通用遥测正则强脱敏并按字符数上限截断。
fn sanitize_fix_text(raw: &str, current_node: &str, region_code: &str, max_chars: usize) -> String {
    let node_masked = redact_proxy_node_name_in_telemetry(raw, current_node, region_code);
    sanitize_for_telemetry(&node_masked).chars().take(max_chars).collect()
}

/// 构造单项修复失败的 L2 诊断事件（`fix_item_failed`）。
///
/// - 纯人工引导不报；策略组自动动作失败后转手动仍须留证；
/// - `node_dns` 专项资格核验：必须真实尝试且动作成功执行了热重载（`dns_action_attempted && dns_action_ok == Some(true)`）
///   但最终复测仍未通过，绝不依赖 `PreflightItem::mode` 中文展示文案；
/// - `env.dnsProbe` 仅在 `item_id == "node_dns"` 且存在完整三域有效复测快照时挂载。
pub(crate) fn build_fix_item_failed_event(
    result: &FixResult,
    dns_fix_report: &FrozenDnsFixReport,
    now_utc: DateTime<Utc>,
) -> Option<Value> {
    let group_attempt = result.item_id == "node_group" && result.action_ok.is_some();
    if result.success || (result.requires_manual_step && !group_attempt) {
        return None;
    }
    let item_id = result.item_id.as_str();
    if item_id == "node_dns"
        && (!dns_fix_report.dns_action_attempted || dns_fix_report.dns_action_ok != Some(true))
    {
        return None;
    }

    let (node, region) = (&result.snapshot.current_node, &result.snapshot.region_code);
    let failed_item = result.report.items.iter().find(|i| i.id == item_id);
    let sig_sum = failed_item.map(|i| redact_proxy_node_name_in_telemetry(&i.summary, node, region));
    // 手动指引可能携带路径、订阅正文、节点或 API 回显，策略组动作仅上传固定分类。
    let sig_msg = if group_attempt {
        match (result.action_ok, result.snapshot.clash_online) {
            (Some(true), _) => "group_recheck_failed",
            (_, false) => "group_offline",
            _ => "group_action_failed",
        }.to_owned()
    } else {
        redact_proxy_node_name_in_telemetry(&result.message, node, region)
    };
    let signature = build_fix_failed_telemetry_signature(sig_sum.as_deref(), &sig_msg);

    let failed_status = failed_item
        .map(|i| format!("{:?}", i.status))
        .unwrap_or_else(|| "Missing".to_string());
    let failed_summary = failed_item
        .map(|i| sanitize_fix_text(&i.summary, node, region, 200))
        .unwrap_or_default();
    let failed_evidence = failed_item
        .map(|i| {
            let ordered = if item_id == "node_dns" {
                probe_lines_first(&i.evidence)
            } else {
                i.evidence.clone()
            };
            sanitize_fix_text(&ordered, node, region, 320)
        })
        .unwrap_or_default();

    let mut tev = json!({
        "category": "tool_diag",
        "event_type": "fix_item_failed",
        "level": "error",
        "tag": item_id,
        "signature": signature,
        "repeat_count": 1,
        "pre_ban_factors": [],
        "env": {
            "clashPort": result.snapshot.clash_port,
            "clashVersion": sanitize_for_telemetry(&result.snapshot.clash_version),
            "region": result.snapshot.region_code,
            "failedStatus": failed_status,
            "failedSummary": failed_summary,
            "failedEvidence": failed_evidence,
        },
        "client_event_id": format!("fix:{}:{}", item_id, now_utc.format("%Y%m%d%H%M")),
    });

    if group_attempt {
        tev["env"]["actionOk"] = json!(result.action_ok);
        tev["env"]["requiresManualStep"] = json!(result.requires_manual_step);
        tev["env"]["stage"] = json!(sig_msg);
    }
    if item_id == "node_dns" {
        if let (Some(probe), Some(env)) = (
            validated_telemetry_dns_probe(dns_fix_report.telemetry_dns_probe.as_ref()),
            tev.get_mut("env").and_then(Value::as_object_mut),
        ) {
            env.insert("dnsProbe".into(), probe);
        }
    }
    Some(tev)
}

/// 必过项状态表（与 `preflight_must_persistent_fail` 的 `itemStatuses` 同构）
fn must_item_statuses(report: &PreflightReport) -> Value {
    report
        .items
        .iter()
        .filter(|i| i.part == CheckPart::Must)
        .map(|i| {
            let status = match i.status {
                CheckStatus::Ok => "ok",
                CheckStatus::Warn => "warn",
                CheckStatus::Fail => "fail",
            };
            (i.id.clone(), Value::from(status))
        })
        .collect::<serde_json::Map<_, _>>()
        .into()
}

fn is_eligible_one_click_failed_item(item: &PreflightItem, dns_fix_report: &FrozenDnsFixReport) -> bool {
    item.part == CheckPart::Must
        && item.status != CheckStatus::Ok
        && dns_fix_report.one_click_attempted_ids.iter().any(|id| id == &item.id)
        && (item.id != "node_dns" || dns_fix_report.dns_action_attempted)
}

/// 从一键修复后的预检报告中按固定门禁优先级确定性选取单条「已真实尝试但最终复测未通过」的 Must 项。
pub(crate) fn select_one_click_failed_item<'a>(
    report: &'a PreflightReport,
    dns_fix_report: &FrozenDnsFixReport,
) -> Option<&'a PreflightItem> {
    for target_id in ONE_CLICK_PRIORITY_ORDER {
        if let Some(found) = report
            .items
            .iter()
            .find(|item| item.id == target_id && is_eligible_one_click_failed_item(item, dns_fix_report))
        {
            return Some(found);
        }
    }
    report.items.iter().find(|item| {
        !ONE_CLICK_PRIORITY_ORDER.contains(&item.id.as_str())
            && is_eligible_one_click_failed_item(item, dns_fix_report)
    })
}

/// 构造一键修复仍遗留已尝试项失败的 L2 诊断事件（`one_click_fix_auto_failed`）。
///
/// - 严格单批单条上报，且 `client_event_id` 统一携带分钟时间片；
/// - 仅当最终选中的 `tag == "node_dns"` 时才执行探针行置顶并按三域有效性条件挂载 `env.dnsProbe`，
///   即使同批次曾尝试 `node_dns`，只要选中的是上游其他 `tag`（如 `"node_group"`），绝不附带 `dnsProbe`。
pub(crate) fn build_one_click_failed_event(
    result: &BatchFixResult,
    dns_fix_report: &FrozenDnsFixReport,
    now_utc: DateTime<Utc>,
) -> Option<Value> {
    let rem = select_one_click_failed_item(&result.report, dns_fix_report)?;
    let (node, region) = (&result.snapshot.current_node, &result.snapshot.region_code);
    let sig_sum = redact_proxy_node_name_in_telemetry(&rem.summary, node, region);
    let sig_msg = redact_proxy_node_name_in_telemetry(&result.summary, node, region);
    let signature = build_fix_failed_telemetry_signature(Some(&sig_sum), &sig_msg);

    let ordered_ev = if rem.id == "node_dns" {
        probe_lines_first(&rem.evidence)
    } else {
        rem.evidence.clone()
    };
    let mut tev = json!({
        "category": "tool_diag",
        "event_type": "one_click_fix_auto_failed",
        "level": "error",
        "tag": rem.id,
        "signature": signature,
        "repeat_count": 1,
        "pre_ban_factors": [],
        "env": {
            "clashPort": result.snapshot.clash_port,
            "clashVersion": sanitize_for_telemetry(&result.snapshot.clash_version),
            "region": result.snapshot.region_code,
            "failedSummary": sanitize_fix_text(&rem.summary, node, region, 200),
            "failedEvidence": sanitize_fix_text(&ordered_ev, node, region, 320),
            "attempted": dns_fix_report.one_click_attempted_ids,
            "actionOk": dns_fix_report.one_click_action_ok_ids,
            "itemStatuses": must_item_statuses(&result.report),
        },
        "client_event_id": format!("oneclick:{}:{}", rem.id, now_utc.format("%Y%m%d%H%M")),
    });

    if rem.id == "node_dns" {
        if let (Some(probe), Some(env)) = (
            validated_telemetry_dns_probe(dns_fix_report.telemetry_dns_probe.as_ref()),
            tev.get_mut("env").and_then(Value::as_object_mut),
        ) {
            env.insert("dnsProbe".into(), probe);
        }
    }
    Some(tev)
}

#[cfg(test)]
#[path = "fix_telemetry_tests.rs"]
mod tests;
