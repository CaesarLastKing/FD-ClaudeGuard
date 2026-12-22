//! AGY 事前最小真实推理准入探测模块（独立子模块，严守 agy_auth_verify.rs ≤ 1000 行体积红线）。
//!
//! 职责边界：
//! - 仅在用户手动点击「验 AGY」且配额登录与出口校验通过后执行，绝不后台静默自动消耗用户 token；
//! - 在独立临时空目录以 `--print --output-format json --effort low --print-timeout 18s --no-server --disable-slash-commands`
//!   发起 1 次最小推理（`"Reply OK only."`），直接命中真正校验地区的 `streamGenerateContent` 推理接口；
//! - 若 CLI 或默认模型不支持 `--effort low`，自动去掉 `--effort` 重试 1 次并使用干净采样窗口；
//! - 严格 JSON 优先 + Fail-Closed 裁决，并托管 RAII 孙进程树清理守卫与磁盘防降级判定辅助。

#[path = "win_job.rs"]
pub(super) mod win_job;

use std::collections::HashSet;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};

use super::agy_auth_verify::{
    analyze_mihomo_route_evidence, fetch_baseline_connection_ids,
    route_confirms_strong_infer_verification, run_agy_cli_args_with_mihomo_sampling,
    should_reuse_cached_agy_auth, AgyAuthRecord, MihomoConnSample,
};

const INFER_PROBE_PROMPT: &str = "Reply OK only.";
const INFER_PROBE_TIMEOUT_SECS: u64 = 24;
const CHILD_CLEANUP_TIMEOUT_SECS: u64 = 2;

/// 最小真实推理探测裁决结果
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InferProbeVerdict {
    /// 真实推理接口返回成功
    Passed { summary: String },
    /// 真实推理接口明确返回地区不支持 / 400 FAILED_PRECONDITION / LOCATION_NOT_ELIGIBLE
    LocationRestricted { detail: String },
    /// 当前账号默认模型额度已耗尽或触发速率限制（绝不误判为地区受限）
    QuotaExhausted { detail: String },
    /// 其他超时、非 JSON 输出或异常
    Error { detail: String },
}

/// 有界等待已终结子进程退出回收句柄（配合 Job Object 关闭后使用）
pub(super) async fn wait_child_exit_bounded(child: &mut tokio::process::Child) {
    match tokio::time::timeout(Duration::from_secs(CHILD_CLEANUP_TIMEOUT_SECS), child.wait()).await {
        Ok(Ok(_)) => {}
        Ok(Err(e)) => crate::logger::log_swallow("mihomo", "agy_cli_wait_cleanup_failed", &e),
        Err(_) => crate::logger::log_failure(
            "mihomo",
            "agy_cli_wait_cleanup_timeout",
            "timeout",
            Some(CHILD_CLEANUP_TIMEOUT_SECS * 1000),
            "等待 agy.exe 退出清理超时",
            None,
        ),
    }
}

/// 仅当 Windows Job Object 创建/绑定失败时使用的受限兜底：仅对尚未退出的句柄调用 `child.kill()`，彻底禁止裸 `taskkill /PID`
pub(super) async fn terminate_child_fallback(child: &mut tokio::process::Child) {
    if let Err(e) = child.kill().await {
        if e.kind() != std::io::ErrorKind::InvalidInput {
            crate::logger::log_swallow("mihomo", "agy_cli_fallback_kill_failed", &e);
        }
    }
    wait_child_exit_bounded(child).await;
}

/// 纯函数：判断磁盘已有未过期同出口 `infer_verified == true` 终态是否应阻止被「仅配额通过」记录降级覆写
pub fn should_preserve_disk_infer_verified(
    existing: Option<&AgyAuthRecord>,
    incoming: &AgyAuthRecord,
    now_unix: i64,
) -> bool {
    if incoming.status != "verified_ok" || incoming.infer_verified {
        return false;
    }
    let Some(prev) = existing else {
        return false;
    };
    prev.status == "verified_ok"
        && prev.infer_verified
        && should_reuse_cached_agy_auth(prev, now_unix, &incoming.exit_ip, false)
}

/// 纯函数：提取脱敏后的进程文件名 basename（绝不泄露用户目录路径）
pub fn extract_process_basename(process: &str, process_path: &str) -> String {
    let from_path = process_path
        .trim()
        .rsplit(['\\', '/'])
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(name) = from_path {
        return name.to_string();
    }
    process.trim().to_string()
}

fn sanitize_infer_snippet(raw: &str) -> String {
    let cleaned = crate::maintenance::sanitize_sensitive_text(raw);
    let compact: String = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut out: String = compact.chars().take(200).collect();
    if compact.chars().count() > 200 {
        out.push_str("...");
    }
    if out.is_empty() { "无详细输出".into() } else { out }
}

/// 纯函数：判定 CLI 报错是否因不支持 `--effort` 标志或默认模型不支持该档位而需降级重试
pub(super) fn is_effort_flag_unsupported(combined_low: &str) -> bool {
    let unsupported_hint = combined_low.contains("unknown flag")
        || combined_low.contains("unrecognized option")
        || combined_low.contains("flag provided but not defined")
        || combined_low.contains("unexpected argument")
        || combined_low.contains("invalid model selection");
    unsupported_hint && combined_low.contains("effort")
}

/// 纯函数：单遍有界流式解析唯一顶层 JSON（消除 O(N²)；检测到 >= 2 个顶层 JSON 对象时严格 Fail-Closed 返回 `None` 防拼接洗白）
pub(super) fn try_parse_json_from_text(raw: &str) -> Option<Value> {
    const MAX_JSON_CANDIDATES: usize = 16;
    let trimmed = raw.trim().trim_start_matches('\u{feff}');
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
        return Some(v);
    }
    let mut found: Option<Value> = None;
    let mut pos = 0usize;
    let mut attempts = 0usize;
    while let Some(rel) = trimmed[pos..].find('{') {
        if attempts >= MAX_JSON_CANDIDATES {
            return None;
        }
        attempts += 1;
        let start = pos + rel;
        let mut stream = serde_json::Deserializer::from_str(&trimmed[start..]).into_iter::<Value>();
        match stream.next() {
            Some(Ok(val)) if val.is_object() => {
                if found.is_some() {
                    return None;
                }
                found = Some(val);
                let consumed = stream.byte_offset();
                if consumed == 0 {
                    return None;
                }
                pos = start + consumed;
            }
            _ => {
                pos = start + 1;
            }
        }
    }
    found
}

pub(super) fn json_error_is_empty(val: &Value) -> bool {
    match val.get("error") {
        None | Some(Value::Null) => true,
        Some(Value::String(s)) => s.trim().is_empty(),
        Some(Value::Array(a)) => a.is_empty(),
        Some(Value::Object(m)) => m.is_empty(),
        _ => false,
    }
}

pub(super) fn extract_json_error_str(val: &Value) -> String {
    if let Some(s) = val.get("error").and_then(|v| v.as_str()) {
        return s.trim().to_string();
    }
    if let Some(obj) = val.get("error").and_then(|v| v.as_object()) {
        let parts: Vec<&str> = ["code", "message", "detail"]
            .into_iter()
            .filter_map(|k| obj.get(k).and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty()))
            .collect();
        if !parts.is_empty() {
            return parts.join(" ");
        }
    }
    String::new()
}

fn has_agy_infer_400_line_in_text(text: &str) -> bool {
    text.lines().any(super::agy_infer_guard::is_agy_infer_400_line)
}

fn contains_ascii_word(haystack_low: &str, word: &str) -> bool {
    haystack_low
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|tok| tok == word)
}

fn is_quota_exhausted_text(low: &str) -> bool {
    low.contains("quota")
        || low.contains("rate limit")
        || low.contains("resource_exhausted")
        || low.contains("limit reached")
        || contains_ascii_word(low, "429")
}

/// 纯函数：严格 JSON 优先 + Fail-Closed 解析 `agy.exe -p --output-format json` 推理探测输出
pub fn parse_agy_infer_probe_output(
    stdout: &str,
    stderr: &str,
    exit_code: Option<i32>,
    timed_out: bool,
) -> InferProbeVerdict {
    if timed_out {
        return InferProbeVerdict::Error {
            detail: format!("最小推理探测超时（>{INFER_PROBE_TIMEOUT_SECS}s）"),
        };
    }

    let combined = format!("{stdout}\n{stderr}");
    let combined_low = combined.to_ascii_lowercase();

    if let Some(val) = try_parse_json_from_text(stdout) {
        let status = val.get("status").and_then(|v| v.as_str()).unwrap_or("").trim();
        let err_msg = extract_json_error_str(&val);
        // JSON 优先：明确 SUCCESS 且 exit_code==0 且 error 为空时直接通过，绝不被 stderr 无关提示短语误写 72h 限区
        if status.eq_ignore_ascii_case("SUCCESS") && exit_code == Some(0) && json_error_is_empty(&val) {
            let dur = val
                .get("duration_seconds")
                .and_then(|v| v.as_f64())
                .map(|d| format!("{d:.1}s"))
                .unwrap_or_else(|| "已响应".into());
            return InferProbeVerdict::Passed {
                summary: format!("最小推理实测通过（{dur}）"),
            };
        }

        // JSON 非 SUCCESS 且 err_msg 非空时保留 err_msg 单字段精确子串兜底；回退整段 combined 时收敛为逐行复用 is_agy_infer_400_line 防 stderr 噪声误写 72h 限区
        let (probe_src, probe_low, is_restricted) = if !err_msg.is_empty() {
            let err_low = err_msg.to_ascii_lowercase();
            let hit = has_agy_infer_400_line_in_text(&err_msg)
                || err_low.contains("location_not_eligible")
                || err_low.contains("user location is not supported")
                || err_low.contains("region is not supported");
            (err_msg.as_str(), err_low, hit)
        } else {
            (combined.as_str(), combined_low.clone(), has_agy_infer_400_line_in_text(&combined))
        };
        if is_restricted {
            return InferProbeVerdict::LocationRestricted {
                detail: sanitize_infer_snippet(probe_src),
            };
        }

        if is_quota_exhausted_text(&probe_low) {
            return InferProbeVerdict::QuotaExhausted {
                detail: sanitize_infer_snippet(probe_src),
            };
        }

        if !err_msg.is_empty() {
            return InferProbeVerdict::Error { detail: sanitize_infer_snippet(&err_msg) };
        }
        let msg_field = val.get("message").and_then(|v| v.as_str()).unwrap_or("").trim();
        let brief = if !msg_field.is_empty() {
            sanitize_infer_snippet(msg_field)
        } else {
            format!("JSON 状态非 SUCCESS（status={status:?}, exit={exit_code:?}）")
        };
        return InferProbeVerdict::Error { detail: brief };
    }

    // 无 JSON 分支：回退整段 combined 时严格复用 is_agy_infer_400_line，其余一律 Fail-Closed 返回 Error（彻底禁止无 JSON 假绿兜底）
    if has_agy_infer_400_line_in_text(&combined) {
        return InferProbeVerdict::LocationRestricted {
            detail: sanitize_infer_snippet(&combined),
        };
    }

    if is_quota_exhausted_text(&combined_low) {
        return InferProbeVerdict::QuotaExhausted {
            detail: sanitize_infer_snippet(&combined),
        };
    }

    InferProbeVerdict::Error {
        detail: format!(
            "最小推理探测未返回有效 JSON（exit={exit_code:?}）：{}",
            sanitize_infer_snippet(&combined)
        ),
    }
}

/// 经由本机 Mihomo 代理与 120ms `/connections` 采样执行 1 次 AGY 最小真实推理探测，返回 `(裁决, 干净采样集, 采样窗口起始时间戳)`
pub async fn run_agy_minimal_inference_probe(
    agy_exe: &Path,
    ep: &super::MihomoEndpoint,
    mixed_port: u16,
    baseline_old_ids: Arc<HashSet<String>>,
) -> Result<(InferProbeVerdict, Vec<MihomoConnSample>, i64), String> {
    let window_start_ms = chrono::Utc::now().timestamp_millis();
    let args_with_effort: &[&str] = &[
        "-p", INFER_PROBE_PROMPT, "--output-format", "json", "--effort", "low",
        "--print-timeout", "18s", "--no-server", "--disable-slash-commands",
    ];
    let (stdout, stderr, exit_code, timed_out, samples) = run_agy_cli_args_with_mihomo_sampling(
        agy_exe, args_with_effort, INFER_PROBE_TIMEOUT_SECS, ep, mixed_port, Arc::clone(&baseline_old_ids),
    ).await?;

    let combined_low = format!("{stdout}\n{stderr}").to_ascii_lowercase();
    if !timed_out && exit_code != Some(0) && is_effort_flag_unsupported(&combined_low) {
        // 降级重试：使用干净基线、干净 samples2 与刷新后的采样起始时间戳，避免混入首次失败采样
        let retry_baseline = match fetch_baseline_connection_ids(ep).await {
            Ok(ids) => Arc::new(ids),
            Err(err) => {
                crate::logger::log_swallow("mihomo", "agy_infer_retry_baseline_failed", &err);
                baseline_old_ids
            }
        };
        let retry_window_start_ms = chrono::Utc::now().timestamp_millis();
        let args_plain: &[&str] = &[
            "-p", INFER_PROBE_PROMPT, "--output-format", "json",
            "--print-timeout", "18s", "--no-server", "--disable-slash-commands",
        ];
        let (stdout2, stderr2, exit_code2, timed_out2, samples2) = run_agy_cli_args_with_mihomo_sampling(
            agy_exe, args_plain, INFER_PROBE_TIMEOUT_SECS, ep, mixed_port, retry_baseline,
        ).await?;
        return Ok((
            parse_agy_infer_probe_output(&stdout2, &stderr2, exit_code2, timed_out2),
            samples2,
            retry_window_start_ms,
        ));
    }

    Ok((parse_agy_infer_probe_output(&stdout, &stderr, exit_code, timed_out), samples, window_start_ms))
}

/// 在 `usage --json` 确认登录与出口通过后，衔接执行最小真实推理探测并融合最终裁决
pub(super) async fn verify_minimal_inference_after_usage(
    agy_exe: &Path,
    ep: &super::MihomoEndpoint,
    mixed_port: u16,
    expected_node: &str,
    effective_ip: &str,
    mut usage_ok_record: AgyAuthRecord,
) -> (AgyAuthRecord, bool) {
    let baseline_ids = match fetch_baseline_connection_ids(ep).await {
        Ok(ids) => ids,
        Err(err) => {
            usage_ok_record.infer_verified = false;
            usage_ok_record.detail = format!("仅配额通过，最小推理未完成（基线连接获取失败：{err}）；{}", usage_ok_record.detail);
            return (usage_ok_record, false);
        }
    };
    let (verdict, samples, window_start_ms) = match run_agy_minimal_inference_probe(
        agy_exe, ep, mixed_port, Arc::new(baseline_ids),
    ).await {
        Ok(res) => res,
        Err(err) => {
            usage_ok_record.infer_verified = false;
            usage_ok_record.detail = format!("仅配额通过，最小推理未完成（启动失败：{err}）；{}", usage_ok_record.detail);
            return (usage_ok_record, false);
        }
    };
    let after_node = super::fetch_proxy_group_now(ep, "Claude-Fixed").await;
    let node_changed = after_node.as_deref().map(|n| n.trim() != expected_node).unwrap_or(true);
    let route = analyze_mihomo_route_evidence(&samples, expected_node, window_start_ms);

    match verdict {
        InferProbeVerdict::Passed { summary } if !node_changed && route_confirms_strong_infer_verification(&route) => {
            // 真实推理实测通过且存在 agy.exe 精确进程核心域实证（p==4）：清理限区并授予 infer_verified = true
            let node_owned = expected_node.to_string();
            let ip_owned = effective_ip.trim().to_string();
            if let Err(err) = tokio::task::spawn_blocking(move || {
                if ip_owned.is_empty() {
                    super::agy_infer_guard::clear_node_only_infer_restriction(&node_owned);
                } else {
                    super::agy_infer_guard::clear_active_infer_restriction(&node_owned, &ip_owned);
                }
            }).await {
                crate::logger::log_swallow("mihomo", "agy_infer_clear_restriction_join_failed", &err);
            }
            usage_ok_record.status = "verified_ok".into();
            usage_ok_record.infer_verified = true;
            if !route.exit_chain.is_empty() {
                usage_ok_record.exit_chain = route.exit_chain;
            }
            usage_ok_record.verified_at_unix = chrono::Utc::now().timestamp();
            usage_ok_record.detail = format!("配额 + {summary}；{}", route.detail);
            (usage_ok_record, true)
        }
        InferProbeVerdict::Passed { .. } if !node_changed && route.confirmed_expected_node => {
            // 缺进程元数据（如 find-process-mode: off 仅命中 p==2）：保留配额通过观察态，严禁授予 infer_verified 强验真标记
            usage_ok_record.infer_verified = false;
            usage_ok_record.detail = format!(
                "配额通过，但 Mihomo 未上报 agy.exe 进程元数据（请检查 find-process-mode），未授予 AGY 推理强验真标记；{}",
                route.detail
            );
            crate::logger::log_event(
                "WARN",
                "mihomo",
                "agy_infer_missing_process_evidence",
                None,
                format!(
                    "拒绝授予 AGY 推理强验真标记：node={expected_node} 未命中 agy.exe 精确进程核心域连接（p==4）"
                ),
                Some(json!({
                    "node": expected_node,
                    "matchedHost": route.matched_host,
                    "exitChain": route.exit_chain,
                    "matchedConnCount": route.matched_conn_count,
                })),
            );
            (usage_ok_record, false)
        }
        InferProbeVerdict::Passed { summary } => {
            usage_ok_record.status = "exit_unconfirmed".into();
            usage_ok_record.infer_verified = false;
            usage_ok_record.detail = if node_changed {
                format!("推理探测期间 Claude-Fixed 节点发生切换，已拒绝落盘通过（{summary}）")
            } else {
                format!("{summary}，但推理出口未确认命中 {expected_node}（{}）", route.detail)
            };
            (usage_ok_record, false)
        }
        InferProbeVerdict::LocationRestricted { detail } => {
            usage_ok_record.infer_verified = false;
            // P0 守卫：绝不保留 status="verified_ok" 写进无 TTL 磁盘缓存导致 72h 后僵尸复活成绿勾
            if !node_changed && route.confirmed_expected_node {
                let node_owned = expected_node.to_string();
                let ip_owned = effective_ip.to_string();
                let reason_owned = format!("事前最小推理探测触发 400 限区：{detail}");
                if let Err(err) = tokio::task::spawn_blocking(move || {
                    super::agy_infer_guard::record_active_infer_restriction(&node_owned, &ip_owned, &reason_owned);
                }).await {
                    crate::logger::log_swallow("mihomo", "agy_infer_record_restriction_join_failed", &err);
                }
                usage_ok_record.status = "verified_restricted".into();
                if !route.exit_chain.is_empty() {
                    usage_ok_record.exit_chain = route.exit_chain;
                }
                usage_ok_record.verified_at_unix = chrono::Utc::now().timestamp();
                usage_ok_record.detail = format!("配额可通，但事前最小推理实测触发 400 限区：{detail}");
            } else {
                usage_ok_record.status = "exit_unconfirmed".into();
                usage_ok_record.detail = format!(
                    "事前最小推理返回 400 限区，但探测期间节点切换或出口未确认（已拒绝落盘通过）：{detail}"
                );
            }
            (usage_ok_record, false)
        }
        InferProbeVerdict::QuotaExhausted { detail } => {
            usage_ok_record.infer_verified = false;
            usage_ok_record.detail = format!(
                "仅配额通过，最小推理未完成（账号当前模型额度不足，非地区封锁：{detail}）；{}",
                usage_ok_record.detail
            );
            (usage_ok_record, false)
        }
        InferProbeVerdict::Error { detail } => {
            usage_ok_record.infer_verified = false;
            usage_ok_record.detail = format!(
                "仅配额通过，最小推理未完成（{detail}）；{}",
                usage_ok_record.detail
            );
            (usage_ok_record, false)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_success_location_restricted_quota_exhausted_and_timeout() {
        let ok_json = r#"{"conversation_id":"abc","status":"SUCCESS","response":"OK\n","duration_seconds":4.2,"num_turns":1}"#;
        assert!(matches!(
            parse_agy_infer_probe_output(ok_json, "", Some(0), false),
            InferProbeVerdict::Passed { .. }
        ));

        let restricted_json = r#"{"status":"ERROR","error":"FAILED_PRECONDITION (code 400): User location is not supported for the API use."}"#;
        assert!(matches!(
            parse_agy_infer_probe_output(restricted_json, "", Some(1), false),
            InferProbeVerdict::LocationRestricted { .. }
        ));

        let quota_json = r#"{"status":"ERROR","error":"RESOURCE_EXHAUSTED: 429 quota limit reached"}"#;
        assert!(matches!(
            parse_agy_infer_probe_output(quota_json, "", Some(1), false),
            InferProbeVerdict::QuotaExhausted { .. }
        ));

        assert!(matches!(
            parse_agy_infer_probe_output("", "", None, true),
            InferProbeVerdict::Error { .. }
        ));

        // P1 负例回归：exit_code=0 但 JSON status 非 SUCCESS（含 message 字段或空 error），绝不可穿透判 Passed
        let non_success_json = r#"{"status":"FAILED","message":"backend rejected"}"#;
        assert!(matches!(
            parse_agy_infer_probe_output(non_success_json, "", Some(0), false),
            InferProbeVerdict::Error { .. }
        ));
        let empty_status_json = r#"{"status":"CANCELLED"}"#;
        assert!(matches!(
            parse_agy_infer_probe_output(empty_status_json, "", Some(0), false),
            InferProbeVerdict::Error { .. }
        ));
    }

    #[test]
    fn json_success_ignores_stderr_noise_and_non_json_exit_0_fails_closed() {
        // 1. JSON 明确 SUCCESS 且 exit=0、error 为空时，绝不被 stderr 无关提示短语劫持误判限区
        let ok_json = r#"{"status":"SUCCESS","response":"OK","duration_seconds":1.8}"#;
        let noisy_stderr = "hint: User location is not supported in some regions (LOCATION_NOT_ELIGIBLE docs)";
        assert!(matches!(
            parse_agy_infer_probe_output(ok_json, noisy_stderr, Some(0), false),
            InferProbeVerdict::Passed { .. }
        ));

        // 2. JSON SUCCESS 但携带非空 error 字段时绝不误判 Passed
        let ok_with_err = r#"{"status":"SUCCESS","error":"User location is not supported"}"#;
        assert!(matches!(
            parse_agy_infer_probe_output(ok_with_err, "", Some(0), false),
            InferProbeVerdict::LocationRestricted { .. }
        ));

        // 3. 无 JSON 分支即使 exit_code=0 且无 error/failed 关键词，也必须严格 Fail-Closed 返回 Error
        assert!(matches!(
            parse_agy_infer_probe_output("OK\n", "", Some(0), false),
            InferProbeVerdict::Error { .. }
        ));
        assert!(matches!(
            parse_agy_infer_probe_output("hello world", "", Some(0), false),
            InferProbeVerdict::Error { .. }
        ));
    }

    #[test]
    fn parses_multiline_pretty_json_with_leading_logs_and_effort_flag_downgrade() {
        let pretty = "[info] loading profile={default}\n{\n  \"conversation_id\": \"c1\",\n  \"status\": \"SUCCESS\",\n  \"response\": \"OK\",\n  \"duration_seconds\": 2.4\n}\n";
        assert!(matches!(
            parse_agy_infer_probe_output(pretty, "", Some(0), false),
            InferProbeVerdict::Passed { .. }
        ));

        for msg in [
            "error: unknown flag: --effort",
            "unrecognized option '--effort'",
            "flag provided but not defined: -effort",
            "unexpected argument '--effort' found",
            "invalid model selection for --effort low",
        ] {
            assert!(
                is_effort_flag_unsupported(&msg.to_ascii_lowercase()),
                "应触发 --effort 降级重试: {msg}"
            );
        }
        assert!(!is_effort_flag_unsupported("unknown flag: --other"));
        assert!(!is_effort_flag_unsupported("network timeout while connecting"));
    }

    #[test]
    fn preserves_disk_infer_verified_against_quota_only_downgrade_and_sanitizes_process_basename() {
        let now = 1_800_000_500i64;
        let existing_infer_ok = AgyAuthRecord {
            status: "verified_ok".into(),
            region: String::new(),
            detail: "配额 + 最小推理实测通过（1.5s）".into(),
            exit_chain: "Claude-Fixed → US-01".into(),
            verified_at_unix: now - 300,
            exit_ip: "38.190.xx.xx".into(),
            infer_verified: true,
        };
        let incoming_quota_only = AgyAuthRecord {
            status: "verified_ok".into(),
            region: String::new(),
            detail: "仅配额通过，最小推理未完成（quota limit）".into(),
            exit_chain: "Claude-Fixed → US-01".into(),
            verified_at_unix: now,
            exit_ip: "38.190.xx.xx".into(),
            infer_verified: false,
        };
        assert!(should_preserve_disk_infer_verified(Some(&existing_infer_ok), &incoming_quota_only, now));

        // 换 IP 后不再阻止覆盖
        let mut diff_ip = incoming_quota_only.clone();
        diff_ip.exit_ip = "45.10.xx.xx".into();
        assert!(!should_preserve_disk_infer_verified(Some(&existing_infer_ok), &diff_ip, now));

        // 新记录为 verified_restricted 时必须允许覆盖（绝不阻挡限区实锤）
        let mut restricted = incoming_quota_only.clone();
        restricted.status = "verified_restricted".into();
        assert!(!should_preserve_disk_infer_verified(Some(&existing_infer_ok), &restricted, now));

        // 进程路径脱敏只留 basename，绝不泄露用户目录
        assert_eq!(
            extract_process_basename("agy.exe", r"C:\Users\alice\AppData\Local\agy\bin\agy.exe"),
            "agy.exe"
        );
        assert_eq!(extract_process_basename("agy", ""), "agy");
    }

    #[test]
    fn p2_2_word_boundary_429_and_json_err_msg_priority_over_stderr_noise() {
        // 1. 429ms / 1429 不得误判为 QuotaExhausted
        let ms_err = r#"{"status":"ERROR","error":"upstream timeout after 429ms"}"#;
        assert!(matches!(
            parse_agy_infer_probe_output(ms_err, "", Some(1), false),
            InferProbeVerdict::Error { .. }
        ));
        let num_err = "request failed with trace_id=1429";
        assert!(matches!(
            parse_agy_infer_probe_output("", num_err, Some(1), false),
            InferProbeVerdict::Error { .. }
        ));
        // 独立词边界 429 正确命中 QuotaExhausted
        let real_429 = r#"{"status":"ERROR","error":"HTTP 429 Too Many Requests"}"#;
        assert!(matches!(
            parse_agy_infer_probe_output(real_429, "", Some(1), false),
            InferProbeVerdict::QuotaExhausted { .. }
        ));

        // 2. JSON 非 SUCCESS 且 err_msg 非空时，仅基于 err_msg 判定，绝不被 stderr 噪声劫持为限区或限额
        let json_net_err = r#"{"status":"ERROR","error":"tls handshake timeout"}"#;
        let noisy_stderr = "debug doc: LOCATION_NOT_ELIGIBLE or HTTP 429 quota exceeded";
        assert!(matches!(
            parse_agy_infer_probe_output(json_net_err, noisy_stderr, Some(1), false),
            InferProbeVerdict::Error { .. }
        ));

        // 3. P2 #2：回退整段 combined（JSON 无 error 字段或无 JSON）时收敛为逐行 is_agy_infer_400_line，
        //    stderr 提示文案或 INFO 日志绝不误写 72h 限区
        let json_no_err = r#"{"status":"FAILED","message":"backend rejected"}"#;
        let hint_stderr = "hint: see docs for LOCATION_NOT_ELIGIBLE or user location is not supported";
        assert!(matches!(
            parse_agy_infer_probe_output(json_no_err, hint_stderr, Some(1), false),
            InferProbeVerdict::Error { .. }
        ));
        assert!(matches!(
            parse_agy_infer_probe_output("", hint_stderr, Some(1), false),
            InferProbeVerdict::Error { .. }
        ));
        assert!(matches!(
            parse_agy_infer_probe_output(
                "",
                "I1221 10:00:00.000000 1 doc.go:1] LOCATION_NOT_ELIGIBLE",
                Some(1),
                false
            ),
            InferProbeVerdict::Error { .. }
        ));
        // 真实 400 错误行仍准确命中 LocationRestricted
        assert!(matches!(
            parse_agy_infer_probe_output(
                "",
                "E1221 10:00:00.000000 1 aicode.go:42] AICode rejected request with LOCATION_NOT_ELIGIBLE",
                Some(1),
                false
            ),
            InferProbeVerdict::LocationRestricted { .. }
        ));

        // 4. R2-P1-5：多顶层 JSON 拼接洗白（ERROR 后拼接 SUCCESS）必须 Fail-Closed 返回 Error
        let spliced = "{\"status\":\"ERROR\",\"error\":\"upstream error\"}\n{\"status\":\"SUCCESS\",\"response\":\"OK\"}";
        assert!(matches!(
            parse_agy_infer_probe_output(spliced, "", Some(0), false),
            InferProbeVerdict::Error { .. }
        ));
    }
}
