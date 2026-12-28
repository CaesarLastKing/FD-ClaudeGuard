//! 账户审计一致性与安全守卫辅助模块（D1、D3、D4、D6、D11）。
//!
//! 将新增逻辑独立沉淀于子模块，确保主文件 `mod.rs` 净增行数 ≤ 0 且所有函数保持精简可测。

use super::cloud_probe::CloudProbeSnapshot;
use super::local_scan::{
    self, ClaudeJsonSummary, CredentialsMetaSummary, DesktopLogsSummary, LocalAccountAudit,
};
use super::obs;
use super::score::{
    ScoreDeductionItem, ScoreResult, BASE_MAX_SCORE, LOCAL_BLIND_SPOT_CAP,
};
use super::{
    atomic_write_text, empty_audit_cache_store, is_paid_plan_label,
    patch_settings_json_restore_official_endpoint, read_text_shared_strict,
    sanitize_audit_cache_store, AuditCacheStore, ProfileCloudCache,
};
use std::fs;
use std::io::ErrorKind;
use std::path::Path;

/// 构造跨号镜像时的桌面端日志视图（保留机器级网络/403/429/混登信号，严格隔离 A 号专属封号与额度）
fn build_cross_account_desktop_mirror(
    local: &LocalAccountAudit,
    org_low: &str,
) -> DesktopLogsSummary {
    let mut desktop_orgs = local.desktop.org_id_prefixes.clone();
    if !desktop_orgs.iter().any(|o| o.eq_ignore_ascii_case(org_low)) {
        desktop_orgs.push(org_low.to_string());
    }
    let b_banned_hits = local
        .desktop
        .banned_org_hits
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case(org_low))
        .map(|(k, v)| (k.clone(), *v))
        .collect::<std::collections::BTreeMap<_, _>>();
    let b_portal_orgs: Vec<String> = local
        .desktop
        .portal_org_prefixes
        .iter()
        .filter(|o| o.eq_ignore_ascii_case(org_low))
        .cloned()
        .collect();
    let b_portal_ts = local
        .desktop
        .portal_org_latest_at_ms
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case(org_low))
        .map(|(k, v)| (k.clone(), *v))
        .collect::<std::collections::HashMap<_, _>>();
    let b_portal_unparsed: Vec<String> = local
        .desktop
        .portal_org_unparsed_ts
        .iter()
        .filter(|o| o.eq_ignore_ascii_case(org_low))
        .cloned()
        .collect();
    let b_cached_usage = local
        .desktop
        .cached_usage
        .as_ref()
        .filter(|u| {
            u.org_prefix8
                .as_deref()
                .map(|o| o.eq_ignore_ascii_case(org_low))
                .unwrap_or(false)
        })
        .cloned();
    let b_upgrade_matches = local
        .desktop
        .inferred_upgrade_org_prefix8
        .as_deref()
        .map(|o| o.eq_ignore_ascii_case(org_low))
        .unwrap_or(false);
    let filtered_samples = local
        .desktop
        .recent_samples
        .iter()
        .filter(|s| {
            if s.category == "account_banned" || s.category == "portal_verify" {
                s.raw_sanitized.to_ascii_lowercase().contains(org_low)
            } else {
                true
            }
        })
        .cloned()
        .collect();

    DesktopLogsSummary {
        discovered_dirs: local.desktop.discovered_dirs.clone(),
        scanned_log_files: local.desktop.scanned_log_files,
        org_id_prefixes: desktop_orgs,
        account_id_prefixes: local.desktop.account_id_prefixes.clone(),
        latest_active_org_prefix: Some(org_low.to_string()),
        session_dir_org_prefixes: local.desktop.session_dir_org_prefixes.clone(),
        account_banned_hits: usize::from(!b_banned_hits.is_empty()),
        banned_org_hits: b_banned_hits,
        unattributed_ban_hits: 0,
        organization_disabled_hits: 0,
        portal_verify_hits: usize::from(!b_portal_orgs.is_empty()),
        portal_org_prefixes: b_portal_orgs,
        portal_latest_at_ms: b_portal_ts.values().copied().max(),
        portal_org_latest_at_ms: b_portal_ts,
        portal_has_unparsed_ts: !b_portal_unparsed.is_empty(),
        portal_org_unparsed_ts: b_portal_unparsed,
        unattributed_portal_hits: 0,
        unattributed_portal_latest_at_ms: None,
        weak_persona_clue_hits: local.desktop.weak_persona_clue_hits,
        cross_org_404_hits: local.desktop.cross_org_404_hits,
        oauth_403_hits: local.desktop.oauth_403_hits,
        cookie_403_hits: local.desktop.cookie_403_hits,
        cf_shield_403_hits: local.desktop.cf_shield_403_hits,
        rate_limit_429_hits: local.desktop.rate_limit_429_hits,
        plan_changed_hits: 0,
        five_hour_soft_lock_hits: 0,
        max_side_sessions_seen: local.desktop.max_side_sessions_seen,
        high_side_session_hits: local.desktop.high_side_session_hits,
        mcp_error_hits: local.desktop.mcp_error_hits,
        mcp_error_storm: local.desktop.mcp_error_storm,
        disconnect_hits: local.desktop.disconnect_hits,
        cached_usage: b_cached_usage,
        detected_plan: None,
        detected_plan_at_ms: None,
        inferred_paid_upgrade_at_ms: b_upgrade_matches
            .then_some(local.desktop.inferred_paid_upgrade_at_ms)
            .flatten(),
        inferred_upgrade_org_prefix8: b_upgrade_matches
            .then(|| local.desktop.inferred_upgrade_org_prefix8.clone())
            .flatten(),
        last_active_ms: local.desktop.last_active_ms,
        recent_samples: filtered_samples,
    }
}

/// D1：当本机桌面端登录账号 A、而用户核验账号 B（`org_key`）的 `sessionKey` 时，
/// 构造以 B 为主视角的本地镜像：
/// - 完整保留机器级信号（反代端点、隐私开关、遥测残留、混登多号、断连、403/429、MCP 风暴、离线行为）；
/// - 严格隔离账号归属，绝不将 A 号专属的封号、Portal 拦截、套餐、额度或升级窗串到 B。
pub(crate) fn build_cross_account_local_mirror(
    local: &LocalAccountAudit,
    org_key: &str,
    verified_at_ms: i64,
) -> LocalAccountAudit {
    let org_low = org_key.trim().to_ascii_lowercase();
    let cli_matches_b = local
        .claude_json
        .org_uuid_prefix8
        .as_deref()
        .map(|c| c.eq_ignore_ascii_case(&org_low))
        .unwrap_or(false);
    let desktop = build_cross_account_desktop_mirror(local, &org_low);

    // CLI 与凭据：同号完整保留；异号仅保留拓扑/设备存在信号，剥离 A 号套餐、额度与邮箱
    let claude_json = if cli_matches_b {
        local.claude_json.clone()
    } else {
        ClaudeJsonSummary {
            exists: local.claude_json.exists,
            parse_error: local.claude_json.parse_error.clone(),
            org_uuid_prefix8: local.claude_json.org_uuid_prefix8.clone(),
            account_uuid_prefix8: local.claude_json.account_uuid_prefix8.clone(),
            cached_usage_account_uuid_prefix8: local
                .claude_json
                .cached_usage_account_uuid_prefix8
                .clone(),
            internal_account_mismatch: local.claude_json.internal_account_mismatch,
            first_start_time: local.claude_json.first_start_time.clone(),
            local_device_age_days: local.claude_json.local_device_age_days,
            local_device_age_hours: local.claude_json.local_device_age_hours,
            machine_id_prefix8: local.claude_json.machine_id_prefix8.clone(),
            user_id_prefix8: local.claude_json.user_id_prefix8.clone(),
            ..Default::default()
        }
    };
    let credentials = if cli_matches_b {
        local.credentials.clone()
    } else {
        CredentialsMetaSummary {
            exists: local.credentials.exists,
            is_expired: local.credentials.is_expired,
            ..Default::default()
        }
    };

    let statusline_usage = local
        .statusline_usage
        .as_ref()
        .filter(|u| {
            u.org_prefix8
                .as_deref()
                .map(|o| o.eq_ignore_ascii_case(&org_low))
                .unwrap_or(false)
        })
        .cloned();
    let orca_usage = local
        .orca_usage
        .as_ref()
        .filter(|u| {
            u.org_prefix8
                .as_deref()
                .map(|o| o.eq_ignore_ascii_case(&org_low))
                .unwrap_or(false)
        })
        .cloned();

    let mut all_orgs = local.all_observed_org_prefixes.clone();
    if !all_orgs.iter().any(|o| o.eq_ignore_ascii_case(&org_low)) {
        all_orgs.push(org_low.clone());
    }
    let cross_mismatch = local.cross_client_org_mismatch
        || local
            .claude_json
            .org_uuid_prefix8
            .as_deref()
            .map(|c| !c.eq_ignore_ascii_case(&org_low))
            .unwrap_or(false)
        || desktop.org_id_prefixes.len() > 1;

    LocalAccountAudit {
        profile_id: format!("cloud:{org_low}"),
        scanned_at_ms: verified_at_ms.max(local.scanned_at_ms),
        claude_json,
        credentials,
        hygiene: local.hygiene.clone(),
        behavior: local.behavior.clone(),
        desktop,
        statusline_usage,
        orca_usage,
        cross_client_org_mismatch: cross_mismatch,
        all_observed_org_prefixes: all_orgs,
    }
}

/// D3：当本次云端核验中 KYC / 对话域 / Portal 任一子探针为未知时，
/// 严禁覆盖洗白上次已知的受限状态：优先沿用上次已知受限态并在 `warnings` 中明确标明。
pub(crate) fn merge_unknown_probe_fields_from_prev(
    snap: &mut CloudProbeSnapshot,
    prev: Option<&ProfileCloudCache>,
) {
    let Some(prev_snap) = prev.and_then(|p| p.last_snapshot.as_ref()) else {
        return;
    };
    let same_org = match (
        snap.org_id_prefix8.as_deref(),
        prev_snap.org_id_prefix8.as_deref(),
    ) {
        (Some(cur), Some(old)) => cur.eq_ignore_ascii_case(old),
        _ => false,
    };
    if !same_org {
        return;
    }

    // 1. KYC 探针未知时，只要上次留存了已知 KYC 状态即持续沿用（避免连续两次未知洗白旧受限态）
    if !snap.kyc_probe_ok {
        if let Some(ref old_st) = prev_snap.persona_kyc_status {
            snap.persona_kyc_status = Some(old_st.clone());
            snap.persona_kyc_completed_at = prev_snap.persona_kyc_completed_at.clone();
            snap.persona_kyc_age_hours = prev_snap.persona_kyc_age_hours;
            if super::disambiguate::is_kyc_blocked_status(Some(old_st.as_str())) {
                let key = format!("kyc_{old_st}");
                if !snap.active_flag_types.iter().any(|x| x == &key) {
                    snap.active_flag_types.push(key);
                }
            }
            snap.warnings.push(format!(
                "本次 KYC 探针未完成，已沿用上次已知状态（{old_st}）"
            ));
        }
    }

    // 2. 对话域探针未知时，绝不覆盖上次已知的受限状态
    if snap.chat_probe_state == "unknown"
        && !prev_snap.chat_available
        && prev_snap.chat_probe_state == "restricted"
    {
        snap.chat_available = false;
        snap.chat_probe_state = "restricted".into();
        snap.warnings
            .push("本次对话域探针未完成，已沿用上次已知受限状态（restricted）".into());
    }

    // 3. Portal 探针未知时，绝不洗白上次已知的挂起状态
    if snap.portal_state == "unknown" && prev_snap.portal_hold {
        snap.portal_hold = true;
        snap.portal_state = "hold".into();
        snap.warnings
            .push("本次 Portal 探针未完成，已沿用上次已知挂起状态（hold）".into());
    }
}

/// D3：当云端快照存在未完成的 KYC 或对话域探针（`!kyc_probe_ok` 或 `chat_probe_state == "unknown"`）时，
/// 按信息盲区诚实封顶（≤ 76 分且取消 110 护城河），不按完整核验放行高分。
pub(crate) fn apply_partial_probe_blind_spot_cap(
    score_result: &mut ScoreResult,
    cloud_snap: Option<&CloudProbeSnapshot>,
    cloud_verified: bool,
    cloud_stale: bool,
) {
    let Some(snap) = cloud_snap else {
        return;
    };
    if !cloud_verified || cloud_stale || snap.is_banned || snap.portal_hold {
        return;
    }
    let kyc_unknown = !snap.kyc_probe_ok;
    let chat_unknown = snap.chat_probe_state == "unknown";
    if !kyc_unknown && !chat_unknown {
        return;
    }
    let mut missing = Vec::new();
    if kyc_unknown {
        missing.push("KYC 状态");
    }
    if chat_unknown {
        missing.push("对话域探针");
    }
    let missing_str = missing.join("、");

    // 存在探测盲区时不得解锁 110 护城河上限
    if score_result.max_score > BASE_MAX_SCORE {
        score_result.max_score = BASE_MAX_SCORE;
        score_result
            .deductions
            .retain(|d| d.id != "persona_kyc_buffer");
    }
    if score_result.score > LOCAL_BLIND_SPOT_CAP {
        score_result.score = LOCAL_BLIND_SPOT_CAP;
        if score_result.level == "safe" {
            score_result.level = "watch".into();
            score_result.level_label = "建议优化".into();
            score_result.color_token = "amber".into();
        }
    }
    let note = format!(
        "本次云端核验部分子探针未完成（{missing_str}），已按盲区诚实封顶 {LOCAL_BLIND_SPOT_CAP} 分；建议网络稳定后重新核验补全"
    );
    score_result.blind_spot_note = Some(note.clone());
    score_result.deductions.push(ScoreDeductionItem {
        id: "partial_cloud_probe_blind_spot_cap".into(),
        weight_max: LOCAL_BLIND_SPOT_CAP,
        delta: 0,
        delta_label: format!("封顶 {LOCAL_BLIND_SPOT_CAP}"),
        tone: "muted".into(),
        title: format!("云端部分探针未完成（{missing_str}）"),
        desc: note,
    });
}

/// D4：当云端缓存仍为旧的付费套餐（如 Pro/Max）时，按时间戳比对显式本地 Free 证据：
/// - 仅采信桌面端日志中带明确行时间戳的显式 Free 声明（`the signed-in plan (free)`）；
/// - 严禁将 `.claude.json`/`.credentials.json` 的文件修改时间或空 `u:{}` 当作降级依据（CLI 每次运行都会改写文件，套餐字段可能滞后）；
/// - 仅当桌面日志 Free 时间戳严格晚于 `cloud_snap.verified_at_ms` 且未被更新的桌面付费信号推翻时返回 `Some(free_ts_ms)`。
pub(crate) fn resolve_local_free_downgrade_for_cloud_paid(
    local: &LocalAccountAudit,
    cloud_snap: Option<&CloudProbeSnapshot>,
    _primary_matches_cli: bool,
) -> Option<i64> {
    let snap = cloud_snap?;
    if !is_paid_plan_label(&snap.plan) {
        return None;
    }
    let cloud_ts = snap.verified_at_ms;

    // 仅采信桌面端日志带时间戳的显式 Free 声明；CLI 文件 mtime 不得覆盖更可信的云端付费结论
    let best_free_ts = local
        .desktop
        .detected_plan
        .as_deref()
        .filter(|p| p.trim().eq_ignore_ascii_case("Free"))
        .and(local.desktop.detected_plan_at_ms)
        .filter(|&ts| ts > cloud_ts)?;

    // 若存在严格晚于该 Free 日志的桌面端付费跃迁或付费日志，则不触发降级
    let desktop_paid_ts = local
        .desktop
        .detected_plan
        .as_deref()
        .filter(|p| is_paid_plan_label(p))
        .and(local.desktop.detected_plan_at_ms);
    let desktop_upgrade_ts = local.desktop.inferred_paid_upgrade_at_ms;
    let newer_paid = [desktop_paid_ts, desktop_upgrade_ts]
        .into_iter()
        .flatten()
        .any(|pts| pts > best_free_ts);
    if newer_paid {
        return None;
    }
    Some(best_free_ts)
}

/// D11：严格加载账户审计缓存：
/// - `NotFound`：返回空库；
/// - 其他 IO 错误（权限拒绝、文件锁定等）：记日志并返回 `Err`，**禁止调用方覆盖写回**；
/// - 非法 UTF-8 或 JSON 损坏：先按原始字节安全备份 `.corrupt-*`（备份失败亦返回 `Err` 防无备份覆盖），再返回空库。
pub(crate) fn load_audit_cache_store_strict_unlocked(path: &Path) -> Result<AuditCacheStore, String> {
    let bytes = match fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(empty_audit_cache_store()),
        Err(e) => {
            obs::fail(
                "cache_read_failed",
                obs::io_reason(&e),
                None,
                "读取账户审计缓存失败，已中止写入以防空库覆写",
                serde_json::json!({ "file": obs::file_label(path) }),
            );
            return Err(format!("读取账户审计缓存失败（已拒绝覆盖写回）: {e}"));
        }
    };

    let parse_res = std::str::from_utf8(&bytes)
        .map_err(|e| format!("非法 UTF-8 字节({e})"))
        .and_then(|s| {
            serde_json::from_str::<AuditCacheStore>(s.trim_start_matches('\u{feff}'))
                .map_err(|e| format!("JSON 语法/结构错误({e})"))
        });

    match parse_res {
        Ok(store) => Ok(sanitize_audit_cache_store(store)),
        Err(parse_err) => {
            let ts = chrono::Local::now().format("%Y%m%d-%H%M%S");
            let corrupt_backup = path.with_file_name(format!(
                "{}.corrupt-{ts}",
                path.file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "account-audit-cache.json".into())
            ));
            crate::config::backup_file_safe(path, &corrupt_backup, 16 * 1024 * 1024).map_err(
                |be| {
                    obs::fail(
                        "cache_corrupt_backup_failed",
                        "io_error",
                        None,
                        "损坏缓存备份失败，已拒绝覆写原文件",
                        serde_json::json!({ "file": obs::file_label(path) }),
                    );
                    format!("账户审计缓存已损坏且备份失败，已中止覆盖: {be}")
                },
            )?;
            crate::logger::log_warn(
                "account_audit",
                format!(
                    "账户审计缓存损坏({parse_err})，已保留原始损坏副本 {:?} 并以空态降级恢复",
                    corrupt_backup
                ),
            );
            Ok(empty_audit_cache_store())
        }
    }
}

/// D6/严格基线：读取并还原 `settings.json` 中的非官方端点（可注入基线保存回调便于测试失败中止），
/// 基线保存失败或读取失败直接返回 `Err` 且绝不改写原文件；还原后复扫残留来源。
pub(crate) fn restore_settings_endpoint_with_capture<F>(
    cli_dir: Option<&Path>,
    extra_manual_sources: Vec<String>,
    capture_baseline: F,
) -> Result<(Option<String>, Vec<String>), String>
where
    F: FnOnce(&Path, bool, &std::collections::HashMap<String, Option<String>>) -> Result<(), String>,
{
    let mut action_msg = None;
    let mut residuals = Vec::new();
    let mut capture_opt = Some(capture_baseline);

    if let Some(dir) = cli_dir {
        let settings_path = dir.join("settings.json");
        let raw_opt = match fs::symlink_metadata(&settings_path) {
            Ok(_) => Some(read_text_shared_strict(&settings_path).map_err(|e| {
                obs::fail(
                    "settings_read_failed",
                    "io_error",
                    None,
                    "读取 settings.json 失败，无法还原官方端点",
                    serde_json::json!({ "file": obs::file_label(&settings_path) }),
                );
                format!("读取 settings.json 失败，无法确认或还原官方端点: {e}")
            })?),
            Err(e) if e.kind() == ErrorKind::NotFound => None,
            Err(e) => {
                obs::fail(
                    "settings_read_failed",
                    obs::io_reason(&e),
                    None,
                    "访问 settings.json 元数据失败，无法还原官方端点",
                    serde_json::json!({ "file": obs::file_label(&settings_path) }),
                );
                return Err(format!("访问 settings.json 失败: {e}"));
            }
        };

        if let Some(raw) = raw_opt {
            let (patched, removed) = patch_settings_json_restore_official_endpoint(&raw)?;
            if !removed.is_empty() {
                if let Some(capture_fn) = capture_opt.take() {
                    capture_fn(&settings_path, true, &removed).map_err(|e| {
                        obs::fail(
                            "baseline_capture_failed",
                            "io_error",
                            None,
                            "保存 settings.json 端点还原基线失败，已中止改写",
                            serde_json::json!({ "file": obs::file_label(&settings_path) }),
                        );
                        format!("保存 ~/.claude/settings.json 首次基线失败，已中止修改以保护原配置: {e}")
                    })?;
                }
                atomic_write_text(&settings_path, &patched, "写回 settings.json 失败")?;
                action_msg = Some(format!(
                    "已移除 settings.json 中的 {} 项非官方端点",
                    removed.len()
                ));
            }

            // 写后回读复扫 settings.json（捕获 apiKeyHelper / ANTHROPIC_AUTH_TOKEN 等需手动处理的项）
            let after_raw = read_text_shared_strict(&settings_path)
                .map_err(|e| format!("还原后回读 settings.json 复扫失败: {e}"))?;
            if let Ok(val) = obs::parse_value(
                "settings_rescan_parse_failed",
                after_raw.trim_start_matches('\u{feff}'),
            ) {
                local_scan::inspect_claude_settings_json_relay_risks(
                    "settings.json",
                    &val,
                    &mut residuals,
                );
            }
        }
    }

    for item in extra_manual_sources {
        let t = item.trim();
        if !t.is_empty() && !residuals.iter().any(|x| x == t) {
            residuals.push(t.to_string());
        }
    }
    Ok((action_msg, residuals))
}

/// D6 生产入口：使用严格版 `try_capture_claude_settings_env_baseline_if_needed` 落盘基线后再改写 `settings.json`。
pub(crate) fn restore_settings_endpoint_and_collect_residuals(
    cli_dir: Option<&Path>,
    extra_manual_sources: Vec<String>,
) -> Result<(Option<String>, Vec<String>), String> {
    restore_settings_endpoint_with_capture(
        cli_dir,
        extra_manual_sources,
        crate::rollback::try_capture_claude_settings_env_baseline_if_needed,
    )
}

/// 严格基线守卫：一键补齐 4/4 隐私降噪环境变量（基线保存失败直接中止，绝不改写 `settings.json`）
pub(crate) fn apply_claude_privacy_env_fix_with_capture<F>(
    cli_dir: &Path,
    capture_baseline: F,
) -> Result<String, String>
where
    F: FnOnce(&Path, bool, &std::collections::HashMap<String, Option<String>>) -> Result<(), String>,
{
    fs::create_dir_all(cli_dir).map_err(|e| format!("创建 ~/.claude 目录失败: {e}"))?;
    let settings_path = cli_dir.join("settings.json");
    let existed_before = settings_path.exists();
    let existing = if existed_before {
        Some(read_text_shared_strict(&settings_path).map_err(|e| {
            format!("读取现有 ~/.claude/settings.json 失败，已中止写入以保护原配置: {e}")
        })?)
    } else {
        None
    };
    let (merged, orig_map) = super::patch_settings_json_privacy_4(existing.as_deref())?;
    capture_baseline(&settings_path, existed_before, &orig_map).map_err(|e| {
        obs::fail(
            "baseline_capture_failed",
            "io_error",
            None,
            "保存隐私降噪首次基线失败，已中止写入 settings.json",
            serde_json::json!({ "file": obs::file_label(&settings_path) }),
        );
        format!("保存 ~/.claude/settings.json 首次基线失败，已中止写入以保护原配置: {e}")
    })?;
    atomic_write_text(&settings_path, &merged, "写入 settings.json 失败")?;
    Ok("已无损补齐 4/4 隐私降噪环境变量（已锁定首次基线，可随时精准撤回）".into())
}

/// 严格基线守卫：先执行基线采集，基线未存住时绝不执行后续系统/注册表变更。
pub(crate) fn run_after_strict_baseline<C, M>(
    has_changes: bool,
    capture_baseline: C,
    mutate: M,
) -> Result<(), String>
where
    C: FnOnce() -> Result<(), String>,
    M: FnOnce() -> Result<(), String>,
{
    if !has_changes {
        return Ok(());
    }
    capture_baseline()?;
    mutate()
}

/// D6：汇总自动清理动作与复扫出的手动残留来源，生成诚实的结果文案。
pub(crate) fn format_restore_endpoint_result(actions: &[String], residuals: &[String]) -> String {
    match (actions.is_empty(), residuals.is_empty()) {
        (true, true) => "当前已直连官方原生端点，无需修改。".into(),
        (false, true) => format!("{}（已保存首次基线，可随时撤回）。", actions.join("；")),
        (false, false) => format!(
            "{}（已保存首次基线，可随时撤回）；复扫发现以下来源仍需手动处理：{}。",
            actions.join("；"),
            residuals.join("；")
        ),
        (true, false) => format!(
            "未发现可自动清理的 settings.json env / 注册表非官方端点，但复扫发现以下来源仍需手动处理：{}。",
            residuals.join("；")
        ),
    }
}

/// D7：从 `statusline-chain.json` 解析当前链式透传的第三方 `statusLine`（优先完整 JSON，向后兼容仅 `original_command`）
pub(crate) fn load_chained_statusline_value(chain_path: &Path) -> Option<serde_json::Value> {
    use super::statusline_bridge::{
        extract_statusline_command, StatusLineChainConfig, STATUSLINE_BRIDGE_ARG,
    };
    let raw = match read_text_shared_strict(chain_path) {
        Ok(s) => s,
        Err(_) => return None,
    };
    let cfg: StatusLineChainConfig =
        match serde_json::from_str(raw.trim_start_matches('\u{feff}')) {
            Ok(c) => c,
            Err(_) => return None,
        };
    let is_third_party = |cmd: &str| -> bool {
        let t = cmd.trim();
        !t.is_empty()
            && !t.contains(STATUSLINE_BRIDGE_ARG)
            && !t.to_ascii_lowercase().contains("fd-quota-bridge")
    };
    if let Some(ref val) = cfg.original_statusline {
        if extract_statusline_command(val)
            .map(|c| is_third_party(&c))
            .unwrap_or(false)
        {
            return Some(val.clone());
        }
    }
    cfg.original_command
        .as_deref()
        .filter(|c| is_third_party(c))
        .map(|cmd| serde_json::json!({ "type": "command", "command": cmd }))
}

fn is_settings_statusline_ours(existing: Option<&str>) -> bool {
    use super::statusline_bridge::{extract_statusline_command, STATUSLINE_BRIDGE_ARG};
    let Some(raw) = existing else {
        return false;
    };
    let val: serde_json::Value = match serde_json::from_str(raw.trim_start_matches('\u{feff}')) {
        Ok(v) => v,
        Err(_) => return false,
    };
    val.get("statusLine")
        .and_then(extract_statusline_command)
        .map(|cmd| {
            cmd.contains(STATUSLINE_BRIDGE_ARG)
                || cmd.to_ascii_lowercase().contains("fd-quota-bridge")
        })
        .unwrap_or(false)
}

/// D7/严格基线：开启 statusLine 桥接核心流程：
/// 1. 先保存首次基线，失败即中止且不改任何文件；
/// 2. 若当前已是本工具桥接，保留现有 `statusline-chain.json` 不动；若为第三方命令则写 chain（失败中止）；否则清理旧 chain；
/// 3. 均成功后才原子写回 `settings.json`。
pub(crate) fn enable_statusline_bridge_with_capture<F>(
    settings_path: &Path,
    chain_path: &Path,
    bridge_exe: &Path,
    capture_baseline: F,
) -> Result<String, String>
where
    F: FnOnce(&Path, bool, Option<&serde_json::Value>) -> Result<(), String>,
{
    use super::statusline_bridge::{
        extract_statusline_command, patch_settings_json_statusline_bridge, StatusLineChainConfig,
        STATUSLINE_BRIDGE_ARG,
    };
    let existed_before = settings_path.exists();
    let existing = if existed_before {
        Some(read_text_shared_strict(settings_path).map_err(|e| {
            format!("读取现有 ~/.claude/settings.json 失败，已中止写入以保护原配置: {e}")
        })?)
    } else {
        None
    };
    let already_ours = is_settings_statusline_ours(existing.as_deref());
    let (patched, orig_opt) = patch_settings_json_statusline_bridge(existing.as_deref(), bridge_exe)?;

    capture_baseline(settings_path, existed_before, orig_opt.as_ref()).map_err(|e| {
        obs::fail(
            "baseline_capture_failed",
            "io_error",
            None,
            "保存 statusLine 首次基线失败，已中止接管",
            serde_json::json!({ "file": obs::file_label(settings_path) }),
        );
        format!("保存 statusLine 首次基线失败，已中止接管以保护原配置: {e}")
    })?;

    let mut has_chained_orig = false;
    if already_ours {
        // 已是本工具桥接时（如刷新路径/重复点击），保留现有 chain 文件不动并沿用透传提示
        has_chained_orig = load_chained_statusline_value(chain_path).is_some();
    } else {
        if let Some(ref orig_val) = orig_opt {
            if let Some(orig_cmd) = extract_statusline_command(orig_val) {
                if !orig_cmd.contains(STATUSLINE_BRIDGE_ARG)
                    && !orig_cmd.to_ascii_lowercase().contains("fd-quota-bridge")
                {
                    let chain = StatusLineChainConfig {
                        captured_at_ms: local_scan::now_epoch_ms_i64(),
                        original_command: Some(orig_cmd),
                        original_statusline: Some(orig_val.clone()),
                    };
                    let chain_text = serde_json::to_string_pretty(&chain).map_err(|e| {
                        obs::fail(
                            "statusline_chain_write_failed",
                            "serialize_error",
                            None,
                            "序列化 statusline-chain.json 失败，已中止接管",
                            serde_json::json!({ "file": obs::file_label(chain_path) }),
                        );
                        format!("序列化 statusline-chain.json 失败，已中止接管以防丢失原状态栏命令: {e}")
                    })?;
                    atomic_write_text(chain_path, &chain_text, "写入 statusline-chain.json 失败")
                        .map_err(|e| {
                            obs::fail(
                                "statusline_chain_write_failed",
                                "io_error",
                                None,
                                "写入 statusline-chain.json 失败，已中止接管",
                                serde_json::json!({ "file": obs::file_label(chain_path) }),
                            );
                            format!("{e}，已中止接管 statusLine 以防丢失原有第三方命令")
                        })?;
                    has_chained_orig = true;
                }
            }
        }
        if !has_chained_orig
            && obs::tap_io(
                "statusline_cleanup_failed",
                chain_path,
                crate::config::remove_file_safe(chain_path),
            )
            .is_err()
        {}
    }

    atomic_write_text(settings_path, &patched, "写入 settings.json 失败")?;
    if has_chained_orig {
        Ok("已开启 Claude Code 实时额度桥接（零额外网络请求，会话安静 20 秒后自动低频同步，原有 statusLine 已链式无损透传，可随时一键关闭还原）。".into())
    } else {
        Ok("已开启 Claude Code 实时额度桥接（零额外网络请求，会话安静 20 秒后自动低频同步，可随时一键关闭还原）。".into())
    }
}

/// D7：判断透传还原的目标 statusLine 值与首次基线原值是否等价
fn statusline_value_matches_baseline(
    chained: &serde_json::Value,
    baseline: Option<&serde_json::Value>,
) -> bool {
    let Some(base) = baseline else {
        return false;
    };
    if base == chained {
        return true;
    }
    let base_cmd = super::statusline_bridge::extract_statusline_command(base);
    let chain_cmd = super::statusline_bridge::extract_statusline_command(chained);
    if base_cmd.is_none() || base_cmd != chain_cmd {
        return false;
    }
    // 兼容旧版仅存 original_command 的 chain（形如 {"type":"command","command":cmd}）与纯字符串基线对比
    base.is_string()
        || chained
            .as_object()
            .map(|m| m.len() <= 2 && m.contains_key("command"))
            .unwrap_or(false)
            && base
                .as_object()
                .map(|m| m.len() <= 2 && m.contains_key("command"))
                .unwrap_or(false)
}

/// D7：关闭桥接时优先恢复当前 `statusline-chain.json` 中的透传命令，
/// 不存在当前透传命令时回退首次基线；返回 `(提示文案, should_clear_baseline)`：
/// 仅当恢复内容与首次基线一致（或本身走首次基线还原）时清除基线，两者不同时保留首次基线供整体撤回使用。
pub(crate) fn disable_statusline_bridge_with_paths(
    settings_path: &Path,
    chain_path: &Path,
    quota_path: &Path,
    baseline_orig: Option<&serde_json::Value>,
) -> Result<(String, bool), String> {
    let chained_val = load_chained_statusline_value(chain_path);
    let restored_from_chain = chained_val.is_some();
    let should_clear_baseline = match chained_val.as_ref() {
        Some(cv) => statusline_value_matches_baseline(cv, baseline_orig),
        None => true,
    };
    let target_orig = chained_val.as_ref().or(baseline_orig);

    if settings_path.exists() {
        let raw = read_text_shared_strict(settings_path)
            .map_err(|e| format!("读取 settings.json 失败: {e}"))?;
        let restored = super::statusline_bridge::unpatch_settings_json_statusline_bridge(
            &raw,
            target_orig,
        )?;
        atomic_write_text(settings_path, &restored, "写回 settings.json 失败")?;
    }

    drop(obs::tap_io(
        "statusline_cleanup_failed",
        chain_path,
        crate::config::remove_file_safe(chain_path),
    ));
    drop(obs::tap_io(
        "statusline_cleanup_failed",
        quota_path,
        crate::config::remove_file_safe(quota_path),
    ));

    let msg = if restored_from_chain && !should_clear_baseline {
        "已关闭 Claude Code 实时额度桥接，并优先还原当前链式透传的第三方 statusLine 配置（首次基线仍保留供整体撤回）。"
    } else {
        "已关闭 Claude Code 实时额度桥接，并精准还原 ~/.claude/settings.json 原配置。"
    };
    Ok((msg.into(), should_clear_baseline))
}
