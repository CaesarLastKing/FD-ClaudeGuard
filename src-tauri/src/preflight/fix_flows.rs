//! `execute_fix_item` / `execute_one_click_fix_all` 修复子流、Fake-IP 热重载与一键尝试账本
//! （自 `mod.rs` 迁出，严格区分「动作尝试」「动作成功」与「复测通过」，消除非 DNS 流对复测窗口的污染）。

use super::obs::{self, LogErr};
use super::*;

/// 一键修复尝试与动作成功账本：严格隔离 `attempted_ids`、`action_ok_ids` 与最终 `fixed_ids`
#[derive(Debug, Default, Clone)]
pub(super) struct OneClickAttemptLedger {
    attempted_ids: Vec<String>,
    action_ok_ids: Vec<String>,
    /// 本轮是否已由嵌套单项 `node_tun` 走过路由硬化，避免第三顺位重复热重载
    tun_hardening_tried: bool,
}

impl OneClickAttemptLedger {
    pub(super) fn new() -> Self { Self::default() }
    pub(super) fn attempted_ids(&self) -> &[String] { &self.attempted_ids }
    pub(super) fn action_ok_ids(&self) -> &[String] { &self.action_ok_ids }

    /// 登记单条自动修复动作的实际尝试与动作执行结果，并同步写入当前 `DNS_FIX_SCOPE`
    pub(super) fn record(&mut self, item_id: &str, action_ok: bool) {
        if !self.attempted_ids.iter().any(|x| x == item_id) {
            self.attempted_ids.push(item_id.to_string());
        }
        if action_ok {
            if !self.action_ok_ids.iter().any(|x| x == item_id) {
                self.action_ok_ids.push(item_id.to_string());
            }
        } else {
            self.action_ok_ids.retain(|x| x != item_id);
        }
        dns_probe::record_one_click_attempt(item_id, action_ok);
    }

    /// 本轮某条目的动作结果：未尝试为 `None`
    fn outcome(&self, item_id: &str) -> Option<bool> {
        self.attempted_ids
            .iter()
            .any(|x| x == item_id)
            .then(|| self.action_ok_ids.iter().any(|x| x == item_id))
    }

    pub(super) fn mark_tun_hardening_tried(&mut self) { self.tun_hardening_tried = true; }

    /// 仅从 `action_ok_ids`（已保序去重）中筛选最终 `after_items` 里 `status == CheckStatus::Ok` 的条目；
    /// 动作失败后即使复测碰巧变绿，或未尝试/纯人工项变绿，均绝不计入 `fixed_ids`。
    pub(super) fn compute_fixed_ids(&self, after_items: &[PreflightItem]) -> Vec<String> {
        self.action_ok_ids
            .iter()
            .filter(|id| after_items.iter().any(|i| &i.id == *id && i.status == CheckStatus::Ok))
            .cloned()
            .collect()
    }
}

/// 纯函数：格式化 Fake-IP DNS 热重载失败文案，诚实区分回滚成功与回滚失败（严禁回滚失败仍报“已自动回滚”）
pub(super) fn format_dns_reload_failure(reload_err: &str, rollback_res: Result<(), &str>) -> String {
    match rollback_res {
        Ok(()) => format!("Fake-IP DNS 热重载失败（已自动回滚磁盘 clash-verge.yaml 原文件）：{reload_err}"),
        Err(rb_err) => format!("Fake-IP DNS 热重载失败（且回滚磁盘 clash-verge.yaml 失败: {rb_err}）：{reload_err}"),
    }
}

/// 纯函数：格式化 Fake-IP DNS 写入并热重载成功后的说明文案，如实反映本地 DNS 缓存刷新结果
pub(super) fn format_dns_apply_ok_message(flush_res: Result<(), &str>) -> String {
    match flush_res {
        Ok(()) => "已写入 dns.enhanced-mode: fake-ip 至 Clash 配置与全局脚本、热重载内核并刷新本地 DNS 缓存，正在复测 claude.ai 解析。".into(),
        Err(e) => format!("已写入 dns.enhanced-mode: fake-ip 至 Clash 配置与全局脚本并热重载内核（本地 DNS 缓存刷新失败: {e}），正在复测 claude.ai 解析。"),
    }
}

/// 刷新本地 DNS 缓存并经 `dns_probe::log_fix_step("flushdns", ...)` 留痕，如实返回成功或失败原因
pub(super) async fn flush_dns_cache_with_status() -> Result<(), String> {
    #[cfg(windows)]
    {
        let t0 = std::time::Instant::now();
        let r = tokio::task::spawn_blocking(|| {
            use std::os::windows::process::CommandExt;
            crate::config::system_command("ipconfig").creation_flags(0x0800_0000).arg("/flushdns").status()
        })
        .await;
        let res = match r {
            Ok(Ok(st)) if st.success() => Ok(()),
            Ok(Ok(st)) => Err(format!("exit={st}")),
            Ok(Err(e)) => Err(format!("io_error: {e}")),
            Err(e) => Err(format!("join_error: {e}")),
        };
        dns_probe::log_fix_step("flushdns", res.as_ref().map(|_| ()).map_err(String::as_str), t0);
        res
    }
    #[cfg(not(windows))]
    {
        Ok(())
    }
}

/// 写前单文件快照：用于 `apply_fake_ip_dns_inner` 任意后续步骤失败时原子恢复磁盘原状（覆盖 `Script.js` 与 `profiles.yaml`）
#[derive(Debug, Clone)]
pub(super) struct FileSnapshot {
    label: &'static str,
    step_name: &'static str,
    path: PathBuf,
    existed: bool,
    original_content: Option<String>,
}

impl FileSnapshot {
    pub(super) fn capture(path: PathBuf, label: &'static str, step_name: &'static str) -> Result<Self, String> {
        match super::v0528_helpers::read_optional_utf8_strict(&path, step_name, label) {
            Ok(Some(content)) => Ok(Self {
                label,
                step_name,
                path,
                existed: true,
                original_content: Some(content),
            }),
            Ok(None) => Ok(Self {
                label,
                step_name,
                path,
                existed: false,
                original_content: None,
            }),
            Err(e) => Err(format!("读取原 {label} 快照失败: {e}")),
        }
    }

    pub(super) fn rollback_with_log(&self) -> Result<(), String> {
        let t_rb = std::time::Instant::now();
        let res = if self.existed {
            let orig = self.original_content.as_deref().unwrap_or("");
            atomic_write_text(&self.path, orig)
        } else {
            match crate::config::remove_file_safe(&self.path) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(format!("删除新建 {} 失败: {e}", self.label)),
            }
        };
        dns_probe::log_fix_step(self.step_name, res.as_ref().map(|_| ()).map_err(String::as_str), t_rb);
        res
    }
}

/// 同步原子回滚 `profiles/Script.js` 与 `profiles.yaml`（即使其中一项失败也绝不跳过另一项）
pub(super) fn rollback_override_snapshots(
    script_snap: &FileSnapshot,
    profiles_snap: &FileSnapshot,
) -> Result<(), String> {
    let mut errs = Vec::new();
    if let Err(e) = script_snap.rollback_with_log() {
        errs.push(format!("Script.js: {e}"));
    }
    if let Err(e) = profiles_snap.rollback_with_log() {
        errs.push(format!("profiles.yaml: {e}"));
    }
    if errs.is_empty() {
        Ok(())
    } else {
        Err(errs.join("; "))
    }
}

/// 纯函数：向错误文案追加 `Script.js` 与 `profiles.yaml` 原子回滚结果，诚实区分回滚成功与回滚失败
pub(super) fn append_override_rollback_note(base_err: String, rb: Result<(), &str>) -> String {
    match rb {
        Ok(()) => format!("{base_err}（已同步回滚 Script.js 与 profiles.yaml）"),
        Err(rb_err) => format!("{base_err}（且回滚 Script.js/profiles.yaml 失败: {rb_err}）"),
    }
}

async fn apply_fake_ip_dns_inner(lock_cf_and_stripe: bool, track_as_dns_fix: bool) -> Result<String, String> {
    let dir = clash_verge_config_dir().ok_or_else(|| "无法定位 Clash Verge Rev 配置目录".to_string())?;
    let apply_started = std::time::Instant::now();

    // 1. 纯读/纯内存前置校验与在线探测：任意失败立即返回，零磁盘副作用（绝不提前触碰 Script.js / profiles.yaml）
    let runtime_yaml = dir.join("clash-verge.yaml");
    if !runtime_yaml.exists() {
        return Err("未找到 clash-verge.yaml 生效配置文件".to_string());
    }
    let raw_yaml =
        fs::read_to_string(&runtime_yaml).map_err(|e| format!("读取 clash-verge.yaml 失败: {e}"))?;
    let mut doc: serde_yaml::Value = serde_yaml::from_str(raw_yaml.trim_start_matches('\u{feff}'))
        .map_err(|e| format!("解析 clash-verge.yaml 失败: {e}"))?;
    let endpoint = discover_endpoint().await;
    dns_probe::log_pre_fix_snapshot(endpoint.as_ref(), &doc).await;
    inject_fake_ip_dns_into_yaml_value(&mut doc)?;
    let merged_yaml =
        serde_yaml::to_string(&doc).map_err(|e| format!("序列化 clash-verge.yaml 失败: {e}"))?;
    let Some(ep) = endpoint else {
        return Err("Clash Verge 当前未在线，无法热重载 Fake-IP DNS".into());
    };

    // 2. 落盘前严格基线捕获（A4：基线未存住立即中止）与联动快照（profiles/Script.js + profiles.yaml）
    crate::rollback::try_capture_clash_rules_baseline_if_needed(&dir)?;
    let saved_cfg = crate::config::load_config(&crate::config::default_config_path());
    let script_snap = FileSnapshot::capture(
        dir.join("profiles").join("Script.js"),
        "Script.js",
        "rollback_script_js",
    )?;
    let profiles_snap = FileSnapshot::capture(
        dir.join("profiles.yaml"),
        "profiles.yaml",
        "rollback_profiles_yaml",
    )?;

    let t_script = std::time::Instant::now();
    if let Err(e) = write_clash_override_script_with_custom(
        lock_cf_and_stripe,
        &saved_cfg.custom_claude_domains,
        &saved_cfg.custom_reject_domains,
    ) {
        dns_probe::log_fix_step("write_script_js", Err(e.as_str()), t_script);
        let rb = rollback_override_snapshots(&script_snap, &profiles_snap);
        return Err(append_override_rollback_note(
            format!("写入全局覆写脚本失败: {e}"),
            rb.as_ref().map(|_| ()).map_err(String::as_str),
        ));
    }
    dns_probe::log_fix_step("write_script_js", Ok(()), t_script);

    let t_write = std::time::Instant::now();
    let write_res = atomic_write_text(&runtime_yaml, &merged_yaml);
    dns_probe::log_fix_step("write_yaml", write_res.as_ref().map(|_| ()).map_err(String::as_str), t_write);
    if let Err(e) = write_res {
        let rb = rollback_override_snapshots(&script_snap, &profiles_snap);
        return Err(append_override_rollback_note(
            format!("写入 clash-verge.yaml 失败: {e}"),
            rb.as_ref().map(|_| ()).map_err(String::as_str),
        ));
    }

    // P1-A5：热重载前快照当前 Claude-Fixed 锁定节点，重载后立即恢复，防止节点静默跳回首项
    let prev_selected = fetch_proxies_raw(&ep)
        .await
        .log_ok("dns_fix_snapshot_node_failed")
        .and_then(|p| extract_proxy_group(&p, "Claude-Fixed"))
        .map(|g| g.now)
        .filter(|n| !n.is_empty() && !is_blocked_node_name(n));
    let t_reload = std::time::Instant::now();
    let reload_res = reload_config_via_payload(&ep, &merged_yaml).await;
    dns_probe::log_fix_step("hot_reload", reload_res.as_ref().map(|_| ()).map_err(String::as_str), t_reload);
    if let Err(reload_err) = reload_res {
        let t_rb = std::time::Instant::now();
        let rb_res = atomic_write_text(&runtime_yaml, &raw_yaml);
        let rb_str = rb_res.as_ref().map(|_| ()).map_err(String::as_str);
        dns_probe::log_fix_step("rollback_yaml", rb_str, t_rb);
        let override_rb = rollback_override_snapshots(&script_snap, &profiles_snap);
        return Err(append_override_rollback_note(
            format_dns_reload_failure(&reload_err, rb_str),
            override_rb.as_ref().map(|_| ()).map_err(String::as_str),
        ));
    }
    crate::engines::node_lock::restore_node_after_dns_reload(&ep, prev_selected.as_deref()).await;
    let flush_res = flush_dns_cache_with_status().await;
    if track_as_dns_fix {
        dns_probe::mark_dns_action_succeeded();
    }
    tokio::time::sleep(Duration::from_millis(400)).await;
    dns_probe::log_fix_step("apply_total", Ok(()), apply_started);
    Ok(format_dns_apply_ok_message(flush_res.as_ref().map(|_| ()).map_err(String::as_str)))
}

/// 向 `clash-verge.yaml` 与全局 `Script.js` 写入 Fake-IP DNS 配置并热重载 Mihomo：
/// - `track_as_dns_fix = true`（仅 `node_dns` 修复）：入口登记 `begin_dns_fix_action`，任何早退失败均记 `mark_dns_action_failed` 且不置位窗口，仅写盘+热重载均成功才 `mark_dns_action_succeeded`；
/// - `track_as_dns_fix = false`（如 `node_tun` 借道硬化路由）：绝不触碰 DNS 修复状态机，不占用 DNS 复测窗口。
pub(super) async fn apply_fake_ip_dns_and_reload_with_mode(
    lock_cf_and_stripe: bool,
    track_as_dns_fix: bool,
) -> Result<String, String> {
    const _: fn() = dns_probe::arm_post_fix_window;
    if track_as_dns_fix {
        dns_probe::begin_dns_fix_action();
    }
    let res = apply_fake_ip_dns_inner(lock_cf_and_stripe, track_as_dns_fix).await;
    if track_as_dns_fix {
        if let Err(ref e) = res {
            dns_probe::mark_dns_action_failed(e);
        }
    }
    res
}

/// 单项修复 `node_dns` 分支：返回 `(message, requires_manual_step, action_ok)`
pub(super) async fn node_dns(started: std::time::Instant, cfg: &AppConfig) -> (String, bool, Option<bool>) {
    match super::apply_fake_ip_dns_and_reload_with_options(cfg.lock_cf_and_stripe_to_claude).await {
        Ok(ok_msg) => (ok_msg, false, Some(true)),
        Err(err) => {
            dns_probe::log_fix_step("apply_aborted", Err(&err), started);
            let _ = bring_clash_verge_to_front(); // swallow-ok: bool 仅表示是否唤起窗口，失败不影响手动指引文案
            let msg = format!(
                "自动写入 Fake-IP DNS 失败（{err}）。请确认 Clash Verge 在线并已开启虚拟网卡模式，或在 Clash 设置中开启 Fake-IP 后点击「重新实测」。"
            );
            (msg, true, Some(false))
        }
    }
}

/// 纯函数：将复测条目映射为结构化日志状态码
pub(super) fn recheck_status_code(item: Option<&PreflightItem>) -> &'static str {
    match item.map(|i| &i.status) {
        Some(CheckStatus::Ok) => "ok",
        Some(CheckStatus::Warn) => "warn",
        Some(CheckStatus::Fail) => "fail",
        None => "missing",
    }
}

/// 单项修复统一复测收尾与结构化留痕（保留 `FixResult.success == item_ok` 既有语义，单独记录 `actionOk` 与 `recheckStatus`）
pub(super) fn finalize_fix_item(
    item_id: &str,
    started: std::time::Instant,
    message: String,
    requires_manual_step: bool,
    action_ok: Option<bool>,
    bundle: PreflightBundle,
) -> FixResult {
    let rechecked_item = bundle.report.items.iter().find(|i| i.id == item_id);
    let item_ok = rechecked_item.map(|i| i.status == CheckStatus::Ok).unwrap_or(false);
    let recheck_code = recheck_status_code(rechecked_item);

    let mut final_message = if !item_ok && !requires_manual_step {
        format_post_fix_recheck_failure_message(item_id, &message, rechecked_item)
    } else {
        message
    };
    if matches!(item_id, "node_group" | "node_dns")
        && bundle.snapshot.clash_online
        && (bundle.snapshot.exit_ip_masked == "探测失败"
            || bundle.report.items.iter().any(|i| {
                i.id == "node_geo"
                    && i.status == CheckStatus::Fail
                    && (i.summary.contains("探测失败") || i.summary.contains("超时或失败") || i.summary.contains("不可达"))
            }))
    {
        let drop_msg = format!(
            "执行 {item_id} 修复后检测到出口探测失败（ip={}），建议检查 DNS 死锁或执行一键网络急救",
            bundle.snapshot.exit_ip_masked
        );
        let drop_meta = serde_json::json!({ "itemId": item_id, "maskedIp": bundle.snapshot.exit_ip_masked });
        crate::logger::log_event("WARN", "preflight", "post_fix_connectivity_drop", None, drop_msg, Some(drop_meta));
        final_message.push_str(" 注意：热重载后检测到出口探测异常，请检查节点连通性或点击「系统设置 → 清理恢复 → 一键网络急救」自愈。");
    }

    let meta = serde_json::json!({
        "itemId": item_id,
        "ok": item_ok,
        "requiresManual": !item_ok && requires_manual_step,
        "actionOk": action_ok,
        "recheckStatus": recheck_code,
    });
    crate::logger::log_event(
        if item_ok { "INFO" } else { "WARN" },
        "preflight",
        "fix_item",
        Some(started.elapsed().as_millis() as u64),
        format!("单项修复 item={item_id} ok={item_ok} actionOk={action_ok:?} recheck={recheck_code} msg={final_message}"),
        Some(meta),
    );

    FixResult {
        item_id: item_id.into(),
        success: item_ok,
        requires_manual_step: !item_ok && requires_manual_step,
        action_ok,
        message: final_message,
        report: bundle.report,
        snapshot: bundle.snapshot,
    }
}

/// 动作失败也要走统一复测与遥测，绝不把写盘失败描述成已持久化。
pub(super) fn group_outcome(result: Result<(String, bool), String>) -> (String, bool, Option<bool>) {
    match result {
        Ok((message, manual)) => (message, manual, Some(!manual)),
        Err(err) => (
            format!("策略组自动处理失败（{err}）。请检查 Clash Verge 当前订阅及配置目录，再重新实测。"),
            true,
            Some(false),
        ),
    }
}

/// node_group：策略组与全家桶规则锁死。返回 `(message, requires_manual_step)`
pub(super) async fn node_group(item_id: &str, cfg: &AppConfig) -> Result<(String, bool), String> {
    let mut requires_manual_step = false;
    let message: String;
    let mut quick_actions: Vec<String> = Vec::new();
    let mut need_full_inject = false;
    let mut quick_switched_node: Option<String> = None;
    let ep_opt = discover_endpoint().await;
    if let Some(ep) = ep_opt.as_ref() {
        let m_cfg = fetch_configs(ep).await.log_ok("fix_node_group_fetch_configs_failed");
        let clash_mode = m_cfg.as_ref().map(|c| c.mode.to_ascii_lowercase()).unwrap_or_else(|| "rule".to_string());
        if m_cfg.as_ref().map(|c| c.ipv6).unwrap_or(false) {
            obs::swallow("fix_node_group_patch_ipv6_failed", patch_ipv6_disabled(ep).await);
            match sync_clash_ipv6_to_disk(false) {
                Ok(()) => quick_actions.push("已关闭 Clash ipv6:false 并持久化至 config.yaml".into()),
                Err(e) => {
                    obs::fix_step(item_id, "sync_ipv6_disk_failed", false, None, &e);
                    quick_actions.push(format!("已热关闭 Clash ipv6:false（磁盘持久化失败：{e}）"));
                }
            }
        }
        if clash_mode == "direct" || clash_mode == "global" {
            patch_clash_mode_rule(ep).await?;
            let prev_label = if clash_mode == "global" { "全局 (GLOBAL)" } else { "直连 (DIRECT)" };
            match sync_clash_mode_to_disk("rule") {
                Ok(()) => quick_actions.push(format!("已将 Clash 从「{prev_label}」切回「规则 (Rule)」模式")),
                Err(e) => {
                    obs::fix_step(item_id, "sync_mode_disk_failed", false, None, &e);
                    quick_actions.push(format!("已将 Clash 从「{prev_label}」切回「规则 (Rule)」模式（磁盘持久化失败：{e}）"));
                }
            }
        }
        if let Ok(proxies) = fetch_proxies_raw(ep).await {
            let rules = fetch_rules_raw(ep).await.log_ok("fix_node_group_fetch_rules_failed");
            let rules_missing = rules.is_none();
            let mut audit = rules
                .as_deref()
                .map(|r| audit_claude_rules(r, Some(&proxies), m_cfg.as_ref(), cfg.lock_cf_and_stripe_to_claude))
                .unwrap_or_default();
            let disk_script = clash_verge_config_dir()
                .map(|d| d.join("profiles").join("Script.js"))
                .and_then(|p| obs::read_opt("fix_node_group_read_script_failed", fs::read_to_string(p)));
            audit.script_drift_reason = detect_script_js_drift(disk_script.as_deref(), cfg.lock_cf_and_stripe_to_claude);

            if rules_missing {
                need_full_inject = true;
            }
            if let Some(g) = extract_proxy_group(&proxies, "Claude-Fixed") {
                if is_blocked_node_name(&g.now)
                    || g.now.eq_ignore_ascii_case("DIRECT")
                    || g.now.eq_ignore_ascii_case("REJECT")
                    || g.now.eq_ignore_ascii_case("REJECT-DROP")
                {
                    let safe_candidates = crate::engines::node_lock::filter_adoptable_nodes(&g.all);
                    if let Some(safe) = pick_best_compliant_node(&safe_candidates) {
                        let _ = crate::killswitch::close_all_live_claude_connections_on(ep).await; // swallow-ok: 返回被掐断的连接数，仅统计用途
                        crate::engines::node_lock::record_intentional_node_switch(&safe);
                        select_proxy_in_group(ep, "Claude-Fixed", &safe).await?;
                        let _ = crate::killswitch::close_all_live_claude_connections_except_node_on(ep, Some(&safe)).await; // swallow-ok: 返回被掐断的连接数，仅统计用途
                        quick_actions.push(format!("已将 Claude-Fixed 自动切回合规节点「{safe}」"));
                        quick_switched_node = Some(safe);
                    } else {
                        need_full_inject = true;
                    }
                }
                if !g.group_type.eq_ignore_ascii_case("Selector") || audit.has_required_upgrade_gap() {
                    need_full_inject = true;
                }
            } else {
                need_full_inject = true;
            }
        } else {
            need_full_inject = true;
        }
    }
    if !need_full_inject && !quick_actions.is_empty() {
        message = quick_actions.join("；") + "，正在复测验收。";
    } else if let Some(ep) = ep_opt.as_ref() {
        match apply_clash_rules_directly_and_reload_with_custom(
            ep,
            cfg.lock_cf_and_stripe_to_claude,
            &cfg.custom_claude_domains,
            &cfg.custom_reject_domains,
            &[],
            quick_switched_node.as_deref().or(cfg.locked_node_for_ip.as_deref()),
        )
        .await
        {
            Ok(ok_msg) => {
                message = if quick_actions.is_empty() { ok_msg } else { format!("{}；{}", quick_actions.join("；"), ok_msg) };
            }
            Err(err) => {
                obs::fix_step(item_id, "hot_reload_failed", false, None, &err);
                requires_manual_step = true;
                message = format!("策略组写入或生效核验失败（{err}）。请检查 Clash Verge 当前订阅及全局脚本，确认配置后重新实测。");
            }
        }
    } else {
        obs::fix_step(item_id, "clash_offline_script_only", false, None, "Clash 离线仅写入覆写脚本");
        let backup_note = write_clash_override_script_with_custom(
            cfg.lock_cf_and_stripe_to_claude,
            &cfg.custom_claude_domains,
            &cfg.custom_reject_domains,
        )?;
        let _ = bring_clash_verge_to_front(); // swallow-ok: bool 仅表示是否唤起窗口，失败不影响手动指引文案
        requires_manual_step = true;
        message = format!("{backup_note}。Clash Verge 当前未在线，请先启动 Clash Verge 后点击「重新实测」完成自动验收。");
    }
    Ok((message, requires_manual_step))
}

/// 实时 TUN 状态：Mihomo `tun.enable` 与 Wintun/Mihomo 虚拟网卡是否在线
struct LiveTun {
    endpoint: Option<crate::mihomo::MihomoEndpoint>,
    tun_enable: bool,
    adapter_up: bool,
}

async fn inspect_live_tun() -> LiveTun {
    let endpoint = discover_endpoint().await;
    let tun_enable = match endpoint.as_ref() {
        Some(ep) => fetch_configs(ep).await.map(|c| c.tun_enable).log_default("fix_node_tun_fetch_configs_failed"),
        None => false,
    };
    let adapter_up = tokio::task::spawn_blocking(inspect_wintun_adapter)
        .await
        .log_ok("fix_node_tun_adapter_join_failed")
        .flatten()
        .is_some();
    LiveTun { endpoint, tun_enable, adapter_up }
}

/// 实时旁路审计（尊重 `allow_tun_route_exclude` 豁免）；审计失败原样返回 `Err`，禁当作无风险
async fn audit_live_tun_bypass(live: &LiveTun, cfg: &AppConfig) -> Result<Vec<String>, String> {
    let Some(ep) = live.endpoint.as_ref() else {
        return Err("Mihomo 端点未就绪".into());
    };
    let res = tokio::time::timeout(
        Duration::from_secs(2),
        crate::mihomo::fetch_tun_bypass_risks(ep, cfg.allow_tun_route_exclude),
    )
    .await
    .unwrap_or_else(|_| Err("查询 Mihomo /configs 超时(>2s)".into()));
    if let Err(ref e) = res {
        obs::fail("fix_node_tun_audit_bypass_failed", obs::classify_reason(e), None, e, None);
    }
    res
}

/// TUN 路由硬化原语：清洗公网 route-exclude-address、锁 strict-route 并热重载（失败回滚、恢复节点）；
/// `track_as_dns_fix = false`，绝不占用 DNS 修复复测窗口
async fn harden_tun_routes(cfg: &AppConfig) -> Result<String, String> {
    apply_fake_ip_dns_and_reload_with_mode(cfg.lock_cf_and_stripe_to_claude, false).await
}

/// 纯函数：TUN 与虚拟网卡均在线，且实时审计未能确认无旁路风险
fn tun_needs_route_hardening(tun_enable: bool, adapter_up: bool, audit: &Result<Vec<String>, String>) -> bool {
    tun_enable && adapter_up && !matches!(audit, Ok(risks) if risks.is_empty())
}

/// 「TUN 原本关闭」分支重启上线后补做硬化；仅检出风险（或无法审计）时才多一次热重载
async fn harden_after_tun_start(item_id: &str, cfg: &AppConfig) -> Result<(), String> {
    let live = inspect_live_tun().await;
    let audit = audit_live_tun_bypass(&live, cfg).await;
    if !tun_needs_route_hardening(live.tun_enable, live.adapter_up, &audit) {
        return Ok(());
    }
    let started = std::time::Instant::now();
    let res = harden_tun_routes(cfg).await;
    let note = res.as_ref().map_or_else(String::as_str, |_| "TUN 路由硬化热重载完成");
    obs::fix_step(item_id, "post_restart_harden_routes", res.is_ok(), Some(started.elapsed().as_millis() as u64), note);
    res.map(|_| ())
}

/// 一键修复中 `node_tun` 的处置
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TunStep {
    Skip,
    /// 同轮 DNS 修复已含同一硬化：复用其结果，不再重载
    ReuseDns(bool),
    Harden,
}

/// 纯函数：依据账本与实时状态决定一键流是否需要单独硬化 TUN 路由
fn decide_tun_step(
    ledger: &OneClickAttemptLedger,
    tun_enable: bool,
    adapter_up: bool,
    audit: &Result<Vec<String>, String>,
) -> TunStep {
    if ledger.tun_hardening_tried || !(tun_enable && adapter_up) {
        TunStep::Skip
    } else if let Some(dns_ok) = ledger.outcome("node_dns") {
        TunStep::ReuseDns(dns_ok)
    } else if tun_needs_route_hardening(tun_enable, adapter_up, audit) {
        TunStep::Harden
    } else {
        TunStep::Skip
    }
}

/// 须在 `node_dns` 处理之后调用（`items` 中 `node_tun` 排序可能更靠前）
async fn one_click_tun_hardening(cfg: &AppConfig, items: &[PreflightItem], ledger: &mut OneClickAttemptLedger) {
    if ledger.tun_hardening_tried
        || !items.iter().any(|i| i.id == "node_tun" && i.part == CheckPart::Must && i.status != CheckStatus::Ok)
    {
        return;
    }
    let live = inspect_live_tun().await;
    if !(live.tun_enable && live.adapter_up) {
        return;
    }
    if let Some(dns_ok) = ledger.outcome("node_dns") {
        obs::fix_step("one_click", "tun_route_hardening_plan", true, None, &format!("ReuseDns({dns_ok})"));
        ledger.record("node_tun", dns_ok);
        return;
    }
    let audit = audit_live_tun_bypass(&live, cfg).await;
    let step = decide_tun_step(ledger, live.tun_enable, live.adapter_up, &audit);
    obs::fix_step("one_click", "tun_route_hardening_plan", true, None, &format!("{step:?}"));
    match step {
        TunStep::Skip => {}
        TunStep::ReuseDns(ok) => ledger.record("node_tun", ok),
        TunStep::Harden => {
            let ok = harden_tun_routes(cfg).await.log_ok("one_click_node_tun_harden_failed").is_some();
            ledger.record("node_tun", ok);
        }
    }
}

/// node_tun：开启 Clash 虚拟网卡。返回 `(message, requires_manual_step)`
pub(super) async fn node_tun(item_id: &str, cfg: &AppConfig) -> Result<(String, bool), String> {
    let mut requires_manual_step = false;
    let message: String;
    // TUN-01 零重启快路径：TUN 与虚拟网卡已在线时先审计旁路风险，仅存在风险或审计失败才热重载硬化
    let live = inspect_live_tun().await;
    let already_tun_online = live.tun_enable && live.adapter_up;
    obs::fix_step(item_id, "snapshot_tun_online", already_tun_online, None, "TUN 与虚拟网卡是否已在线（决定走热重载快路径或重启）");
    if already_tun_online {
        let audit = audit_live_tun_bypass(&live, cfg).await;
        if !tun_needs_route_hardening(live.tun_enable, live.adapter_up, &audit) {
            message = "Clash 虚拟网卡 (TUN) 已在线且未检出公网旁路风险，无需重复热重载。".into();
        } else {
            match harden_tun_routes(cfg).await {
                Ok(_) => {
                    message = "已完成 Clash TUN 路由硬化（锁定 strict-route: true、清洗公网 route-exclude-address 并补齐 dns-hijack），Mihomo 已平滑热重载生效。".into();
                }
                Err(err) => {
                    requires_manual_step = true;
                    message = format!("热重载硬化 Clash TUN 路由配置失败: {err}");
                }
            }
        }
    } else {
        let svc_ready = tokio::task::spawn_blocking(ensure_clash_verge_service_ready)
            .await
            .unwrap_or_else(|_| Err("检查 Clash Verge 服务状态失败".into()));
        match svc_ready {
            Err(err_msg) => {
                obs::fix_step(item_id, "service_not_ready", false, None, &err_msg);
                let _ = bring_clash_verge_to_front(); // swallow-ok: bool 仅表示是否唤起窗口，失败不影响手动指引文案
                requires_manual_step = true;
                message = err_msg;
            }
            Ok(svc_installed_now) => {
                let prev_node = snapshot_current_claude_node().await;
                obs::swallow("fix_node_tun_write_verge_yaml_failed", sync_clash_verge_tun_yaml(true));
                let t_restart = std::time::Instant::now();
                let online = restart_clash_and_wait_online(true).await;
                obs::fix_step(item_id, "restart_clash_online", online, Some(t_restart.elapsed().as_millis() as u64), if online { "Clash 已上线" } else { "重启等待超时" });
                if online {
                    let relock_note = ensure_claude_group_locked_after_restart(prev_node.as_deref()).await;
                    let live = inspect_live_tun().await;
                    let (tun_live, adapter_live) = (live.tun_enable, live.adapter_up);
                    obs::fix_step(item_id, "post_restart_tun_state", tun_live && adapter_live, None, &format!("tun_enable={tun_live} adapter_up={adapter_live}"));
                    let harden_err = if tun_live && adapter_live { harden_after_tun_start(item_id, cfg).await.err() } else { None };
                    if let Some(err) = harden_err {
                        requires_manual_step = true;
                        message = format!("热重载硬化 Clash TUN 路由配置失败: {err}");
                    } else if tun_live && adapter_live {
                        let svc_prefix = if svc_installed_now { "已协助安装并启动 Clash TUN 系统服务、" } else { "" };
                        message = format!("{svc_prefix}已自动关闭系统代理并开启 Clash 虚拟网卡 (TUN)，首页开关/内核/网卡三端同步生效{relock_note}。");
                    } else {
                        let _ = bring_clash_verge_to_front(); // swallow-ok: bool 仅表示是否唤起窗口，失败不影响手动指引文案
                        requires_manual_step = true;
                        message = "已重启 Clash Verge，但系统未检测到在线虚拟网卡（可能未完成 Clash Verge 服务模式授权）。请在 Clash Verge「设置 → 服务模式」确认已安装运行后再开启虚拟网卡。".into();
                    }
                } else {
                    let _ = bring_clash_verge_to_front(); // swallow-ok: bool 仅表示是否唤起窗口，失败不影响手动指引文案
                    requires_manual_step = true;
                    message = "已写入 verge.yaml（关系统代理 + 开 TUN），但自动重启 Clash Verge 超时，请手动打开 Clash Verge 确认「虚拟网卡模式 (TUN)」已开启。".into();
                }
            }
        }
    }
    Ok((message, requires_manual_step))
}

/// 一键修复第一顺位：单次合并重启前置门禁，并将 `node_proxy` / `node_tun` / `node_group` 的尝试与动作结果如实记入 `ledger`
pub(super) async fn one_click_merged_restart(
    cfg: &AppConfig,
    bg_claude_procs: u32,
    current_bundle: &mut PreflightBundle,
    ledger: &mut OneClickAttemptLedger,
    proxy_failed: bool,
    tun_failed: bool,
    group_failed_init: bool,
) {
    let mut can_enable_tun = !proxy_failed && tun_failed;
    if can_enable_tun {
        let svc_ok = tokio::task::spawn_blocking(ensure_clash_verge_service_ready)
            .await
            .unwrap_or_else(|_| Err("检查 Clash Verge 服务状态失败".into()));
        if let Err(ref err_msg) = svc_ok {
            obs::fix_step("one_click", "service_not_ready", false, None, err_msg);
            can_enable_tun = false;
        }
    }
    let snap_note = format!("proxy_failed={proxy_failed} tun_failed={tun_failed} group_failed={group_failed_init} can_enable_tun={can_enable_tun}");
    obs::fix_step("one_click", "pre_snapshot", true, None, &snap_note);
    let prev_node = snapshot_current_claude_node().await;
    let verge_write_ok = can_enable_tun && sync_clash_verge_tun_yaml(true).log_ok("one_click_write_verge_yaml_failed").is_some();
    let script_write_ok = if group_failed_init {
        let ok = write_clash_override_script_with_custom(
            cfg.lock_cf_and_stripe_to_claude,
            &cfg.custom_claude_domains,
            &cfg.custom_reject_domains,
        )
        .log_ok("one_click_write_script_failed")
        .is_some();
        if let Some(dir) = clash_verge_config_dir() {
            let _ = repair_broken_active_profile_script(&dir); // swallow-ok: 返回 (Option<String>, Option<String>) 修复提示，仅信息性
        }
        ok
    } else {
        false
    };
    let online = if proxy_failed {
        if bring_clash_verge_to_front() && wait_clash_online_brief(6500).await {
            tokio::time::sleep(Duration::from_millis(700)).await;
            true
        } else {
            restart_clash_and_wait_online(false).await
        }
    } else if can_enable_tun {
        restart_clash_and_wait_online(true).await
    } else {
        true
    };

    obs::fix_step("one_click", "clash_online_after_restart", online, None, "合并重启门禁结果");
    if online && (proxy_failed || can_enable_tun) {
        let _ = ensure_claude_group_locked_after_restart(prev_node.as_deref()).await; // swallow-ok: 返回附加提示文本 String，一键汇总无需拼接
        *current_bundle = run_all_preflight_checks(cfg, bg_claude_procs).await;
    }

    if proxy_failed {
        ledger.record("node_proxy", online);
        if online && current_bundle.report.items.iter().any(|i| i.id == "node_tun" && i.status != CheckStatus::Ok) {
            let (tun_res, _) = dns_probe::run_in_fix_scope(
                "nested_fix_item",
                super::execute_fix_item_with_outcome("node_tun", cfg, bg_claude_procs),
            )
            .await;
            ledger.record("node_tun", tun_res.as_ref().is_ok_and(|(_, act_ok)| *act_ok == Some(true)));
            ledger.mark_tun_hardening_tried();
            if let Ok((res, _)) = tun_res {
                if res.success {
                    v0528_helpers::apply_fix_result_to_bundle(current_bundle, res);
                }
            }
        }
    } else if tun_failed {
        ledger.record("node_tun", can_enable_tun && verge_write_ok && online);
    }

    if group_failed_init {
        ledger.record("node_group", script_write_ok && online);
    }
}

/// 一键修复第三顺位：其余必须项有序自动修复，如实区分登记实际尝试与动作成功（未尝试/纯人工项不记录）
pub(super) async fn one_click_remaining(
    cfg: &AppConfig,
    items: &[PreflightItem],
    current_node_name: &str,
    ledger: &mut OneClickAttemptLedger,
) {
    for item in items.iter().filter(|i| i.part == CheckPart::Must && i.status != CheckStatus::Ok) {
        match item.id.as_str() {
            "node_dns" => {
                let ok = apply_fake_ip_dns_and_reload_with_mode(cfg.lock_cf_and_stripe_to_claude, true)
                    .await
                    .log_ok("one_click_node_dns_failed")
                    .is_some();
                ledger.record("node_dns", ok);
            }
            "node_geo" => {
                // 仅漂移风险提示 (Warn) 时重置当前节点漂移基准并登记；真不可用 (Fail) 绝不擅自跨洲乱切，不尝试也不登记
                if item.status == CheckStatus::Warn && !current_node_name.is_empty() {
                    crate::mihomo::reset_node_drift_history(current_node_name);
                    ledger.record("node_geo", true);
                }
            }
            "claude_tel" => {
                let ok = tokio::task::spawn_blocking(fix_claude_privacy_and_telemetry)
                    .await
                    .log_ok("one_click_claude_tel_join_failed")
                    .and_then(|r| r.log_ok("one_click_claude_tel_failed"))
                    .is_some();
                ledger.record("claude_tel", ok);
            }
            "claude_endpoint" => {
                let ok = tokio::task::spawn_blocking(|| {
                    let cli_dir = crate::config::resolve_claude_cli_dir();
                    crate::account_audit::restore_claude_official_endpoint(cli_dir.as_deref(), true)
                })
                .await
                .log_ok("one_click_claude_endpoint_join_failed")
                .and_then(|r| r.log_ok("one_click_claude_endpoint_failed"))
                .is_some();
                ledger.record("claude_endpoint", ok);
            }
            "sys_env" => {
                let active_port = resolve_active_mixed_port().await;
                let ok = tokio::task::spawn_blocking(move || fix_system_proxy_and_env(active_port))
                    .await
                    .log_ok("one_click_sys_env_join_failed")
                    .and_then(|r| r.log_ok("one_click_sys_env_failed"))
                    .is_some();
                ledger.record("sys_env", ok);
            }
            // claude_ban / claude_acct / sys_ipv6 / sys_location 等纯人工或 UAC 确认项：不自动尝试、不记入账本
            _ => {}
        }
    }
    one_click_tun_hardening(cfg, items, ledger).await;
}

#[cfg(test)]
#[path = "fix_flows_tests.rs"]
mod tests;
