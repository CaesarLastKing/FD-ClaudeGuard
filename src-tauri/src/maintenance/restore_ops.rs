//! F1 & F3：备份淘汰保护、可测试原子还原内核与 ZIP 预算保留策略

use super::{
    atomic_extract_and_swap_with_roots, backups_dir, check_free_disk_space,
    create_snapshot_zip_for_categories_inner, is_backup_zip_contaminated, list_backups_in,
    prune_empty_subdirs, validate_safe_backup_zip_name, verify_zip_integrity, BackupInfo,
    ClaudeDataRoots, FileDisposition, ScannedEntry, CLEAN_CAT_AUTH, CLEAN_CAT_CLI_AUTH,
    CLEAN_CAT_LOGS, FD_ERR_BACKUP_TX, MAX_ZIP_ENTRIES, MAX_ZIP_SINGLE_FILE_BYTES,
    MAX_ZIP_TOTAL_UNCOMPRESSED_BYTES, ZIP_BUDGET_SAFETY_HEADROOM_BYTES,
};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

/// ZIP 打包安全硬预算配置（允许单测注入小阈值以毫秒级验证超预算保留策略）
#[derive(Debug, Clone, Copy)]
pub(super) struct ZipArchiveBudget {
    pub max_entries: usize,
    pub max_single_file_bytes: u64,
    pub max_total_uncompressed_bytes: u64,
}

impl Default for ZipArchiveBudget {
    fn default() -> Self {
        Self {
            max_entries: MAX_ZIP_ENTRIES,
            max_single_file_bytes: MAX_ZIP_SINGLE_FILE_BYTES,
            max_total_uncompressed_bytes: MAX_ZIP_TOTAL_UNCOMPRESSED_BYTES
                .saturating_sub(ZIP_BUDGET_SAFETY_HEADROOM_BYTES),
        }
    }
}

/// 单文件超出 ZIP 预算的具体原因
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum ZipBudgetExceededReason {
    SingleFileTooLarge,
    EntryCountLimit,
    TotalSizeLimit,
}

impl ZipBudgetExceededReason {
    pub(super) fn label(self) -> &'static str {
        match self {
            Self::SingleFileTooLarge => "单文件超过 ZIP 安全上限",
            Self::EntryCountLimit => "ZIP 条目数达到安全上限",
            Self::TotalSizeLimit => "ZIP 累计未压缩体积达到安全上限",
        }
    }
}

/// 评估当前文件是否超出 ZIP 安全预算
pub(super) fn check_zip_budget_exceeded(
    budget: ZipArchiveBudget,
    actual_len: u64,
    total_files: usize,
    archived_uncompressed_bytes: u64,
) -> Option<ZipBudgetExceededReason> {
    if actual_len > budget.max_single_file_bytes {
        Some(ZipBudgetExceededReason::SingleFileTooLarge)
    } else if total_files.saturating_add(2) >= budget.max_entries {
        Some(ZipBudgetExceededReason::EntryCountLimit)
    } else if archived_uncompressed_bytes.saturating_add(actual_len)
        > budget.max_total_uncompressed_bytes
    {
        Some(ZipBudgetExceededReason::TotalSizeLimit)
    } else {
        None
    }
}

/// 快照打包输出（附带超预算未备份条目统计，供下游保留不删与提示用户）
pub(super) struct SnapshotArchiveOutcome {
    pub info: BackupInfo,
    pub archived_paths: std::collections::HashSet<PathBuf>,
    pub skipped_budget_non_auth_paths: std::collections::HashSet<PathBuf>,
    pub skipped_budget_reasons: BTreeSet<ZipBudgetExceededReason>,
}

/// 生成 F3 未备份非鉴权文件保留提示文案
pub(super) fn build_budget_preserved_notice(
    preserved_count: usize,
    reasons: &BTreeSet<ZipBudgetExceededReason>,
) -> Option<String> {
    if preserved_count == 0 {
        return None;
    }
    let reason_text = if reasons.is_empty() {
        "超出 ZIP 安全预算".to_string()
    } else {
        reasons
            .iter()
            .map(|r| r.label())
            .collect::<Vec<_>>()
            .join(" / ")
    };
    Some(format!(
        "已保留 {preserved_count} 个未备份的非鉴权文件（原因：{reason_text}），默认未执行删除；如需清理请手动处理或使用无痕清理。"
    ))
}

/// F1：淘汰超出保留上限的旧备份，但严格排除正在还原的源文件与受保护快照（Windows 忽略大小写匹配）
pub(super) fn prune_old_backups_excluding(dir: &Path, keep: usize, protected_names: &[&str]) {
    let list = list_backups_in(dir);
    if list.len() <= keep {
        return;
    }
    for old in list.iter().skip(keep) {
        let is_protected = protected_names
            .iter()
            .any(|name| !name.is_empty() && old.file_name.eq_ignore_ascii_case(name));
        if is_protected {
            crate::logger::log_event(
                "INFO",
                "maintenance",
                "prune_skip_protected_backup",
                None,
                format!("淘汰旧备份时保留受保护快照: {}", old.file_name),
                None,
            );
            continue;
        }
        crate::cmd_obs::swallow_io(
            "maintenance",
            "prune_old_backups_excluding",
            "remove_file",
            fs::remove_file(&old.full_path),
        );
    }
}

/// F1：可指定目录与目标根的原子事务还原核心（不含全局进程检查，供生产入口与临时目录回归测试共用）
pub(super) fn restore_backup_file_in(
    bdir: &Path,
    file_name: &str,
    roots: &ClaudeDataRoots,
    data_local_dir_for_msix: Option<&Path>,
) -> Result<String, String> {
    validate_safe_backup_zip_name(file_name)?;

    let zip_path = bdir.join(file_name);
    crate::config::ensure_no_reparse_point_in_path(&zip_path, "原子还原备份安全校验")?;
    if !zip_path.exists() {
        return Err(crate::cmd_obs::errm(
            "maintenance",
            "restore_backup_file_in",
            format!("[{FD_ERR_BACKUP_TX}] 找不到备份文件: {file_name}"),
        ));
    }
    if is_backup_zip_contaminated(&zip_path) {
        return Err(format!(
            "[{FD_ERR_BACKUP_TX}] 已拦截高危还原：备份快照 {file_name} 创建于封号污染环境（contaminated），直接一键还原会将已封禁账号的 Cookie 与设备指纹写回本机导致新号连坐！如确需提取其中个别个人文件，请在备份文件夹手动解压。"
        ));
    }

    let (_, uncompressed_bytes) = verify_zip_integrity(&zip_path)?;
    check_free_disk_space(
        bdir,
        uncompressed_bytes
            .saturating_mul(2)
            .saturating_add(16 * 1024 * 1024),
    )?;

    // 还原前强制先创建「还原前安全点 (pre-restore)」，淘汰旧备份时必须排除正在还原的 file_name
    let outcome = create_snapshot_zip_for_categories_inner(
        bdir,
        "pre-restore",
        roots,
        None,
        &[file_name],
        ZipArchiveBudget::default(),
    )?;
    let safety_point = outcome.info;

    let restored = atomic_extract_and_swap_with_roots(&zip_path, roots, data_local_dir_for_msix)?;

    Ok(format!(
        "已自动建立还原前安全点 {}，并原子还原 {restored} 个文件自 {file_name}。",
        safety_point.file_name
    ))
}

/// RAII 临时文件守卫：未 commit 前提前返回/错误时自动删除残留 `.tmp`
pub(super) struct TempFileGuard(Option<PathBuf>);
impl TempFileGuard {
    pub(super) fn new(path: PathBuf) -> Self {
        Self(Some(path))
    }
    pub(super) fn disarm(&mut self) {
        self.0 = None;
    }
}
impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            crate::cmd_obs::swallow_io(
                "maintenance",
                "tempdir_guard_drop",
                "remove_file",
                fs::remove_file(p),
            );
        }
    }
}

/// RAII 临时目录守卫：无论解压或写回成功与否，退出作用域均安全清理 `.restore-staging-*`（绝不沿 NTFS Junction 递归删外部文件）
pub(super) struct TempDirGuard(pub(super) PathBuf);
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        if let Ok(meta) = fs::symlink_metadata(&self.0) {
            if crate::config::is_reparse_or_symlink_meta(&meta) {
                return;
            }
        }
        crate::cmd_obs::swallow(
            "maintenance",
            "tempdir_guard_drop",
            "remove_dir_contents_safe",
            crate::config::remove_dir_contents_safe(&self.0),
        );
        crate::cmd_obs::swallow_io(
            "maintenance",
            "tempdir_guard_drop",
            "remove_dir",
            fs::remove_dir(&self.0),
        );
    }
}

/// BAN-02：判定本次快照是否处于封号污染环境并返回实际快照类型标签
pub(super) fn detect_snapshot_contamination(
    bdir: &Path,
    kind: &str,
    entries: &[ScannedEntry],
    selected_categories: Option<&std::collections::HashSet<String>>,
) -> (bool, String) {
    let includes_auth_entries = selected_categories
        .map(|sel| sel.contains(CLEAN_CAT_AUTH) || sel.contains(CLEAN_CAT_CLI_AUTH))
        .unwrap_or(true);
    let log_has_ban = entries.iter().any(|e| {
        if !matches!(e.disposition, FileDisposition::Category(CLEAN_CAT_LOGS, _)) {
            return false;
        }
        let fname_low = e
            .abs_path
            .file_name()
            .map(|n| n.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        if fname_low.starts_with("mcp") {
            return false;
        }
        crate::account_audit::local_scan::read_tail_shared(&e.abs_path, 2 * 1024 * 1024)
            .map(|tail| {
                let unescaped = tail.replace("\\\"", "\"");
                unescaped
                    .lines()
                    .any(crate::account_audit::disambiguate::is_confirmed_ban_log_line)
            })
            .unwrap_or(false)
    });
    let cache_has_ban = if includes_auth_entries && bdir == backups_dir() {
        let local_ctx =
            crate::account_audit::local_scan::ProfileContext::default_local(None, None, None);
        let local_probe = crate::account_audit::local_scan::scan_local_profile(&local_ctx);
        let mut active_orgs: Vec<String> = local_probe.desktop.org_id_prefixes.clone();
        if let Some(ref o) = local_probe.claude_json.org_uuid_prefix8 {
            if !active_orgs.iter().any(|x| x.eq_ignore_ascii_case(o)) {
                active_orgs.push(o.clone());
            }
        }
        crate::account_audit::has_cached_ban_evidence_for_orgs(
            &crate::account_audit::default_audit_cache_path(),
            &active_orgs,
        )
    } else {
        false
    };
    let is_contaminated = includes_auth_entries && (log_has_ban || cache_has_ban);
    let effective_kind = if is_contaminated {
        if kind == "clean" {
            "clean-contaminated".to_string()
        } else {
            format!("{kind}-contaminated")
        }
    } else {
        kind.to_string()
    };
    (is_contaminated, effective_kind)
}

/// 清理变空的子目录（受保护目录、未勾选目录与因超预算保留的非鉴权文件所在目录因非空均不会被删除）
pub(super) fn prune_cleaned_empty_subdirs(roots: &ClaudeDataRoots) {
    for target in [
        roots.classic_roaming.as_deref(),
        roots.classic_local.as_deref(),
        roots.telemetry.as_deref(),
    ]
    .into_iter()
    .flatten()
    {
        prune_empty_subdirs(target);
    }
    for m in &roots.msix_roots {
        prune_empty_subdirs(&m.roaming);
        prune_empty_subdirs(&m.local);
    }
    for extra in &roots.msix_claude_data {
        if extra.package_dir_name != "__root_files__" {
            prune_empty_subdirs(&extra.dir);
        }
    }
    if let Some(dot_claude) = roots
        .cli_credentials
        .as_deref()
        .and_then(|p| p.parent())
        .or_else(|| roots.cli_backups_dir.as_deref().and_then(|p| p.parent()))
    {
        for cli_sub in [
            "projects",
            "todos",
            "plans",
            "shell-snapshots",
            "ide",
            "debug",
            "cache",
            "statsig",
            "session-env",
        ] {
            prune_empty_subdirs(&dot_claude.join(cli_sub));
        }
    }
}
