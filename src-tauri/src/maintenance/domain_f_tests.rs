use super::cowork_guard::CoworkRestoreGuard;
use super::restore_ops::{restore_backup_file_in, ZipArchiveBudget};
use super::*;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, SystemTime};
use tempfile::tempdir;

fn write_fixture(path: &Path, data: impl AsRef<[u8]>) {
    let mut f = File::create(path).unwrap();
    f.write_all(data.as_ref()).unwrap();
}

/// 辅助函数：在指定备份目录写入一份合法的测试 ZIP 快照，并设置指定的修改时间（用于精确排序）
fn write_valid_backup_zip(
    bdir: &Path,
    file_name: &str,
    roaming_payload: &[u8],
    modified_at: SystemTime,
) -> PathBuf {
    let path = bdir.join(file_name);
    {
        let file = File::create(&path).unwrap();
        let mut zw = ZipWriter::new(file);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        zw.start_file("roaming/Network/Cookies", opts).unwrap();
        zw.write_all(roaming_payload).unwrap();
        zw.start_file("backup-manifest.json", opts).unwrap();
        zw.write_all(br#"{"contaminated":false,"kind":"manual"}"#)
            .unwrap();
        zw.finish().unwrap();
    }
    let f = fs::OpenOptions::new().write(true).open(&path).unwrap();
    f.set_modified(modified_at).unwrap();
    path
}

#[test]
fn f1_restore_oldest_backup_when_at_retention_limit_succeeds_and_preserves_both() {
    let dir = tempdir().unwrap();
    let bdir = dir.path().join("backups");
    let roaming = dir.path().join("roaming");
    fs::create_dir_all(&bdir).unwrap();
    fs::create_dir_all(roaming.join("Network")).unwrap();
    write_fixture(&roaming.join("Network").join("Cookies"), b"current-state");

    // 预置满 10 份备份，其中 index=0 为最旧的一份
    let base_time = SystemTime::now() - Duration::from_secs(3600);
    let oldest_name = "claude-backup-manual-20260101-000000-000.zip";
    let oldest_path = write_valid_backup_zip(&bdir, oldest_name, b"oldest-cookie-data", base_time);
    for i in 1..MAX_BACKUP_RETENTION {
        let name = format!("claude-backup-manual-20260101-0000{i:02}-000.zip");
        write_valid_backup_zip(
            &bdir,
            &name,
            format!("cookie-{i}").as_bytes(),
            base_time + Duration::from_secs((i as u64) * 60),
        );
    }
    assert_eq!(list_backups_in(&bdir).len(), MAX_BACKUP_RETENTION);

    let roots = ClaudeDataRoots {
        classic_roaming: Some(roaming.clone()),
        ..Default::default()
    };

    // 还原最旧的第 10 份：修复前 pre-restore 触发 prune 会把 oldest_name 删掉导致还原失败且数据永久丢失
    let msg = restore_backup_file_in(&bdir, oldest_name, &roots, None)
        .expect("满 10 份备份时还原最旧一份必须成功，绝不可在建安全点时误删所选备份");
    assert!(msg.contains(oldest_name), "返回文案应包含所选备份名: {msg}");
    assert_eq!(
        fs::read(roaming.join("Network").join("Cookies")).unwrap(),
        b"oldest-cookie-data",
        "目标目录应准确还原为最旧备份内容"
    );
    assert!(
        oldest_path.exists(),
        "还原成功后所选最旧备份文件必须仍然保留在备份目录中"
    );
    let backups_after = list_backups_in(&bdir);
    assert!(
        backups_after.iter().any(|b| b.kind == "pre-restore"),
        "必须成功保留新建的 pre-restore 安全点"
    );
}

#[test]
fn f1_restore_failure_preserves_selected_oldest_backup_and_pre_restore_safety_point() {
    let dir = tempdir().unwrap();
    let bdir = dir.path().join("backups");
    let roaming = dir.path().join("roaming");
    fs::create_dir_all(&bdir).unwrap();
    fs::create_dir_all(&roaming).unwrap();
    // 制造还原写入阶段必然失败的条件：ZIP 含 roaming/Network/Cookies，但目标处 Network 是一个普通文件而非目录
    write_fixture(&roaming.join("Network"), b"blocking-file-not-a-dir");

    let base_time = SystemTime::now() - Duration::from_secs(3600);
    let oldest_name = "claude-backup-manual-20260102-000000-000.zip";
    let oldest_path = write_valid_backup_zip(&bdir, oldest_name, b"oldest-cookie-data", base_time);
    for i in 1..MAX_BACKUP_RETENTION {
        let name = format!("claude-backup-manual-20260102-0000{i:02}-000.zip");
        write_valid_backup_zip(
            &bdir,
            &name,
            format!("cookie-{i}").as_bytes(),
            base_time + Duration::from_secs((i as u64) * 60),
        );
    }

    let roots = ClaudeDataRoots {
        classic_roaming: Some(roaming.clone()),
        ..Default::default()
    };

    let err = restore_backup_file_in(&bdir, oldest_name, &roots, None)
        .expect_err("目标路径阻塞时还原应返回错误");
    assert!(
        !err.contains("找不到备份文件"),
        "失败原因应来自写入阻塞而非备份被淘汰删除: {err}"
    );
    assert!(
        oldest_path.exists(),
        "还原失败后所选最旧备份文件必须仍在磁盘上"
    );
    let backups_after = list_backups_in(&bdir);
    assert!(
        backups_after.iter().any(|b| b.kind == "pre-restore"),
        "还原失败后新建的 pre-restore 安全点也必须保留在磁盘上"
    );
}

#[test]
fn f2_cowork_raii_guard_restores_on_ok_and_err_but_skips_when_not_stopped_or_killswitch_active() {
    // 1. 本次确实停服 + 清理成功 + 无熔断 → 自动恢复拉起
    let start_count = AtomicUsize::new(0);
    {
        let g = CoworkRestoreGuard::acquire_with(
            || true,
            || false,
            || {
                start_count.fetch_add(1, Ordering::SeqCst);
                true
            },
        );
        assert!(g.stopped_by_cleanup());
    }
    assert_eq!(start_count.load(Ordering::SeqCst), 1);

    // 2. 本次确实停服 + 清理中途失败早退（Err） + 无熔断 → Drop 时仍必须恢复拉起
    let err_restored = AtomicBool::new(false);
    let res: Result<(), &str> = {
        let _g = CoworkRestoreGuard::acquire_with(
            || true,
            || false,
            || {
                err_restored.store(true, Ordering::SeqCst);
                true
            },
        );
        Err("simulated cleanup failure")
    };
    assert!(res.is_err());
    assert!(err_restored.load(Ordering::SeqCst));

    // 3. 本次未停服（原本未运行或无权限） → 绝不误拉起
    let unexpected_start = AtomicUsize::new(0);
    {
        let g = CoworkRestoreGuard::acquire_with(
            || false,
            || false,
            || {
                unexpected_start.fetch_add(1, Ordering::SeqCst);
                true
            },
        );
        assert!(!g.stopped_by_cleanup());
    }
    assert_eq!(unexpected_start.load(Ordering::SeqCst), 0);

    // 4. 本次确实停服，但退出时熔断仍生效 → 绝不得提前拉起
    let premature_start = AtomicUsize::new(0);
    {
        let _g = CoworkRestoreGuard::acquire_with(
            || true,
            || true,
            || {
                premature_start.fetch_add(1, Ordering::SeqCst);
                true
            },
        );
    }
    assert_eq!(
        premature_start.load(Ordering::SeqCst),
        0,
        "熔断仍生效时绝不得提前拉起 CoworkVMService"
    );
}

#[test]
fn f3_budget_exceeded_non_auth_files_are_preserved_with_notice_and_auth_still_enforced() {
    let dir = tempdir().unwrap();
    let bdir = dir.path().join("backups");
    let roaming = dir.path().join("roaming");
    fs::create_dir_all(roaming.join("Network")).unwrap();
    fs::create_dir_all(roaming.join("logs")).unwrap();

    let cookies = roaming.join("Network").join("Cookies");
    let small_log = roaming.join("logs").join("small.log");
    let oversized_log = roaming.join("logs").join("huge-session.log");

    write_fixture(&cookies, b"small-auth-cookie");
    write_fixture(&small_log, b"small-log-entry");
    write_fixture(&oversized_log, vec![b'X'; 4096]);

    let roots = ClaudeDataRoots {
        classic_roaming: Some(roaming.clone()),
        ..Default::default()
    };
    let small_budget = ZipArchiveBudget {
        max_entries: 100,
        max_single_file_bytes: 1024,
        max_total_uncompressed_bytes: 16 * 1024,
    };

    // 1. 非鉴权大文件超预算：不得在未备份情况下删除，必须保留且在结果消息里告知数量与原因，且不误报清理失败
    let info = backup_and_clean_with_roots_selected_with_budget(
        &bdir,
        &roots,
        Some(&[CLEAN_CAT_AUTH.to_string(), CLEAN_CAT_LOGS.to_string()]),
        false,
        small_budget,
    )
    .expect("超预算的非鉴权文件保留不应导致清理误报失败");

    assert!(!cookies.exists(), "预算内的鉴权文件应已备份并清理");
    assert!(!small_log.exists(), "预算内的普通日志文件应已备份并清理");
    assert!(
        oversized_log.exists(),
        "超出 ZIP 预算且未备份的非鉴权文件必须默认保留不得静默删除"
    );
    assert_eq!(info.skipped_budget_files, Some(1));
    let notice = info
        .notice
        .as_deref()
        .expect("存在未备份保留文件时结果消息必须告知数量与原因");
    assert!(notice.contains('1'), "提示消息须含保留数量: {notice}");
    assert!(
        notice.contains("ZIP") && notice.contains("上限"),
        "提示消息须说明原因: {notice}"
    );

    // 2. 鉴权类文件超预算：既有强制拦截逻辑不变（必须返回 Err 且绝不删除鉴权文件）
    let auth_dir = tempdir().unwrap();
    let auth_bdir = auth_dir.path().join("backups");
    let auth_roaming = auth_dir.path().join("roaming");
    fs::create_dir_all(auth_roaming.join("Network")).unwrap();
    let huge_cookie = auth_roaming.join("Network").join("Cookies");
    write_fixture(&huge_cookie, vec![b'A'; 4096]);
    let auth_roots = ClaudeDataRoots {
        classic_roaming: Some(auth_roaming),
        ..Default::default()
    };
    let auth_err = backup_and_clean_with_roots_selected_with_budget(
        &auth_bdir,
        &auth_roots,
        Some(&[CLEAN_CAT_AUTH.to_string()]),
        false,
        small_budget,
    )
    .expect_err("鉴权文件未能归档时必须维持既有强制报错逻辑");
    assert!(huge_cookie.exists(), "未归档的鉴权文件不得被删除");
    assert!(
        auth_err.contains("鉴权"),
        "错误信息应明确指出鉴权文件未能清理: {auth_err}"
    );
}

#[test]
fn f8_nsis_preuninstall_checks_setup_version_diff_instead_of_blind_process_name_skip() {
    let hooks_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("nsis")
        .join("hooks.nsh");
    let raw = fs::read_to_string(&hooks_path).expect("读取 src-tauri/nsis/hooks.nsh 失败");
    let pre_uninst = raw
        .split("!macro NSIS_HOOK_PREUNINSTALL")
        .nth(1)
        .and_then(|s| s.split("!macroend").next())
        .expect("hooks.nsh 缺少 NSIS_HOOK_PREUNINSTALL");

    assert!(
        pre_uninst.contains("${VERSION}")
            && pre_uninst.contains("ProductVersion")
            && pre_uninst.contains("-ne"),
        "NSIS_HOOK_PREUNINSTALL 必须比对祖先安装器版本与当前 ${{VERSION}}，防止同版本维护页卸载被误判为升级而跳过清理"
    );
}
