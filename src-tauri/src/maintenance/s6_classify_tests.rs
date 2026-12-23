use super::*;
use std::fs::File;
use tempfile::tempdir;

#[test]
fn oversize_session_jsonl_never_breaks_zip_restore_and_cli_project_empty_dirs_are_pruned() {
    let dir = tempdir().unwrap();
    let backups = dir.path().join("backups");
    let cfg_base = dir.path().join("Roaming");
    let local_base = dir.path().join("Local");
    let home_base = dir.path().join("Home");

    let roaming_claude = cfg_base.join("Claude");
    fs::create_dir_all(roaming_claude.join("Network")).unwrap();
    crate::config::atomic_write_text_safe(&roaming_claude.join("Network").join("Cookies"), "healthy-auth-cookie", "test").unwrap();

    let dot_claude = home_base.join(".claude");
    let proj_dir = dot_claude.join("projects").join("C--Users-demo-secret-project");
    let normal_proj_dir = dot_claude.join("projects").join("C--Users-demo-normal-project");
    fs::create_dir_all(&proj_dir).unwrap();
    fs::create_dir_all(&normal_proj_dir).unwrap();
    crate::config::atomic_write_text_safe(&dot_claude.join(".credentials.json"), r#"{"claudeAiOauth":{"accessToken":"tok"}}"#, "test").unwrap();
    crate::config::atomic_write_text_safe(&proj_dir.join("normal-session.jsonl"), r#"{"type":"user"}"#, "test").unwrap();
    crate::config::atomic_write_text_safe(&normal_proj_dir.join("small-session.jsonl"), r#"{"type":"user"}"#, "test").unwrap();
    let huge_jsonl = proj_dir.join("huge-600mb-session.jsonl");
    {
        let f = File::create(&huge_jsonl).unwrap();
        f.set_len(MAX_ZIP_SINGLE_FILE_BYTES + 1024 * 1024).unwrap();
    }

    let roots =
        discover_claude_data_roots_from(Some(&cfg_base), Some(&local_base), Some(&home_base));
    let snap = backup_and_clean_with_roots_selected(&backups, &roots, None).unwrap();

    // F3 裁决：超出 ZIP 预算未备份的非鉴权文件默认保留不删，并在结果消息里告知数量与原因；预算内文件与变空的子项目目录壳仍正常清理
    assert!(huge_jsonl.exists(), "未备份的超大会话流水按 F3 裁决必须默认保留不删");
    assert!(!proj_dir.join("normal-session.jsonl").exists(), "同目录下已备份的小会话文件必须正常清理");
    assert_eq!(snap.skipped_budget_files, Some(1));
    assert!(
        snap.notice.as_deref().is_some_and(|n| n.contains('1') && n.contains("ZIP")),
        "结果消息应包含未备份保留数量与原因，实得: {:?}",
        snap.notice
    );
    assert!(
        !normal_proj_dir.exists(),
        "~/.claude/projects 下已清空的项目路径空子目录壳必须被 prune_empty_subdirs 清除"
    );

    let zip_path = Path::new(&snap.full_path);
    let (cnt, _) = verify_zip_integrity(zip_path).expect("生成的备份包必须通过完整性与预算校验");
    assert!(cnt >= 3);
    let restored_cnt = atomic_extract_and_swap_with_roots(zip_path, &roots, Some(&local_base))
        .expect("含超大会话跳过的健康备份必须可 100% 正常还原核心凭证");
    assert!(restored_cnt >= 2);
    assert_eq!(
        fs::read_to_string(roaming_claude.join("Network").join("Cookies")).unwrap(),
        "healthy-auth-cookie"
    );
}

#[test]
fn fix06_s6_site_storage_and_hsts_files_are_classified_as_clean_cat_auth_not_cache() {
    // service worker / blob_storage / webstorage 不得再被归为跳过备份的可再生渲染缓存，必须归入 CLEAN_CAT_AUTH 备份并清除
    for dir_name in ["service worker", "blob_storage", "webstorage"] {
        assert!(
            !is_regenerable_cache_dir(dir_name),
            "`{dir_name}` 不得被视作纯渲染缓存而漏掉账号站点状态隔离"
        );
    }
    for rel_path in [
        "Service Worker/CacheStorage/entry_1",
        "blob_storage/uuid-1/blob",
        "WebStorage/QuotaManager",
        "Network/TransportSecurity",
        "Network/Network Persistent State",
        "TransportSecurity",
        "Network Persistent State",
    ] {
        let disp = classify_claude_file(rel_path, 2048, false, false, true);
        assert_eq!(
            disp,
            FileDisposition::Category(CLEAN_CAT_AUTH, true),
            "`{rel_path}` 必须归入 CLEAN_CAT_AUTH（默认清理并写入备份 ZIP）以斩断 HSTS/Alt-Svc/SW 跨号指纹连坐"
        );
    }

    // 纯着色器/GPU 缓存仍保持 CLEAN_CAT_CACHE（不进备份包）
    assert_eq!(
        classify_claude_file("GPUCache/data_0", 4096, false, false, true),
        FileDisposition::Category(CLEAN_CAT_CACHE, false)
    );
}
