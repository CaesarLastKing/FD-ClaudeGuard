//! BUG-07 端到端回归测试：验证 `maintenance` 与 `lib` 两处清理后置逻辑共享统一原语后，
//! 仅清理桌面端时 100% 幂等且绝不误删残留在 CLI 的被封组织闩锁。

use serde_json::Value;
use std::fs;
use std::path::Path;
use tempfile::tempdir;

/// 构造真实 `account-audit-cache.json`：含 `profiles["default"]`、桌面端被封 org `aaaa1111` 与 CLI 被封 org `bbbb2222`
fn seed_dual_banned_audit_cache(cache_path: &Path) {
    let payload = serde_json::json!({
        "version": 2,
        "profiles": {
            "default": {
                "profileId": "default",
                "boundWorkspaceGeo": "US",
                "boundOrgPrefix8": "aaaa1111",
                "verifyCount": 1,
                "lastVerifiedAtMs": 1_797_000_000_000i64,
                "lastSnapshot": null
            }
        },
        "orgSnapshots": {},
        "knownAccounts": {},
        "accountHistory": {},
        "latchedBannedOrgs": ["aaaa1111", "bbbb2222"],
        "latchedBannedAtMs": {
            "aaaa1111": 1_797_000_000_000i64,
            "bbbb2222": 1_797_000_005_000i64
        }
    });
    crate::config::atomic_write_text_safe(
        cache_path,
        &serde_json::to_string_pretty(&payload).unwrap(),
        "test",
    )
    .unwrap();
}

fn read_cache_json(cache_path: &Path) -> Value {
    let raw = fs::read_to_string(cache_path).unwrap();
    serde_json::from_str(&raw).unwrap()
}

#[test]
fn bug07_desktop_only_cleanup_preserves_remaining_cli_banned_org_across_both_stages() {
    let tmp = tempdir().unwrap();
    let cache_path = tmp.path().join("account-audit-cache.json");
    seed_dual_banned_audit_cache(&cache_path);

    // 阶段 1：maintenance 清理后置（仅清桌面端，CLI 仍残留 bbbb2222）
    super::post_cleanup_invalidate_audit_cache(&cache_path, true, false, Some("bbbb2222"));
    let after_stage1 = read_cache_json(&cache_path);
    assert!(after_stage1["profiles"].get("default").is_none());
    assert_eq!(after_stage1["latchedBannedOrgs"], serde_json::json!(["bbbb2222"]));
    assert!(after_stage1["latchedBannedAtMs"].get("aaaa1111").is_none());
    assert!(after_stage1["latchedBannedAtMs"].get("bbbb2222").is_some());

    // 阶段 2：lib 命令后置再次调用（必须 100% 幂等，继续精确保留 bbbb2222 且移除 aaaa1111）
    crate::post_command_cleanup_invalidate_audit_cache(&cache_path, true, false, Some("bbbb2222"));
    let after_stage2 = read_cache_json(&cache_path);
    assert!(after_stage2["profiles"].get("default").is_none());
    assert_eq!(after_stage2["latchedBannedOrgs"], serde_json::json!(["bbbb2222"]));
    assert!(after_stage2["latchedBannedAtMs"].get("aaaa1111").is_none());
    assert!(after_stage2["latchedBannedAtMs"].get("bbbb2222").is_some());
    assert!(crate::account_audit::has_cached_ban_evidence_for_orgs(
        &cache_path,
        &["bbbb2222".to_string()]
    ));
    assert!(!crate::account_audit::has_cached_ban_evidence_for_orgs(
        &cache_path,
        &["aaaa1111".to_string()]
    ));
}

#[test]
fn bug07_full_cleanup_clears_both_desktop_and_cli_banned_orgs() {
    let tmp = tempdir().unwrap();
    let cache_path = tmp.path().join("account-audit-cache.json");
    seed_dual_banned_audit_cache(&cache_path);

    super::post_cleanup_invalidate_audit_cache(&cache_path, true, true, None);
    crate::post_command_cleanup_invalidate_audit_cache(&cache_path, true, true, None);

    let after = read_cache_json(&cache_path);
    assert!(after["profiles"].get("default").is_none());
    assert_eq!(after["latchedBannedOrgs"], serde_json::json!([]));
    assert_eq!(after["latchedBannedAtMs"], serde_json::json!({}));
    assert!(!crate::account_audit::has_cached_ban_evidence_for_orgs(
        &cache_path,
        &["aaaa1111".to_string(), "bbbb2222".to_string()]
    ));
}

#[test]
fn bug07_cli_only_cleanup_preserves_all_latched_banned_orgs() {
    let tmp = tempdir().unwrap();
    let cache_path = tmp.path().join("account-audit-cache.json");
    seed_dual_banned_audit_cache(&cache_path);

    super::post_cleanup_invalidate_audit_cache(&cache_path, false, true, None);
    crate::post_command_cleanup_invalidate_audit_cache(&cache_path, false, true, None);

    let after = read_cache_json(&cache_path);
    assert!(after["profiles"].get("default").is_none());
    assert_eq!(
        after["latchedBannedOrgs"],
        serde_json::json!(["aaaa1111", "bbbb2222"])
    );
    assert!(after["latchedBannedAtMs"].get("aaaa1111").is_some());
    assert!(after["latchedBannedAtMs"].get("bbbb2222").is_some());
    assert!(crate::account_audit::has_cached_ban_evidence_for_orgs(
        &cache_path,
        &["aaaa1111".to_string()]
    ));
    assert!(crate::account_audit::has_cached_ban_evidence_for_orgs(
        &cache_path,
        &["bbbb2222".to_string()]
    ));
}
