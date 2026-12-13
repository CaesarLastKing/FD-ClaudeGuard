#[cfg(test)]
mod inner {
use super::super::*;
use tempfile::tempdir;

#[test]
fn default_config_matches_security_baseline() {
    let cfg = AppConfig::default();
    assert_eq!(cfg.theme, "dark");
    assert!(cfg.show_hud);
    assert!(cfg.notify_enabled);
    assert!(cfg.boot_start);
    assert!(cfg.boot_hud_only);
    assert!(cfg.wake_preblock_guard);
    assert!(cfg.anti_naked_guard);
    assert!(cfg.auto_kill_switch);
    assert!(cfg.anti_upload_flush);
    assert!(cfg.safe_exit_prompt);
    assert!(!cfg.calm_24h);
    assert!(cfg.hud_pinned);
    assert!(!cfg.hud_folded);
    assert!(!cfg.hud_edge_docked);
    assert_eq!(cfg.hud_dock_side, "right");
    assert!(cfg.hud_position.is_none());
}

#[test]
fn config_roundtrip_and_hud_position_persistence() {
    let dir = tempdir().unwrap();
    let path = dir.path().join(".fd-claude-guard").join("config.json");

    assert_eq!(load_config(&path), AppConfig::default());

    let mut cfg = AppConfig::default();
    cfg.apply_patch(AppConfigPatch {
        theme: Some("light".into()),
        show_hud: Some(false),
        notify_enabled: Some(false),
        wake_preblock_guard: Some(false),
        calm_24h: Some(true),
        hud_edge_docked: Some(true),
        hud_dock_side: Some("left".into()),
        hud_position: Some(WindowPos { x: 1480, y: 64 }),
        bound_primary_org_id: Some("078cfdb1".into()),
        ..Default::default()
    });
    save_config(&path, &cfg).unwrap();

    let reloaded = load_config(&path);
    assert_eq!(reloaded, cfg);
    assert!(!reloaded.show_hud);
    assert!(!reloaded.notify_enabled);
    // 6 项核心防线锁死为常驻开启，补丁传入 false 也必须保持 true
    assert!(reloaded.wake_preblock_guard);
    assert!(reloaded.anti_naked_guard);
    assert!(reloaded.auto_kill_switch);
    assert!(reloaded.anti_upload_flush);
    assert!(reloaded.safe_exit_prompt);
    assert!(reloaded.lock_cf_and_stripe_to_claude);
    assert!(reloaded.hud_edge_docked);
    assert_eq!(reloaded.hud_dock_side, "left");
    assert_eq!(reloaded.hud_position, Some(WindowPos { x: 1480, y: 64 }));
    assert_eq!(reloaded.bound_primary_org_id.as_deref(), Some("078cfdb1"));
}

#[test]
fn disabling_boot_start_cascades_to_boot_hud_only() {
    let mut cfg = AppConfig::default();
    cfg.apply_patch(AppConfigPatch {
        boot_start: Some(false),
        ..Default::default()
    });
    assert!(!cfg.boot_start);
    assert!(!cfg.boot_hud_only);

    cfg.apply_patch(AppConfigPatch {
        boot_hud_only: Some(true),
        ..Default::default()
    });
    assert!(!cfg.boot_hud_only);
}

#[test]
fn autostart_hud_only_detection() {
    let cfg = AppConfig::default();
    assert!(should_start_hud_only(
        &["fd-claude-guard.exe".into(), "--autostart".into()],
        &cfg
    ));
    assert!(!should_start_hud_only(&["fd-claude-guard.exe".into()], &cfg));

    let cfg_show_main = AppConfig {
        boot_hud_only: false,
        ..Default::default()
    };
    assert!(!should_start_hud_only(
        &["fd-claude-guard.exe".into(), "--autostart".into()],
        &cfg_show_main
    ));
}

#[test]
fn v041_config_migration_resets_legacy_once_and_respects_migrated_user_choice() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("config.json");

    // 1. 旧版配置无 configSchemaVersion，且悬浮窗/提醒/自启被关闭 -> 迁移后自动默认开启
    fs::write(
        &path,
        r#"{"theme":"light","showHud":false,"notifyEnabled":false,"bootStart":false,"bootHudOnly":false}"#,
    )
    .unwrap();
    let mut legacy = load_config(&path);
    assert_eq!(legacy.config_schema_version, 0);
    assert!(migrate_config_if_needed(&mut legacy));
    assert_eq!(legacy.config_schema_version, CURRENT_CONFIG_SCHEMA_VERSION);
    assert!(legacy.show_hud);
    assert!(legacy.notify_enabled);
    assert!(legacy.boot_start);
    assert!(legacy.boot_hud_only);
    assert_eq!(legacy.theme, "light");

    // 2. 已迁移至最新 schema 后用户手动关闭悬浮窗/提醒或手动关闭遥测 -> 再次启动绝不覆盖用户新选择
    legacy.show_hud = false;
    legacy.notify_enabled = false;
    legacy.telemetry_tool_diag_enabled = false;
    legacy.telemetry_claude_summary_enabled = false;
    save_config(&path, &legacy).unwrap();
    let mut reloaded = load_config(&path);
    assert!(!migrate_config_if_needed(&mut reloaded));
    assert!(!reloaded.show_hud);
    assert!(!reloaded.notify_enabled);
    assert!(!reloaded.telemetry_tool_diag_enabled);
    assert!(!reloaded.telemetry_claude_summary_enabled);

    // 3. v2 配置（曾被 v0.4.25/26 误迁为 telemetry=false 且用户关闭了悬浮窗）升至 v3：仅恢复遥测默认开启，绝不覆写用户已关闭的悬浮窗
    let p_v2 = dir.path().join("config-v2.json");
    fs::write(
        &p_v2,
        r#"{"configSchemaVersion":2,"showHud":false,"telemetryToolDiagEnabled":false,"telemetryClaudeSummaryEnabled":false}"#,
    )
    .unwrap();
    let mut cfg_v2 = load_config(&p_v2);
    assert!(migrate_config_if_needed(&mut cfg_v2));
    assert_eq!(cfg_v2.config_schema_version, CURRENT_CONFIG_SCHEMA_VERSION);
    assert!(!cfg_v2.show_hud, "v2->v3 迁移不得覆盖用户原有悬浮窗偏好");
    assert!(cfg_v2.telemetry_tool_diag_enabled);
    assert!(cfg_v2.telemetry_claude_summary_enabled);

    // 4. P2-8：v1 时代就主动手动关闭过遥测的老用户升至 v3，必须保留其关闭选择（绝不强行翻开）
    let p_v1 = dir.path().join("config-v1.json");
    fs::write(
        &p_v1,
        r#"{"configSchemaVersion":1,"telemetryToolDiagEnabled":false,"telemetryClaudeSummaryEnabled":false}"#,
    )
    .unwrap();
    let mut cfg_v1 = load_config(&p_v1);
    assert!(migrate_config_if_needed(&mut cfg_v1));
    assert_eq!(cfg_v1.config_schema_version, CURRENT_CONFIG_SCHEMA_VERSION);
    assert!(!cfg_v1.telemetry_tool_diag_enabled, "v1 老用户主动关闭的遥测开关必须保留");
    assert!(!cfg_v1.telemetry_claude_summary_enabled, "v1 老用户主动关闭的遥测开关必须保留");
}

#[test]
fn serde_empty_object_matches_default_config_and_keeps_telemetry_on() {
    let from_empty: AppConfig = serde_json::from_str("{}").expect("empty json");
    // 旧版配置缺失 configSchemaVersion 时按 0 反序列化以触发一次性迁移，其余全部字段必须严格对齐 Default
    let expected = AppConfig {
        config_schema_version: 0,
        ..Default::default()
    };
    assert_eq!(from_empty, expected);
    assert!(from_empty.telemetry_tool_diag_enabled);
    assert!(from_empty.telemetry_claude_summary_enabled);
    assert!(from_empty.lock_cf_and_stripe_to_claude);
}

#[test]
fn redteam_claude_config_dir_and_official_endpoint_url_guards() {
    // 1. 路径穿越、相对路径、设备前缀、双反斜杠与系统目录必须全部拒收
    for bad in [
        r"relative\claude",
        r"C:\Users\alice\..\..\Windows\System32",
        r"C:\.\Program Files\Claude",
        r"\\.\C:\Windows\System32",
        r"\\server\share\claude",
        r"C:\\Windows\\System32",
        r"C:\",
        r"C:\Windows\Temp\claude",
        r"C:\Program Files\Claude",
        r"C:\ProgramData\Claude",
    ] {
        assert!(
            !is_safe_claude_config_dir(Path::new(bad)),
            "危险 CLAUDE_CONFIG_DIR 必须被拒绝: {bad}"
        );
    }
    let dir = tempdir().unwrap();
    let safe_sub = dir.path().join("claude-work");
    assert!(is_safe_claude_config_dir(&safe_sub), "合法用户子目录必须放行");

    // 2. 官方 API 端点防反代唯一真源：拦截 userinfo '@'、明文 http、非 443 端口、非官方域
    assert!(!is_non_official_anthropic_url(""));
    assert!(!is_non_official_anthropic_url("https://api.anthropic.com"));
    assert!(!is_non_official_anthropic_url("https://api.anthropic.com:443/v1"));
    assert!(!is_non_official_anthropic_url("https://claude.ai/api"));
    assert!(!is_non_official_anthropic_url("https://api.claude.ai?foo=1"));
    for bad_url in [
        "https://api.anthropic.com:token@evil-relay.cc/v1",
        "https://api.anthropic.com@evil.cc/v1",
        "http://api.anthropic.com/v1",
        "https://api.anthropic.com:8443/v1",
        "https://api.anthropic.com.evil.cc/v1",
        "https://relay.example.com/v1",
    ] {
        assert!(
            is_non_official_anthropic_url(bad_url),
            "非官方/伪装端点必须被判定为第三方反代: {bad_url}"
        );
    }
}
}
