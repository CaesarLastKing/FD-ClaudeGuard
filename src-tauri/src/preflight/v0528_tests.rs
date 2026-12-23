//! 域 A v0.5.28 回归测试（A1 写盘侧 / A6 / A7 / A8 / A9 / A10 / A11 / A12）。

#[cfg(test)]
mod tests {
use super::super::clash_ctl::{
    is_local_port_listening, patch_verge_yaml_tun_and_sysproxy,
    verify_clash_ready_after_enable_with,
};
use super::super::v0528_helpers::{
    apply_fix_result_to_bundle, build_ipv6_disable_ps_script, build_startup_item_with_status,
    build_webrtc_hklm_apply_ps_script, clean_claude_settings_endpoints,
    clean_claude_settings_endpoints_with_baseline, evaluate_ipv6_preflight_item,
    evaluate_tun_adapter_item, guard_sys_env_baseline_before_mutate,
    inspect_claude_settings_endpoints, write_clash_override_script_in_dir, Ipv6AdapterOutcome,
    TeredoProbeState, TunBypassAuditState,
};
use super::super::{ClashServiceState, FixResult, PreflightBundle};
use crate::config::AppConfig;
use crate::startup_audit::{build_startup_audit_from_parts, FastStartupProbe};
use crate::state::CheckStatus;
use std::fs;
use std::net::TcpListener;
use std::time::Duration;

#[test]
fn a1_write_script_rejects_gbk_non_utf8_and_keeps_original_bytes_intact() {
    let dir = tempfile::tempdir().expect("tempdir");
    let profiles_dir = dir.path().join("profiles");
    fs::create_dir_all(&profiles_dir).expect("mkdir");
    let script_path = profiles_dir.join("Script.js");
    // GBK 编码的非 UTF-8 用户自定义脚本
    let gbk_bytes: Vec<u8> = vec![
        b'/', b'/', b' ', 0xD3, 0xC3, 0xBB, 0xA7, 0xD7, 0xD4, 0xB6, 0xA8, 0xD2, 0xE5, b'\n',
        b'f', b'u', b'n', b'c', b't', b'i', b'o', b'n', b' ', b'm', b'a', b'i', b'n', b'(', b'c', b')', b'{', b'r', b'e', b't', b'u', b'r', b'n', b' ', b'c', b';', b'}',
    ];
    fs::write(&script_path, &gbk_bytes).expect("write gbk");

    let err = write_clash_override_script_in_dir(dir.path(), true, &[], &[], Some(false), false)
        .expect_err("存在但非 UTF-8 的 Script.js 不得视作不存在覆盖，必须在写盘前返回 Err");
    assert!(err.contains("Script.js"), "actual={err}");
    assert_eq!(
        fs::read(&script_path).expect("read back"),
        gbk_bytes,
        "非 UTF-8 Script.js 必须保持原字节 100% 不变"
    );
}

#[test]
fn a6_ipv6_adapter_or_teredo_unknown_never_passes_and_marks_unverified() {
    // 网卡探测超时且外网 IPv6 不可达：绝不能 Fail-Open 判 Ok
    let item_adapter_unknown = evaluate_ipv6_preflight_item(
        Ipv6AdapterOutcome::Unknown("物理网卡 IPv6 探测超时(>4s)".into()),
        TeredoProbeState::Inactive,
        false,
    );
    assert_ne!(item_adapter_unknown.status, CheckStatus::Ok, "未知态不得判通过");
    assert!(
        item_adapter_unknown.summary.contains("未能核验"),
        "摘要必须说明未能核验: {}",
        item_adapter_unknown.summary
    );

    // Teredo 未知态同样不得判通过
    let item_teredo_unknown = evaluate_ipv6_preflight_item(
        Ipv6AdapterOutcome::Measured {
            enabled_adapters: Vec::new(),
            ignored_tun_adapters: Vec::new(),
            non_clash_global_v6_adapters: Vec::new(),
            reg_disabled_components: Some(0x21),
        },
        TeredoProbeState::Unknown("Teredo 检测超时(>4s)".into()),
        false,
    );
    assert_ne!(item_teredo_unknown.status, CheckStatus::Ok, "Teredo 未知态不得判通过");
    assert!(item_teredo_unknown.summary.contains("未能核验"));

    // 对照：全部实测通过才为 Ok
    let item_ok = evaluate_ipv6_preflight_item(
        Ipv6AdapterOutcome::Measured {
            enabled_adapters: Vec::new(),
            ignored_tun_adapters: Vec::new(),
            non_clash_global_v6_adapters: Vec::new(),
            reg_disabled_components: Some(0x21),
        },
        TeredoProbeState::Inactive,
        false,
    );
    assert_eq!(item_ok.status, CheckStatus::Ok);
}

#[test]
fn a7_tun_bypass_audit_failure_or_timeout_never_passes() {
    let item_failed = evaluate_tun_adapter_item(
        true,
        Some("Mihomo"),
        ClashServiceState::Running,
        TunBypassAuditState::AuditFailed("GET /configs 返回 HTTP 503".into()),
    );
    assert_ne!(item_failed.status, CheckStatus::Ok, "旁路审计非 200/失败不得判通过");
    assert!(item_failed.summary.contains("未能审计"), "actual={}", item_failed.summary);

    let item_timeout = evaluate_tun_adapter_item(
        true,
        Some("Mihomo"),
        ClashServiceState::Running,
        TunBypassAuditState::AuditFailed("查询 Mihomo /configs 超时(>2s)".into()),
    );
    assert_ne!(item_timeout.status, CheckStatus::Ok, "旁路审计超时不得判通过");

    let item_ok = evaluate_tun_adapter_item(
        true,
        Some("Mihomo"),
        ClashServiceState::Running,
        TunBypassAuditState::VerifiedClean,
    );
    assert_eq!(item_ok.status, CheckStatus::Ok);
}

#[test]
fn a8_startup_slow_timeout_preserves_fast_claude_risk_and_marks_unverified() {
    // 1) 快检已发现 Claude 自启 + 慢检超时 -> 必须保留 claude_autostart_risk=true 与告警
    let fast_hit = FastStartupProbe {
        clash_source: None,
        claude_enabled: true,
    };
    let (report_hit, inc_hit) =
        build_startup_audit_from_parts(true, &fast_hit, Err("枚举 Windows 计划任务超时(>6s)"));
    assert!(report_hit.claude_autostart_risk, "不得丢掉快检已查到的 Claude 自启");
    let item_hit = build_startup_item_with_status(&report_hit, inc_hit.as_deref());
    assert_eq!(item_hit.status, CheckStatus::Warn);
    assert!(item_hit.summary.contains("Claude 已设开机自启"));
    assert!(item_hit.summary.contains("未能核验"));

    // 2) 快检未命中 + 慢检超时 -> 不得判 Ok，必须标未能核验
    let fast_miss = FastStartupProbe {
        clash_source: Some("verge_yaml"),
        claude_enabled: false,
    };
    let (report_miss, inc_miss) =
        build_startup_audit_from_parts(true, &fast_miss, Err("枚举 Windows 计划任务超时(>6s)"));
    let item_miss = build_startup_item_with_status(&report_miss, inc_miss.as_deref());
    assert_ne!(item_miss.status, CheckStatus::Ok, "计划任务枚举超时不得显示未发现风险并通过");
    assert!(item_miss.summary.contains("未能核验"), "actual={}", item_miss.summary);
}

#[test]
fn a9_port_readiness_recheck_rejects_closed_port_and_accepts_listening_port() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral");
    let open_port = listener.local_addr().expect("local_addr").port();
    assert!(is_local_port_listening(open_port, Duration::from_millis(200)));

    // 释放端口制造未监听端口
    drop(listener);
    let closed_port = open_port;

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("rt");
    rt.block_on(async {
        let ready_when_closed = verify_clash_ready_after_enable_with(true, || async {
            is_local_port_listening(closed_port, Duration::from_millis(100))
        })
        .await;
        assert!(
            !ready_when_closed,
            "管道在线但本地代理端口未监听时必须返回 false，严禁假报端口已就绪"
        );

        let live = TcpListener::bind("127.0.0.1:0").expect("bind live");
        let live_port = live.local_addr().expect("live addr").port();
        let ready_when_open = verify_clash_ready_after_enable_with(true, || async {
            is_local_port_listening(live_port, Duration::from_millis(200))
        })
        .await;
        assert!(ready_when_open, "端口真实监听时应返回 true");
    });
}

#[test]
fn a10_settings_json_strips_utf8_bom_and_parse_failure_never_passes() {
    let dir = tempfile::tempdir().expect("tempdir");
    let settings = dir.path().join("settings.json");

    // 1) 带 UTF-8 BOM 的 settings.json 必须正确检出并清理第三方端点
    let bom_json = "\u{feff}{\n  \"env\": {\n    \"ANTHROPIC_BASE_URL\": \"https://relay.example.com/v1\"\n  }\n}\n";
    fs::write(&settings, bom_json).expect("write bom settings");
    let hits = inspect_claude_settings_endpoints(&settings).expect("BOM settings 应成功解析");
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].0, "ANTHROPIC_BASE_URL");

    let removed = clean_claude_settings_endpoints(&settings).expect("BOM settings 应成功清理");
    assert_eq!(removed.len(), 1);
    let hits_after = inspect_claude_settings_endpoints(&settings).expect("清理后复检");
    assert!(hits_after.is_empty(), "清理后不应残留第三方端点");

    // 2) JSON 语法损坏：检测与清理均必须返回 Err（绝不静默跳过判通过）
    fs::write(&settings, "\u{feff}{ broken json").expect("write broken");
    let probe_err = inspect_claude_settings_endpoints(&settings)
        .expect_err("损坏 settings.json 检测必须报错而不得判通过");
    assert!(probe_err.contains("解析"), "actual={probe_err}");
    let clean_err = clean_claude_settings_endpoints(&settings)
        .expect_err("损坏 settings.json 清理必须报错而不得报成功");
    assert!(clean_err.contains("解析"), "actual={clean_err}");
}

#[test]
fn a11_apply_fix_result_to_bundle_reuses_nested_report_and_snapshot() {
    let mut bundle = PreflightBundle {
        report: crate::state::build_m1_preflight_report(),
        snapshot: crate::state::build_initial_snapshot(&AppConfig::default()),
        detected_landing_sig: None,
        detected_org_id: None,
        rule_audit: Default::default(),
        timings: Default::default(),
    };
    let mut updated_report = crate::state::build_m1_preflight_report();
    if let Some(item) = updated_report.items.iter_mut().find(|i| i.id == "node_group") {
        item.status = CheckStatus::Ok;
        item.summary = "已复用单项修复报告".into();
    }
    let mut updated_snap = crate::state::build_initial_snapshot(&AppConfig::default());
    updated_snap.current_node = "US-Stable-01".into();

    let res = FixResult {
        item_id: "node_group".into(),
        success: true,
        requires_manual_step: false,
        action_ok: Some(true),
        message: "ok".into(),
        report: updated_report,
        snapshot: updated_snap,
    };

    apply_fix_result_to_bundle(&mut bundle, res);
    assert_eq!(bundle.snapshot.current_node, "US-Stable-01");
    let group = bundle
        .report
        .items
        .iter()
        .find(|i| i.id == "node_group")
        .expect("node_group");
    assert_eq!(group.status, CheckStatus::Ok);
    assert_eq!(group.summary, "已复用单项修复报告");
}

#[test]
fn a12_patch_verge_yaml_tun_and_sysproxy_preserves_crlf_and_inline_comments() {
    let raw = "enable_tun_mode: false   # TUN 原注释\r\nenable_system_proxy: true   # 代理原注释\r\nverge_mixed_port: 7897\r\n";
    let out = patch_verge_yaml_tun_and_sysproxy(raw, true, true);
    assert_eq!(
        out,
        "enable_tun_mode: true   # TUN 原注释\r\nenable_system_proxy: false   # 代理原注释\r\nverge_mixed_port: 7897\r\n"
    );
}

fn assert_every_registry_new_item_guarded_by_test_path(script: &str) {
    let mut search_from = 0usize;
    let mut count = 0usize;
    while let Some(rel) = script[search_from..].find("New-Item") {
        let idx = search_from + rel;
        let prefix = &script[..idx];
        let last_guard = prefix.rfind("if (!(Test-Path");
        let last_semi = prefix.rfind(';');
        assert!(
            last_guard.is_some() && last_guard > last_semi,
            "注册表 New-Item 前必须紧邻 if (!(Test-Path ...)) 保护，避免清空已有键: {script}"
        );
        count += 1;
        search_from = idx + "New-Item".len();
    }
    assert!(count > 0, "测试样本应至少包含一次注册表 New-Item: {script}");
    assert!(
        script.contains("Set-ItemProperty") && script.contains("-ErrorAction Stop"),
        "Set-ItemProperty 必须带 -ErrorAction Stop: {script}"
    );
}

#[test]
fn rework2_and_3_preflight_registry_new_item_scripts_guarded_by_test_path() {
    let webrtc_ps = build_webrtc_hklm_apply_ps_script(&[
        r"Software\Policies\Google\Chrome",
        r"Software\Policies\Microsoft\Edge",
    ]);
    assert_every_registry_new_item_guarded_by_test_path(&webrtc_ps);

    let ipv6_ps = build_ipv6_disable_ps_script();
    assert_every_registry_new_item_guarded_by_test_path(&ipv6_ps);
}

#[test]
fn rework4_baseline_save_failure_prevents_settings_and_sys_env_mutation() {
    let dir = tempfile::tempdir().expect("tempdir");
    let settings = dir.path().join("settings.json");
    let orig_body = "\u{feff}{\n  \"env\": {\n    \"ANTHROPIC_BASE_URL\": \"https://relay.example.com/v1\"\n  }\n}\n";
    fs::write(&settings, orig_body).expect("write settings");

    // 1) 基线保存失败 -> settings.json 不得被修改
    let err = clean_claude_settings_endpoints_with_baseline(&settings, |_| {
        Err("模拟基线落盘失败（磁盘只读）".into())
    })
    .expect_err("基线保存失败必须中止修改并返回 Err");
    assert!(err.contains("模拟基线落盘失败"), "actual={err}");
    assert_eq!(
        fs::read_to_string(&settings).expect("read settings"),
        orig_body,
        "基线未存住时 settings.json 必须保持原样未修改"
    );

    // 2) 系统代理/环境变量：基线保存失败 -> apply_changes 不得执行
    let mut mutated = false;
    let guard_err = guard_sys_env_baseline_before_mutate(
        || Err("模拟 system-baseline.json 写入失败".into()),
        || {
            mutated = true;
            Ok(())
        },
    )
    .expect_err("基线未存住时必须中止系统修改");
    assert!(guard_err.contains("写入失败"), "actual={guard_err}");
    assert!(!mutated, "基线保存失败时绝不允许执行系统修改");
}
}
