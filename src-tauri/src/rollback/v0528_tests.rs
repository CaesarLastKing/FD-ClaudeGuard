//! 域 A v0.5.28 回归测试（A1 / A2 / A3 / A4 / A5 / A12）。

#[cfg(test)]
mod tests {
use super::super::clash_restore::rollback_clash_disk_files_in_dir;
use super::super::io_strict::{
    load_baseline_from_strict, parse_ipv6_baseline_output, safe_rollback_script_js_file_impl,
    try_update_baseline_at,
};
use super::super::restore_verify::{
    build_ipv6_restore_ps_script, build_webrtc_hklm_restore_ps_script,
    decide_new_baseline_after_elevated_failure, verify_ipv6_restored_values,
    verify_location_restored_values, verify_sys_env_restored_values,
    verify_webrtc_restored_values, ElevatedFailureBaselineDisposition,
};
use super::super::{
    patch_top_level_yaml_bool, save_baseline_to, try_capture_clash_rules_baseline_to,
    AdapterIpv6State, ClashRulesBaseline, FirewallBaseline, Ipv6Baseline, LocationBaseline,
    SystemBaseline, WebRtcBaseline, WebRtcRegBaseline,
};
use std::fs;

#[test]
fn a1_baseline_capture_rejects_non_utf8_script_and_never_records_empty_original() {
    let dir = tempfile::tempdir().expect("tempdir");
    let clash_dir = dir.path().join("clash");
    let profiles_dir = clash_dir.join("profiles");
    fs::create_dir_all(&profiles_dir).expect("mkdir");
    // 真实 GBK 字节序列（"// 中文注释\nfunction main(c){return c;}\n" 的 GBK 编码）
    let gbk_bytes: Vec<u8> = vec![
        b'/', b'/', b' ', 0xD6, 0xD0, 0xCE, 0xC4, 0xD7, 0xA2, 0xCA, 0xCD, b'\n',
        b'f', b'u', b'n', b'c', b't', b'i', b'o', b'n', b' ', b'm', b'a', b'i', b'n', b'(', b'c', b')', b'{', b'r', b'e', b't', b'u', b'r', b'n', b' ', b'c', b';', b'}',
    ];
    let script_path = profiles_dir.join("Script.js");
    fs::write(&script_path, &gbk_bytes).expect("write gbk");

    let baseline_path = dir.path().join("system-baseline.json");
    let err = try_capture_clash_rules_baseline_to(&clash_dir, &baseline_path)
        .expect_err("GBK 非 UTF-8 Script.js 必须中止基线采集并返回 Err");
    assert!(err.contains("Script.js"), "错误信息应指出 Script.js: {err}");
    assert!(
        !baseline_path.exists(),
        "失败时不得写出 script_existed=true 且 original_script=None 的残缺基线"
    );
    assert_eq!(
        fs::read(&script_path).expect("read back"),
        gbk_bytes,
        "非 UTF-8 Script.js 必须保持原字节 100% 不变"
    );
}

#[test]
fn a1_rollback_non_utf8_script_backs_up_raw_bytes_and_preserves_original_file() {
    let dir = tempfile::tempdir().expect("tempdir");
    let script_path = dir.path().join("Script.js");
    let gbk_bytes: Vec<u8> = vec![0xD6, 0xD0, 0xCE, 0xC4, b'=', b'1', b';', b'\n'];
    fs::write(&script_path, &gbk_bytes).expect("write gbk");

    let cfg = ClashRulesBaseline {
        script_existed: true,
        original_script: Some("function main(c) { return c; }\n".into()),
        ..Default::default()
    };

    let err = safe_rollback_script_js_file_impl(&script_path, Some(&cfg))
        .expect_err("当前 Script.js 为非 UTF-8 时不得静默覆盖，必须先原始字节备份后报错中止");
    assert!(err.contains(".bak"), "应告知已创建原始字节备份: {err}");
    assert_eq!(
        fs::read(&script_path).expect("read original"),
        gbk_bytes,
        "原非 UTF-8 文件字节必须保持不变"
    );

    let bak_files: Vec<_> = fs::read_dir(dir.path())
        .expect("read_dir")
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().contains(".pre-rollback-"))
        .collect();
    assert_eq!(bak_files.len(), 1, "应产生一份原始字节安全备份");
    assert_eq!(
        fs::read(bak_files[0].path()).expect("read bak"),
        gbk_bytes,
        "备份文件内容必须与原非 UTF-8 字节逐字节一致"
    );
}

#[test]
fn a1_rollback_aborts_when_raw_backup_of_unreadable_script_fails() {
    let dir = tempfile::tempdir().expect("tempdir");
    // 将 Script.js 建为目录制造非 NotFound 且无法按普通文件备份的故障
    let script_path = dir.path().join("Script.js");
    fs::create_dir(&script_path).expect("mkdir");

    let cfg = ClashRulesBaseline {
        script_existed: true,
        original_script: Some("function main(c) { return c; }\n".into()),
        ..Default::default()
    };

    let err = safe_rollback_script_js_file_impl(&script_path, Some(&cfg))
        .expect_err("原始字节备份失败时必须立即中止");
    assert!(err.contains("备份"), "错误信息应说明备份失败: {err}");
    assert!(script_path.is_dir(), "中止后目标不得被删改");
}

#[test]
fn a2_offline_clash_disk_rollback_restores_original_mode_without_endpoint() {
    let dir = tempfile::tempdir().expect("tempdir");
    fs::write(
        dir.path().join("config.yaml"),
        "port: 7890\r\nmode: rule   # 保留注释\r\nipv6: false\r\n",
    )
    .expect("write config.yaml");
    fs::write(
        dir.path().join("clash-verge.yaml"),
        "mode: rule\nipv6: false\nproxies: []\nproxy-groups: []\nrules: []\n",
    )
    .expect("write clash-verge.yaml");
    fs::write(
        dir.path().join("verge.yaml"),
        "enable_tun_mode: true\r\nenable_system_proxy: false\r\n",
    )
    .expect("write verge.yaml");

    let cfg = ClashRulesBaseline {
        original_mode: Some("global".into()),
        original_config_ipv6: Some(true),
        original_verge_tun: Some(false),
        original_verge_sysproxy: Some(true),
        ..Default::default()
    };

    let res = rollback_clash_disk_files_in_dir(dir.path(), Some(&cfg));
    assert!(res.failures.is_empty(), "不应有磁盘还原失败: {:?}", res.failures);
    assert!(res.disk_changed_needs_restart, "离线磁盘还原后应标记需重启 Clash 生效");

    let cfg_after = fs::read_to_string(dir.path().join("config.yaml")).expect("read config");
    assert!(cfg_after.contains("mode: global   # 保留注释\r\n"), "离线时也必须还原 config.yaml mode 且保留 CRLF/注释: {cfg_after}");
    assert!(cfg_after.contains("ipv6: true\r\n"), "应还原 config.yaml ipv6: {cfg_after}");

    let rt_after = fs::read_to_string(dir.path().join("clash-verge.yaml")).expect("read runtime");
    assert!(rt_after.contains("mode: global\n"), "离线时也必须还原 clash-verge.yaml mode: {rt_after}");

    let verge_after = fs::read_to_string(dir.path().join("verge.yaml")).expect("read verge");
    assert!(verge_after.contains("enable_tun_mode: false\r\n"), "应还原 verge.yaml tun: {verge_after}");
    assert!(verge_after.contains("enable_system_proxy: true\r\n"), "应还原 verge.yaml sysproxy: {verge_after}");
}

#[test]
fn a2_clash_disk_rollback_records_failures_when_yaml_unreadable_so_baseline_is_kept() {
    let dir = tempfile::tempdir().expect("tempdir");
    // 用目录模拟 profiles.yaml 与 verge.yaml 非 NotFound 读取失败
    fs::create_dir(dir.path().join("profiles.yaml")).expect("mkdir profiles.yaml");
    fs::create_dir(dir.path().join("verge.yaml")).expect("mkdir verge.yaml");
    fs::write(dir.path().join("config.yaml"), [0xFF, 0xFE, 0x80]).expect("write invalid utf8");

    let cfg = ClashRulesBaseline {
        original_mode: Some("global".into()),
        original_config_ipv6: Some(true),
        original_verge_tun: Some(false),
        ..Default::default()
    };

    let res = rollback_clash_disk_files_in_dir(dir.path(), Some(&cfg));
    assert!(
        res.failures.len() >= 3,
        "profiles.yaml / verge.yaml / config.yaml 读取失败均不得静默跳过，实际: {:?}",
        res.failures
    );
}

#[test]
fn a3_non_not_found_baseline_read_error_refuses_to_overwrite_existing_file() {
    let dir = tempfile::tempdir().expect("tempdir");
    // 用非 UTF-8 字节模拟非 NotFound 读取失败（保留旧文件原字节）
    let bl_path = dir.path().join("system-baseline.json");
    let raw_bytes = vec![0x80, 0xFF, 0xFE, 0xD6, 0xD0];
    fs::write(&bl_path, &raw_bytes).expect("write raw");

    let err = load_baseline_from_strict(&bl_path)
        .expect_err("非 NotFound 读取错误不得返回默认空基线");
    assert!(err.contains("禁止覆盖") || err.contains("读取"), "actual={err}");

    let update_err = try_update_baseline_at(&bl_path, |bl| {
        bl.firewall = Some(FirewallBaseline {
            captured_at_ms: 1,
            helper_task_installed: true,
            killswitch_applied: true,
        });
        Ok(true)
    })
    .expect_err("基线读取遇非 NotFound 错误时必须禁止保存覆盖");
    assert!(!update_err.is_empty());
    assert_eq!(
        fs::read(&bl_path).expect("read back"),
        raw_bytes,
        "旧基线文件必须未被空默认值覆盖"
    );

    // 对照：合法 NotFound 时允许正常创建并落盘
    let fresh_path = dir.path().join("fresh-baseline.json");
    let changed = try_update_baseline_at(&fresh_path, |bl| {
        bl.sys_location = Some(LocationBaseline {
            captured_at_ms: 42,
            hklm_value: Some("Allow".into()),
            hkcu_value: Some("Allow".into()),
            non_packaged_value: Some("Allow".into()),
            lfsvc_start: Some(3),
        });
        Ok(true)
    })
    .expect("NotFound 时应正常保存");
    assert!(changed);
    let loaded = load_baseline_from_strict(&fresh_path).expect("reload");
    assert!(loaded.sys_location.is_some());
    save_baseline_to(&fresh_path, &SystemBaseline::default()).expect("save default");
}

#[test]
fn a4_ipv6_baseline_parser_rejects_nonzero_exit_and_empty_adapters_and_captures_guid() {
    let err = parse_ipv6_baseline_output(false, "12|WLAN|True|{AAA-111}", "access denied")
        .expect_err("PowerShell 非 0 退出码必须报错中止，绝不写入空基线");
    assert!(err.contains("非 0 退出码"), "actual={err}");

    let empty_err = parse_ipv6_baseline_output(true, "", "")
        .expect_err("采集到 0 张物理网卡时不得写入空基线");
    assert!(empty_err.contains("空网卡基线"), "actual={empty_err}");

    let parsed = parse_ipv6_baseline_output(
        true,
        "12|以太网|True|{11111111-2222-3333-4444-555555555555}\n99|Mihomo|True|{9999}\n",
        "",
    )
    .expect("正常输出应解析成功并过滤 Clash TUN 虚拟网卡");
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].name, "以太网");
    assert_eq!(
        parsed[0].adapter_guid.as_deref(),
        Some("{11111111-2222-3333-4444-555555555555}")
    );
}

#[test]
fn a5_ipv6_restore_uses_stable_guid_or_name_not_interface_index_and_verifies_readback() {
    let v6 = Ipv6Baseline {
        captured_at_ms: 100,
        adapters: vec![AdapterIpv6State {
            interface_index: 7,
            name: "以太网 2".into(),
            enabled: true,
            adapter_guid: Some("{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}".into()),
        }],
        disabled_components: Some(0),
    };

    let ps = build_ipv6_restore_ps_script(&v6);
    assert!(
        !ps.contains("-InterfaceIndex"),
        "恢复脚本不得依赖易变的 InterfaceIndex: {ps}"
    );
    assert!(ps.contains("InterfaceGuid"), "恢复脚本应优先匹配稳定 InterfaceGuid: {ps}");
    assert!(ps.contains("-ErrorAction Stop"), "启用绑定不得用 SilentlyContinue 吞错: {ps}");

    // InterfaceIndex 变更（7 -> 42）但 GUID 相同且已启用 -> 回读校验通过
    let live_ok = vec![AdapterIpv6State {
        interface_index: 42,
        name: "以太网 2 (Renamed)".into(),
        enabled: true,
        adapter_guid: Some("{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}".into()),
    }];
    assert!(verify_ipv6_restored_values(&v6, &live_ok, Some(0)).is_empty());

    // 网卡仍为禁用或 DisabledComponents 不匹配 -> 回读校验必须失败（阻止清基线）
    let live_fail = vec![AdapterIpv6State {
        interface_index: 42,
        name: "以太网 2".into(),
        enabled: false,
        adapter_guid: Some("{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}".into()),
    }];
    let errs = verify_ipv6_restored_values(&v6, &live_fail, Some(33));
    assert_eq!(errs.len(), 2, "网卡未启用和 DisabledComponents 不匹配均须上报: {errs:?}");
}

#[test]
fn a5_location_webrtc_sys_env_readback_verifiers_catch_partial_failures() {
    let loc = LocationBaseline {
        captured_at_ms: 1,
        hklm_value: Some("Allow".into()),
        hkcu_value: Some("Allow".into()),
        non_packaged_value: None,
        lfsvc_start: Some(3),
    };
    let loc_errs =
        verify_location_restored_values(&loc, Some("Deny"), Some("Deny"), Some("Allow"), Some(4));
    assert_eq!(loc_errs.len(), 3, "HKCU/NonPackaged/lfsvc 未恢复均须拦截: {loc_errs:?}");
    assert!(verify_location_restored_values(&loc, Some("Allow"), None, Some("Allow"), Some(3)).is_empty());

    let webrtc = WebRtcBaseline {
        captured_at_ms: 1,
        entries: vec![WebRtcRegBaseline {
            hive: "HKCU".into(),
            subkey: r"Software\Policies\Google\Chrome".into(),
            label: "Chrome".into(),
            original_value: None,
        }],
    };
    let wr_errs = verify_webrtc_restored_values(
        &webrtc,
        &[(
            "HKCU".into(),
            r"Software\Policies\Google\Chrome".into(),
            Some("disable_non_proxied_udp".into()),
        )],
    );
    assert_eq!(wr_errs.len(), 1, "未删干净的 WebRtcIPHandling 必须阻断清基线: {wr_errs:?}");

    let env_errs = verify_sys_env_restored_values(
        &[("HTTP_PROXY".into(), "http://127.0.0.1:7890".into())],
        &[("HTTP_PROXY".into(), None)],
        &[],
        &[],
        (Some(1), Some("127.0.0.1:7890"), None, None),
        (Some(0), Some("127.0.0.1:7890"), None, None),
    );
    assert_eq!(env_errs.len(), 2, "HKCU 变量与 WinINET ProxyEnable 回读不一致必须阻断清基线: {env_errs:?}");
}

#[test]
fn a12_patch_top_level_yaml_bool_preserves_crlf_and_inline_comment() {
    let raw = "port: 7890\r\nipv6: true   # 保留用户注释\r\ndns:\r\n  ipv6: true\r\n";
    let out = patch_top_level_yaml_bool(raw, "ipv6", false);
    assert_eq!(
        out,
        "port: 7890\r\nipv6: false   # 保留用户注释\r\ndns:\r\n  ipv6: true\r\n"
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
fn rework1_registry_new_item_in_rollback_scripts_is_guarded_by_test_path() {
    let v6 = Ipv6Baseline {
        captured_at_ms: 100,
        adapters: vec![AdapterIpv6State {
            interface_index: 7,
            name: "以太网".into(),
            enabled: true,
            adapter_guid: Some("{AAA}".into()),
        }],
        disabled_components: Some(0),
    };
    let ipv6_ps = build_ipv6_restore_ps_script(&v6);
    assert_every_registry_new_item_guarded_by_test_path(&ipv6_ps);

    let webrtc_ps = build_webrtc_hklm_restore_ps_script(&[
        (r"Software\Policies\Google\Chrome", Some("default")),
        (r"Software\Policies\Microsoft\Edge", None),
    ]);
    assert_every_registry_new_item_guarded_by_test_path(&webrtc_ps);
}

#[test]
fn rework6_ipv6_missing_adapter_reports_disconnected_and_keeps_baseline() {
    let v6 = Ipv6Baseline {
        captured_at_ms: 100,
        adapters: vec![AdapterIpv6State {
            interface_index: 9,
            name: "USB 有线网卡".into(),
            enabled: true,
            adapter_guid: Some("{MISSING-GUID}".into()),
        }],
        disabled_components: None,
    };
    let errs = verify_ipv6_restored_values(&v6, &[], None);
    assert_eq!(errs.len(), 1);
    assert!(
        errs[0].contains("当前未连接") && errs[0].contains("接回后重试"),
        "不在场网卡提示应说明当前未连接、接回后重试即可，实际: {}",
        errs[0]
    );
}

#[test]
fn rework_elevated_failure_baseline_disposition_covers_unchanged_partial_and_readback_error() {
    // 1) 未改动（如用户取消 UAC，回读差异为空）-> 允许清除本次新建基线
    let unchanged = decide_new_baseline_after_elevated_failure(false, Ok(&[]));
    assert_eq!(unchanged, ElevatedFailureBaselineDisposition::ClearUnchanged);

    // 2) 部分改动（例如 IPv6 网卡已禁用但 DisabledComponents 失败，或首个浏览器策略已写入）-> 必须保留基线并提示清理恢复
    let v6 = Ipv6Baseline {
        captured_at_ms: 1,
        adapters: vec![AdapterIpv6State {
            interface_index: 7,
            name: "以太网".into(),
            enabled: true,
            adapter_guid: Some("{AAA}".into()),
        }],
        disabled_components: Some(0),
    };
    let live_partial = vec![AdapterIpv6State {
        interface_index: 7,
        name: "以太网".into(),
        enabled: false,
        adapter_guid: Some("{AAA}".into()),
    }];
    let diffs = verify_ipv6_restored_values(&v6, &live_partial, Some(0));
    assert!(!diffs.is_empty(), "前半段已禁用网卡时回读必须检出差异");
    match decide_new_baseline_after_elevated_failure(false, Ok(&diffs)) {
        ElevatedFailureBaselineDisposition::KeepPartiallyApplied(note) => {
            assert!(
                note.contains("清理恢复") && note.contains("撤回"),
                "部分生效时必须说明可到清理恢复撤回: {note}"
            );
        }
        other => panic!("部分改动不得清除基线，实际={other:?}"),
    }

    // 3) 回读失败（无法核验当前系统状态）-> 保守保留基线并提示清理恢复
    match decide_new_baseline_after_elevated_failure(false, Err("注册表读取拒绝访问")) {
        ElevatedFailureBaselineDisposition::KeepReadbackFailed(note) => {
            assert!(
                note.contains("清理恢复") && note.contains("撤回"),
                "回读失败时必须保留基线并说明可到清理恢复撤回: {note}"
            );
        }
        other => panic!("回读失败不得清除基线，实际={other:?}"),
    }
}
}
