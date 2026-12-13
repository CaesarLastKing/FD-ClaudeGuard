use super::*;

#[test]
fn batch3_startup_audit_excludes_fd_claude_guard_display_and_product_names() {
    assert!(is_self_guard_startup_entry("fd claude guard"));
    assert!(is_self_guard_startup_entry("fd-claude-guard"));
    assert!(is_self_guard_startup_entry(
        r"c:\program files\fd claude guard\fd-claude-guard.exe --autostart"
    ));
    assert!(!is_self_guard_startup_entry(
        r"c:\users\u\appdata\local\anthropicclaude\claude.exe"
    ));
}

#[test]
fn v041_schtasks_xml_parser_detects_enabled_logon_task_and_rejects_disabled() {
    let enabled_xml = r#"<?xml version="1.0" encoding="UTF-16"?>
    <Task version="1.2">
      <Triggers>
        <LogonTrigger><Enabled>true</Enabled></LogonTrigger>
      </Triggers>
      <Settings><Enabled>true</Enabled></Settings>
      <Actions><Exec><Command>C:\Program Files\Clash Verge\clash-verge.exe</Command></Exec></Actions>
    </Task>"#;
    assert!(parse_schtasks_xml_autostart_enabled(enabled_xml));

    let disabled_task_xml = r#"<Task><Triggers><LogonTrigger><Enabled>true</Enabled></LogonTrigger></Triggers><Settings><Enabled>false</Enabled></Settings></Task>"#;
    assert!(!parse_schtasks_xml_autostart_enabled(disabled_task_xml));

    let disabled_trig_xml = r#"<Task><Triggers><LogonTrigger><Enabled>false</Enabled></LogonTrigger></Triggers><Settings><Enabled>true</Enabled></Settings></Task>"#;
    assert!(!parse_schtasks_xml_autostart_enabled(disabled_trig_xml));

    let no_boot_trig_xml = r#"<Task><Triggers><TimeTrigger><Enabled>true</Enabled></TimeTrigger></Triggers><Settings><Enabled>true</Enabled></Settings></Task>"#;
    assert!(!parse_schtasks_xml_autostart_enabled(no_boot_trig_xml));
}

#[test]
fn v0427_autostart_task_xml_disables_battery_kill_and_72h_timeout() {
    let xml = build_autostart_task_xml(r"C:\Program Files\FD Claude Guard\fd-claude-guard.exe");
    assert!(parse_schtasks_xml_autostart_enabled(&xml));
    assert!(!autostart_task_xml_needs_power_repair(&xml));
    assert!(xml.contains("<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>"));
    assert!(xml.contains("<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>"));
    assert!(xml.contains("<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>"));
    assert!(xml.contains("<RunLevel>HighestAvailable</RunLevel>"));

    let legacy_bad = r#"<Task><Settings><DisallowStartIfOnBatteries>true</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>true</StopIfGoingOnBatteries></Settings></Task>"#;
    assert!(autostart_task_xml_needs_power_repair(legacy_bad));

    let escaped = build_autostart_task_xml(r"C:\Program Files\A&B\app.exe");
    assert!(escaped.contains("A&amp;B"));
}

#[test]
fn extract_task_xml_command_path_unescapes_amp_last_to_prevent_double_decode() {
    // R-P2-2：原路径包含字面量 "&lt;" 时 XML 中编码为 "&amp;lt;"，反转义必须还原为 "&lt;" 而非 "<"
    let xml = build_autostart_task_xml(r"C:\Apps\A&lt;B&gt;C\fd.exe");
    assert!(xml.contains("A&amp;lt;B&amp;gt;C"));
    assert_eq!(
        extract_task_xml_command_path(&xml).as_deref(),
        Some(r"C:\Apps\A&lt;B&gt;C\fd.exe")
    );
}

#[test]
fn schtasks_xml_utf16le_bom_bytes_decode_and_parse_without_false_negative() {
    let xml = build_autostart_task_xml(r"C:\用户\测试\Clash Verge\clash-verge.exe");
    let mut raw_utf16le = Vec::with_capacity(2 + xml.len() * 2);
    raw_utf16le.extend_from_slice(&[0xFF, 0xFE]);
    for u in xml.encode_utf16() {
        raw_utf16le.extend_from_slice(&u.to_le_bytes());
    }

    let wrong = String::from_utf8_lossy(&raw_utf16le);
    assert!(!parse_schtasks_xml_autostart_enabled(&wrong));
    assert!(extract_task_xml_command_path(&wrong).is_none());

    let decoded = decode_windows_cmd_output(&raw_utf16le);
    assert!(parse_schtasks_xml_autostart_enabled(&decoded));
    assert_eq!(
        extract_task_xml_command_path(&decoded).as_deref(),
        Some(r"C:\用户\测试\Clash Verge\clash-verge.exe")
    );
}

#[cfg(windows)]
#[test]
fn windows_cmd_output_cp936_gbk_bytes_decode_without_mojibake() {
    let gbk: Vec<u8> = [
        &[0xB4u8, 0xED, 0xCE, 0xF3][..], // 错误
        b": ",
        &[0xBE, 0xDC, 0xBE, 0xF8, 0xB7, 0xC3, 0xCE, 0xCA], // 拒绝访问
        &[0xA1, 0xA3],                                     // 。
        b"\r\n",
        &[0xD2, 0xD4, 0xCC, 0xAB, 0xCD, 0xF8], // 以太网
    ]
    .concat();

    let wrong = String::from_utf8_lossy(&gbk);
    assert!(wrong.contains('\u{FFFD}'));
    assert!(!wrong.contains("拒绝访问"));

    let decoded = decode_windows_bytes_with_code_page(&gbk, 936);
    assert_eq!(decoded, "错误: 拒绝访问。\r\n以太网");

    let oem_cp = unsafe { windows_sys::Win32::Globalization::GetOEMCP() };
    if oem_cp == 936 {
        assert_eq!(
            decode_windows_cmd_output(&gbk),
            "错误: 拒绝访问。\r\n以太网"
        );
    }
}

#[test]
fn startup_run_reg_sz_utf16le_bytes_match_and_truncate_at_first_nul() {
    let cmdline = r#""C:\Users\张三\AppData\Local\Programs\Clash Verge\clash-verge.exe" --silent"#;
    let raw_utf16le: Vec<u8> = cmdline
        .encode_utf16()
        .chain(std::iter::once(0u16))
        .flat_map(|w| w.to_le_bytes())
        .collect();

    let wrong_utf8 = String::from_utf8_lossy(&raw_utf16le);
    assert!(!matches_startup_run_entry("MyProxyLauncher", &wrong_utf8, &["clash"]));
    let wrong_debug = format!("RegValue {{ bytes: {:?}, vtype: REG_SZ }}", raw_utf16le);
    assert!(!matches_startup_run_entry("MyProxyLauncher", &wrong_debug, &["clash"]));

    let decoded = crate::killswitch::decode_reg_sz_utf16le(&raw_utf16le);
    assert_eq!(decoded, cmdline);
    assert!(matches_startup_run_entry("MyProxyLauncher", &decoded, &["clash"]));

    // R-P2-2：首个 NUL 后的脏尾字节必须截断，不得污染规则/命令内容
    let mut dirty_buf = raw_utf16le.clone();
    for u in "GARBAGE_TAIL".encode_utf16() {
        dirty_buf.extend_from_slice(&u.to_le_bytes());
    }
    assert_eq!(crate::killswitch::decode_reg_sz_utf16le(&dirty_buf), cmdline);

    let self_cmd = r#""C:\Program Files\FD Claude Guard\fd-claude-guard.exe" --autostart"#;
    let self_raw: Vec<u8> = self_cmd
        .encode_utf16()
        .chain(std::iter::once(0u16))
        .flat_map(|w| w.to_le_bytes())
        .collect();
    let self_decoded = crate::killswitch::decode_reg_sz_utf16le(&self_raw);
    assert!(!matches_startup_run_entry("MyAutoStart", &self_decoded, &["claude"]));
}

#[test]
fn decode_windows_cmd_output_handles_utf16le_without_bom_pure_cjk_and_odd_bytes() {
    let raw_no_bom: Vec<u8> = "Active=TRUE|Rule=FDClaudeGuard\0"
        .encode_utf16()
        .flat_map(|w| w.to_le_bytes())
        .collect();
    assert!(std::str::from_utf8(&raw_no_bom).unwrap().contains('\0'));
    assert_eq!(
        decode_windows_cmd_output(&raw_no_bom),
        "Active=TRUE|Rule=FDClaudeGuard"
    );

    let cjk_no_bom: Vec<u8> = "一条最新规则: Active=TRUE|Rule=FDClaudeGuard\0"
        .encode_utf16()
        .flat_map(|w| w.to_le_bytes())
        .collect();
    assert_eq!(
        decode_windows_cmd_output(&cjk_no_bom),
        "一条最新规则: Active=TRUE|Rule=FDClaudeGuard"
    );

    // R-P2-2：无 BOM 纯中文 UTF-16LE（不含任何 0x00 字节，但 "则" U+5219 含 0x19 非法 C0 控制字节碰撞）也应准确识别还原
    let pure_cjk_no_bom: Vec<u8> = "拒绝访问规则未找到"
        .encode_utf16()
        .flat_map(|w| w.to_le_bytes())
        .collect();
    assert!(!pure_cjk_no_bom.contains(&0));
    assert_eq!(
        decode_windows_bytes_with_code_page(&pure_cjk_no_bom, 936),
        "拒绝访问规则未找到"
    );
    assert_eq!(
        decode_windows_cmd_output(&pure_cjk_no_bom),
        "拒绝访问规则未找到"
    );

    // P1-02：含 `\r\n` 的无 BOM 中文 UTF-16LE（`"拒绝访问\r\n"`）必须准确还原且不残留 NUL
    let cjk_crlf_no_bom: Vec<u8> = "拒绝访问\r\n"
        .encode_utf16()
        .flat_map(|w| w.to_le_bytes())
        .collect();
    assert_eq!(
        decode_windows_bytes_with_code_page(&cjk_crlf_no_bom, 936),
        "拒绝访问\r\n"
    );
    assert_eq!(decode_windows_cmd_output(&cjk_crlf_no_bom), "拒绝访问\r\n");

    // R-P2-2：奇数字节长度绝不可被启发式误判为无 BOM UTF-16LE
    let odd_bytes = b"A\0B\0C";
    assert!(try_decode_utf16le_no_bom(odd_bytes).is_none());
    assert!(try_decode_cjk_utf16le_no_bom(odd_bytes).is_none());
}

#[cfg(windows)]
#[test]
fn p1_02_cp936_traditional_and_mixed_gbk_never_misclassified_as_cjk_utf16le() {
    // CP936 繁体 "測試" = [0x9C, 0x79, 0xD4, 0x87]，其小端 u16 恰好落入 CJK 基本区 (U+799C "禜", U+87D4 "蟔")
    let cp936_ceshi = [0x9Cu8, 0x79, 0xD4, 0x87];
    assert_eq!(
        decode_windows_bytes_with_code_page(&cp936_ceshi, 936),
        "測試",
        "严格 CP936 解码必须优先于无 BOM 纯中文 UTF-16LE 兜底，严禁误判为 禜蟔"
    );

    let oem_cp = unsafe { windows_sys::Win32::Globalization::GetOEMCP() };
    let acp = unsafe { windows_sys::Win32::Globalization::GetACP() };
    if oem_cp == 936 || acp == 936 {
        assert_eq!(decode_windows_cmd_output(&cp936_ceshi), "測試");
    }

    // GBK 简繁与英文混合："規則 Rule: 測試通过\r\n"（由 Win32 WideCharToMultiByte CP936 权威编码验证往返）
    let mixed_text = "規則 Rule: 測試通过\r\n";
    let wide: Vec<u16> = mixed_text.encode_utf16().collect();
    let needed = unsafe {
        windows_sys::Win32::Globalization::WideCharToMultiByte(
            936,
            0,
            wide.as_ptr(),
            wide.len() as i32,
            std::ptr::null_mut(),
            0,
            std::ptr::null(),
            std::ptr::null_mut(),
        )
    };
    assert!(needed > 0);
    let mut gbk_mixed = vec![0u8; needed as usize];
    let written = unsafe {
        windows_sys::Win32::Globalization::WideCharToMultiByte(
            936,
            0,
            wide.as_ptr(),
            wide.len() as i32,
            gbk_mixed.as_mut_ptr(),
            needed,
            std::ptr::null(),
            std::ptr::null_mut(),
        )
    };
    assert_eq!(written, needed);
    assert!(std::str::from_utf8(&gbk_mixed).is_err());
    assert_eq!(
        decode_windows_bytes_with_code_page(&gbk_mixed, 936),
        mixed_text
    );
    if oem_cp == 936 || acp == 936 {
        assert_eq!(decode_windows_cmd_output(&gbk_mixed), mixed_text);
    }

    // 合法 UTF-8 与空字节优先级验证
    assert_eq!(decode_windows_bytes_with_code_page(b"", 936), "");
    assert_eq!(decode_windows_cmd_output(b""), "");
    let valid_utf8 = "UTF-8 測試 / 拒绝访问 OK\r\n".as_bytes();
    assert_eq!(
        decode_windows_bytes_with_code_page(valid_utf8, 936),
        "UTF-8 測試 / 拒绝访问 OK\r\n"
    );
    assert_eq!(
        decode_windows_cmd_output(valid_utf8),
        "UTF-8 測試 / 拒绝访问 OK\r\n"
    );

    // P3-A：带合法 ANSI CSI 颜色转义序列的 CP936 繁体输出 "\x1B[1m測試\x1B[0m"
    // 其 12 字节按小端 u16 全部落入 CJK 基本区 (0x5B1B, 0x6D31, 0x799C, 0x87D4, 0x5B1B, 0x6D30)，绝不得被误判为 "嬑洱禜蟔嬑洰"
    let ansi_cp936: Vec<u8> = [
        b"\x1B[1m".as_slice(),
        &[0x9Cu8, 0x79, 0xD4, 0x87],
        b"\x1B[0m".as_slice(),
    ]
    .concat();
    assert!(try_decode_cjk_utf16le_no_bom(&ansi_cp936).is_some());
    assert_eq!(
        decode_windows_bytes_with_code_page(&ansi_cp936, 936),
        "\x1B[1m測試\x1B[0m",
        "含 ANSI CSI 颜色序列的严格 CP936 结果必须放行，不得跌落 CJK UTF-16LE 产生乱码"
    );
    if oem_cp == 936 || acp == 936 {
        assert_eq!(
            decode_windows_cmd_output(&ansi_cp936),
            "\x1B[1m測試\x1B[0m"
        );
    }
    // 孤立 \x1B（非 CSI `\x1B[`）及其他非法 C0 控制字符仍必须被严格拦截
    assert!(has_no_illegal_c0_ctrl("\x1B[32mOK\x1B[0m\r\n\t"));
    assert!(!has_no_illegal_c0_ctrl("bad\x1Bsolo"));
    assert!(!has_no_illegal_c0_ctrl("bad\x19ctrl"));
}
