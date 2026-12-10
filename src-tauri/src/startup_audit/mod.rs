use crate::mihomo::clash_verge_config_dir;
use crate::state::{StartupAuditReport, StartupEntry};
use std::fs;

/// Windows 管理员高权限登录自启计划任务名（突破 requireAdministrator 被 HKCU\Run UAC 静默拦截）
pub const AUTOSTART_TASK_NAME: &str = "FDClaudeGuard_AutoStart";

/// 启发式识别无 BOM 的 UTF-16LE 文本字节（先剥离末尾 NUL 终止符，兼容含 `一`(U+4E00)/`最`(U+6700) 等低字节为 0 的汉字，防 `A\0B\0` 击穿 `from_utf8`）
fn try_decode_utf16le_no_bom(bytes: &[u8]) -> Option<String> {
    if !bytes.len().is_multiple_of(2) || !bytes.contains(&0) {
        return None;
    }
    let mut trimmed = bytes;
    while trimmed.len() >= 2 && trimmed[trimmed.len() - 2] == 0 && trimmed[trimmed.len() - 1] == 0 {
        trimmed = &trimmed[..trimmed.len() - 2];
    }
    if trimmed.len() < 4 || !trimmed.contains(&0) {
        return None;
    }
    let pairs = trimmed.len() / 2;
    let (mut zero_odd, mut zero_even) = (0usize, 0usize);
    let mut units = Vec::with_capacity(pairs);
    for &[lo, hi] in trimmed.as_chunks::<2>().0 {
        if lo == 0 && hi == 0 {
            return None;
        }
        if lo == 0 { zero_even += 1; }
        if hi == 0 { zero_odd += 1; }
        units.push(u16::from_le_bytes([lo, hi]));
    }
    if zero_odd >= (pairs / 4).max(1) && zero_even * 8 <= zero_odd {
        String::from_utf16(&units).ok()
    } else {
        None
    }
}

#[cfg(windows)]
fn decode_windows_bytes_mbtowc(bytes: &[u8], code_page: u32, flags: u32) -> Option<String> {
    use windows_sys::Win32::Globalization::MultiByteToWideChar;
    let in_len = i32::try_from(bytes.len()).ok()?;
    let needed = unsafe {
        MultiByteToWideChar(code_page, flags, bytes.as_ptr(), in_len, std::ptr::null_mut(), 0)
    };
    if needed <= 0 {
        return None;
    }
    let mut wide = vec![0u16; needed as usize];
    let written = unsafe {
        MultiByteToWideChar(code_page, flags, bytes.as_ptr(), in_len, wide.as_mut_ptr(), needed)
    };
    if written > 0 {
        Some(String::from_utf16_lossy(&wide[..written as usize]))
    } else {
        None
    }
}

/// 按指定 Windows 代码页将原始字节安全解码为 UTF-8 字符串（例如 `CP_OEMCP` / `CP_ACP` / `936` GBK）。
/// 优先识别 UTF-16LE BOM、无 BOM UTF-16LE 与合法 UTF-8，随后按严格模式→宽松模式安全解码。
pub(crate) fn decode_windows_bytes_with_code_page(bytes: &[u8], code_page: u32) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    if bytes.len() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE {
        let units: Vec<u16> = bytes[2..].as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect();
        return String::from_utf16_lossy(&units);
    }
    if let Some(s) = try_decode_utf16le_no_bom(bytes) {
        return s;
    }
    if let Ok(s) = std::str::from_utf8(bytes) {
        return s.to_string();
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Globalization::MB_ERR_INVALID_CHARS;
        if let Some(s) = decode_windows_bytes_mbtowc(bytes, code_page, MB_ERR_INVALID_CHARS)
            .or_else(|| decode_windows_bytes_mbtowc(bytes, code_page, 0))
        {
            return s;
        }
    }
    #[cfg(not(windows))]
    let _ = code_page;
    String::from_utf8_lossy(bytes).into_owned()
}

/// 安全解码 Windows 原生控制台命令输出（UTF-16LE BOM → 无 BOM UTF-16LE → UTF-8 → 严格 CP_OEMCP → 严格 CP_ACP → 宽松 CP_OEMCP → lossy）
pub(crate) fn decode_windows_cmd_output(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    if bytes.len() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE {
        return decode_windows_bytes_with_code_page(bytes, 0);
    }
    if let Some(s) = try_decode_utf16le_no_bom(bytes) {
        return s;
    }
    if let Ok(s) = std::str::from_utf8(bytes) {
        return s.to_string();
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Globalization::{CP_ACP, CP_OEMCP, MB_ERR_INVALID_CHARS};
        if let Some(s) = decode_windows_bytes_mbtowc(bytes, CP_OEMCP, MB_ERR_INVALID_CHARS)
            .or_else(|| decode_windows_bytes_mbtowc(bytes, CP_ACP, MB_ERR_INVALID_CHARS))
            .or_else(|| decode_windows_bytes_mbtowc(bytes, CP_OEMCP, 0))
        {
            return s;
        }
    }
    String::from_utf8_lossy(bytes).into_owned()
}

/// 转义 XML 文本节点特殊字符，防止路径包含 `&`/`<`/`>`/`"` 导致计划任务 XML 注入或解析失败
fn xml_escape_text(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

/// 生成标准的 Windows 高权限登录自启计划任务 XML（显式关闭电池禁启/拔电强杀与 72h 超时终止）
pub fn build_autostart_task_xml(exe_path: &str) -> String {
    let escaped_cmd = xml_escape_text(&format!("\"{exe_path}\""));
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>FD Claude Guard 管理员开机防封护航自启任务（支持电池模式与全天候长运行）</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{escaped_cmd}</Command>
      <Arguments>--autostart</Arguments>
    </Exec>
  </Actions>
</Task>
"#
    )
}

/// 从计划任务 XML 提取 `<Command>...</Command>` 原始可执行路径（反转义常见 XML 实体并去除首尾引号）
pub fn extract_task_xml_command_path(xml: &str) -> Option<String> {
    let lower = xml.to_ascii_lowercase();
    let start_tag = "<command>";
    let end_tag = "</command>";
    let s = lower.find(start_tag)? + start_tag.len();
    let rest_lower = &lower[s..];
    let rel_end = rest_lower.find(end_tag)?;
    let raw = xml[s..s + rel_end].trim();
    if raw.is_empty() {
        return None;
    }
    let unescaped = raw
        .replace("&quot;", "\"")
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&apos;", "'");
    let cleaned = unescaped.trim().trim_matches('"').trim();
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned.to_string())
    }
}

/// 判定计划任务 XML 是否处于启用态（缺失 `<Enabled>` 节点按 Windows 默认启用处理；明确 `<Enabled>false</Enabled>` 为禁用）
pub fn autostart_task_xml_is_enabled(xml: &str) -> bool {
    let compact: String = xml
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .to_ascii_lowercase();
    !compact.contains("<enabled>false</enabled>")
}

/// 判断现有自启计划任务 XML 是否存在电池禁启/拔电强杀、72h 默认超时、被禁用，或与当前可执行路径不一致（换目录升级失效）
pub fn autostart_task_xml_needs_repair(xml: &str, expected_exe: Option<&str>) -> bool {
    if autostart_task_xml_needs_power_repair(xml) || !autostart_task_xml_is_enabled(xml) {
        return true;
    }
    if let Some(want) = expected_exe.map(|s| s.trim().trim_matches('"')).filter(|s| !s.is_empty()) {
        let Some(actual) = extract_task_xml_command_path(xml) else {
            return true;
        };
        let norm = |p: &str| p.replace('/', "\\").trim().to_ascii_lowercase();
        if norm(&actual) != norm(want) {
            return true;
        }
    }
    false
}

/// 判断现有自启计划任务 XML 是否存在电池禁启/拔电强杀或 72h 默认超时缺陷，需要自动升级校准
pub fn autostart_task_xml_needs_power_repair(xml: &str) -> bool {
    let compact: String = xml
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .to_ascii_lowercase();
    compact.contains("<disallowstartifonbatteries>true</disallowstartifonbatteries>")
        || compact.contains("<stopifgoingonbatteries>true</stopifgoingonbatteries>")
        || !compact.contains("<executiontimelimit>pt0s</executiontimelimit>")
}

/// 启动期幂等校准存量 `FDClaudeGuard_AutoStart` 计划任务电源、超时、启用态与目标可执行路径（防止笔记本拔电强杀或换目录升级失效）
#[cfg(windows)]
pub fn repair_autostart_task_power_settings_if_needed() -> Result<bool, String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let out = crate::config::system_command("schtasks")
        .creation_flags(CREATE_NO_WINDOW)
        .args(["/Query", "/TN", AUTOSTART_TASK_NAME, "/XML"])
        .output()
        .map_err(|e| format!("查询开机自启任务 XML 失败: {e}"))?;
    if !out.status.success() {
        return Ok(false);
    }
    let xml = decode_windows_cmd_output(&out.stdout);
    let current_exe = std::env::current_exe()
        .ok()
        .map(|p| p.to_string_lossy().to_string());
    if !autostart_task_xml_needs_repair(&xml, current_exe.as_deref()) {
        return Ok(false);
    }
    sync_windows_autostart_task(true)?;
    Ok(true)
}

#[cfg(not(windows))]
pub fn repair_autostart_task_power_settings_if_needed() -> Result<bool, String> {
    Ok(false)
}

/// 同步 Windows 管理员高权限登录自启计划任务（采用显式 XML 禁止电池拦截/拔电强杀与 72h 超时，并顺手清理无效的旧 HKCU\Run 项）
#[cfg(windows)]
pub fn sync_windows_autostart_task(enable: bool) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    use winreg::enums::{HKEY_CURRENT_USER, KEY_WRITE};
    use winreg::RegKey;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    // 清理可能由旧版 tauri-plugin-autostart 写入但会被 UAC 拦截的 HKCU\Run 项
    if let Ok(run_key) = RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey_with_flags(r"Software\Microsoft\Windows\CurrentVersion\Run", KEY_WRITE)
    {
        for old_name in ["FD Claude Guard", "fd-claude-guard", "FDClaudeGuard"] {
            let _ = run_key.delete_value(old_name);
        }
    }

    if enable {
        let exe = std::env::current_exe().map_err(|e| format!("无法获取当前程序路径: {e}"))?;
        let exe_str = exe.to_string_lossy();
        if exe_str.trim().is_empty() || !exe.exists() {
            return Err("无法定位当前程序可执行文件，取消注册开机自启计划任务。".to_string());
        }
        // 安全铁律：仅允许受系统 ACL 保护的 Program Files 目录注册 /RL HIGHEST 管理员自启任务，彻底堵死可写路径 LPE
        if !crate::killswitch::is_protected_program_files_exe(&exe_str) {
            return Err(
                "安全拦截：为防止本地提权风险，仅允许安装于受系统保护的 Program Files 目录时注册管理员开机自启；请使用官方安装包安装至默认目录。".to_string(),
            );
        }
        let xml_body = build_autostart_task_xml(&exe_str);
        // UTF-16LE BOM 落盘临时 XML，确保中文路径与 Windows schtasks /XML 100% 兼容，用完即删零残留
        let tmp_xml = std::env::temp_dir().join(format!(
            "fd-autostart-task-{}-{}.xml",
            std::process::id(),
            crate::state::now_epoch_ms()
        ));
        let mut utf16_bytes = Vec::with_capacity(2 + xml_body.len() * 2);
        utf16_bytes.extend_from_slice(&[0xFF, 0xFE]);
        for u in xml_body.encode_utf16() {
            utf16_bytes.extend_from_slice(&u.to_le_bytes());
        }
        crate::config::ensure_no_reparse_point_in_path(&tmp_xml, "写入开机自启临时 XML 失败")?;
        {
            use std::io::Write;
            let mut f = fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&tmp_xml)
                .map_err(|e| format!("创建开机自启临时 XML 失败: {e}"))?;
            f.write_all(&utf16_bytes)
                .map_err(|e| format!("写入开机自启临时 XML 失败: {e}"))?;
            let _ = f.sync_all();
        }

        let tmp_xml_str = tmp_xml.to_string_lossy().to_string();
        let out = crate::config::system_command("schtasks")
            .creation_flags(CREATE_NO_WINDOW)
            .args([
                "/Create",
                "/F",
                "/TN",
                AUTOSTART_TASK_NAME,
                "/XML",
                &tmp_xml_str,
            ])
            .output();
        let _ = fs::remove_file(&tmp_xml);
        let out = out.map_err(|e| format!("调用 schtasks 注册开机自启失败: {e}"))?;
        if !out.status.success() {
            let stderr = decode_windows_cmd_output(&out.stderr);
            let stdout = decode_windows_cmd_output(&out.stdout);
            return Err(format!(
                "注册 Windows 管理员开机自启计划任务失败（请确认以管理员权限运行）: {} {}",
                stderr.trim(),
                stdout.trim()
            ));
        }
        // 同步清除管理员侧「用户已主动关闭自启」意图标记（同时顺手清理旧版 32 位 WOW6432Node 残留，避免视图分裂）
        if let Ok((reg_key, _)) =
            RegKey::predef(winreg::enums::HKEY_LOCAL_MACHINE).create_subkey(r"Software\FD Claude Guard")
        {
            let _ = reg_key.set_value("AutoStartOptOut", &0u32);
        }
        if let Ok(wow_key) = RegKey::predef(winreg::enums::HKEY_LOCAL_MACHINE)
            .open_subkey_with_flags(r"Software\WOW6432Node\FD Claude Guard", KEY_WRITE)
        {
            let _ = wow_key.delete_value("AutoStartOptOut");
        }
        Ok(())
    } else {
        let out = crate::config::system_command("schtasks")
            .creation_flags(CREATE_NO_WINDOW)
            .args(["/Delete", "/F", "/TN", AUTOSTART_TASK_NAME])
            .output()
            .map_err(|e| format!("调用 schtasks 删除开机自启任务失败: {e}"))?;
        // 仅当任务确实已不存在（Query 退出码非 0）才视为删除成功，避免禁用/失效路径任务因权限不足删除失败却报假成功
        if !out.status.success() {
            let still_exists = crate::config::system_command("schtasks")
                .creation_flags(CREATE_NO_WINDOW)
                .args(["/Query", "/TN", AUTOSTART_TASK_NAME])
                .output()
                .map(|q| q.status.success())
                .unwrap_or(true);
            if still_exists {
                let stderr = decode_windows_cmd_output(&out.stderr);
                return Err(format!("删除开机自启计划任务失败: {}", stderr.trim()));
            }
        }
        // 写入受管理员 ACL 保护的持久意图标记，确保后续手工双击新版安装包选择「先卸载旧版」时绝不复活用户已禁用的自启任务
        if let Ok((reg_key, _)) =
            RegKey::predef(winreg::enums::HKEY_LOCAL_MACHINE).create_subkey(r"Software\FD Claude Guard")
        {
            let _ = reg_key.set_value("AutoStartOptOut", &1u32);
        }
        Ok(())
    }
}

#[cfg(not(windows))]
pub fn sync_windows_autostart_task(_enable: bool) -> Result<(), String> {
    Ok(())
}

/// 真实查询 Windows 管理员开机自启计划任务是否已注册、处于启用态且指向有效可执行文件（防禁用态/失效旧路径假绿）
#[cfg(windows)]
pub fn is_windows_autostart_task_enabled() -> bool {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let Ok(out) = crate::config::system_command("schtasks")
        .creation_flags(CREATE_NO_WINDOW)
        .args(["/Query", "/TN", AUTOSTART_TASK_NAME, "/XML"])
        .output()
    else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    let xml = decode_windows_cmd_output(&out.stdout);
    if !autostart_task_xml_is_enabled(&xml) {
        return false;
    }
    match extract_task_xml_command_path(&xml) {
        Some(cmd_path) => std::path::Path::new(&cmd_path).exists(),
        None => false,
    }
}

#[cfg(not(windows))]
pub fn is_windows_autostart_task_enabled() -> bool {
    false
}

/// 100% 只读扫描 Windows 开机启动项（Run 注册表含 StartupApproved 禁用位、用户与公共 Startup 目录、计划任务、MSIX StartupTask、Clash verge.yaml）
/// 铁律：绝不修改、禁用或删除用户的任何启动项，仅如实汇报顺序竞争风险
pub fn audit_windows_startup_items(guard_boot_enabled: bool) -> StartupAuditReport {
    // 并发检测 Clash 与 Claude 自启，且全量计划任务枚举最多执行一次并共享结果，消除双次串行 PowerShell 扫描
    let (clash_source, claude_enabled) = std::thread::scope(|s| {
        let clash_fast = s.spawn(detect_clash_autostart_fast);
        let claude_fast = s.spawn(detect_claude_autostart_fast);
        let clash_fast_res = clash_fast.join().unwrap_or(None);
        let claude_fast_res = claude_fast.join().unwrap_or(false);

        if clash_fast_res.is_some() && claude_fast_res {
            return (clash_fast_res, true);
        }

        // 仅当至少一方尚未在快速路径（verge.yaml / Run 注册表 / MSIX / 精确任务名）命中时，才执行唯一一次计划任务全量枚举
        let boot_tasks = enumerate_enabled_boot_scheduled_tasks();
        let clash_src = clash_fast_res.or_else(|| {
            if matches_scheduled_task_lines(&boot_tasks, &["clash-verge", "clash verge"]) {
                Some("scheduled_task")
            } else {
                None
            }
        });
        let claude_on = claude_fast_res
            || matches_scheduled_task_lines(&boot_tasks, &["claude"]);
        (clash_src, claude_on)
    });
    let clash_enabled = clash_source.is_some();

    let entries = vec![
        StartupEntry {
            app: "FD Claude Guard".into(),
            enabled: guard_boot_enabled,
            risk_level: if guard_boot_enabled {
                "ok".into()
            } else {
                "neutral".into()
            },
            detail: if guard_boot_enabled {
                "已通过 Windows 高权限计划任务注册开机自启（开机自动护航）".into()
            } else {
                "当前未注册开机自启任务，建议在上方开启以提供开机防裸奔护航".into()
            },
        },
        StartupEntry {
            app: "Clash Verge Rev".into(),
            enabled: clash_enabled,
            risk_level: if clash_enabled {
                "ok".into()
            } else {
                "warn".into()
            },
            detail: match clash_source {
                Some("scheduled_task") => {
                    "已通过 Windows 计划任务开启开机自启，有助于确保代理早于应用就绪".into()
                }
                Some(_) => "已开启开机自启，有助于确保代理早于应用就绪".into(),
                None => "未检测到 Clash Verge 开机自启，开机后请先启动代理再打开 Claude".into(),
            },
        },
        StartupEntry {
            app: "Claude Desktop".into(),
            enabled: claude_enabled,
            risk_level: if claude_enabled {
                "warn".into()
            } else {
                "ok".into()
            },
            detail: if claude_enabled {
                "风险提示：检测到 Claude 已设开机自启！若早于 Clash 虚拟网卡启动，开机前 5 秒可能裸奔直连；我们绝不擅自删除你的启动项，建议手动关闭".into()
            } else {
                "未发现 Claude 开机自启项，无开机抢跑裸奔风险".into()
            },
        },
    ];

    StartupAuditReport {
        entries,
        claude_autostart_risk: claude_enabled,
    }
}

/// 快速路径检测 Clash Verge 开机自启（零 PowerShell：<30ms）
fn detect_clash_autostart_fast() -> Option<&'static str> {
    // 1. 读取 Clash Verge verge.yaml 的 enable_auto_launch
    if let Some(dir) = clash_verge_config_dir() {
        let verge_yaml = dir.join("verge.yaml");
        if let Ok(content) = fs::read_to_string(verge_yaml) {
            for line in content.lines() {
                let trimmed = line.trim();
                if let Some(val) = trimmed.strip_prefix("enable_auto_launch:") {
                    if val.trim().eq_ignore_ascii_case("true") {
                        return Some("verge_yaml");
                    }
                }
            }
        }
    }

    // 2. 只读扫描 Run 注册表与用户 Startup 目录
    if has_startup_match(&["clash-verge", "clash verge"]) {
        return Some("registry_or_folder");
    }

    // 3. 精确查询 Clash Verge 常见管理员自启计划任务名（<20ms，无需启动 PowerShell）
    if detect_exact_scheduled_task_names(&["Clash Verge (Admin)", "Clash Verge"]) {
        return Some("scheduled_task");
    }

    None
}

/// 快速路径检测 Claude Desktop 开机自启（Run 注册表 + Startup 目录 + MSIX StartupTask，零 PowerShell：<10ms）
fn detect_claude_autostart_fast() -> bool {
    if has_startup_match(&["claude"]) {
        return true;
    }
    detect_msix_claude_startup_task()
}

fn matches_scheduled_task_lines(lines: &[String], keywords: &[&str]) -> bool {
    for line in lines {
        let lower = line.trim().to_lowercase();
        if lower.is_empty() || is_self_guard_startup_entry(&lower) {
            continue;
        }
        if keywords.iter().any(|k| lower.contains(k)) {
            return true;
        }
    }
    false
}

#[cfg(windows)]
fn detect_exact_scheduled_task_names(exact_names: &[&str]) -> bool {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    for task_name in exact_names {
        if let Ok(out) = crate::config::system_command("schtasks")
            .creation_flags(CREATE_NO_WINDOW)
            .args(["/Query", "/TN", task_name, "/XML"])
            .output()
        {
            if out.status.success() {
                let xml = decode_windows_cmd_output(&out.stdout);
                if parse_schtasks_xml_autostart_enabled(&xml) {
                    return true;
                }
            }
        }
    }
    false
}

#[cfg(not(windows))]
fn detect_exact_scheduled_task_names(_exact_names: &[&str]) -> bool {
    false
}

#[cfg(windows)]
fn enumerate_enabled_boot_scheduled_tasks() -> Vec<String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    // 通用只读枚举所有非系统（排除 \Microsoft\*）且非禁用的计划任务（显式设置 UTF-8 编码防止中文任务名或路径乱码）
    let ps_script = "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; \
        Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskPath -notlike '\\Microsoft\\*' -and $_.State -ne 'Disabled' } | ForEach-Object { \
            $hasBoot = ($_.Triggers | Where-Object { $_.CimClass.CimClassName -match 'LogonTrigger|BootTrigger' -and $_.Enabled -ne $false }).Count -gt 0; \
            if ($hasBoot) { \
                $acts = ($_.Actions | ForEach-Object { \"$($_.Execute) $($_.Arguments)\" }) -join ' '; \
                Write-Output (\"$($_.TaskName) | $acts\").ToLowerInvariant() \
            } \
        }";
    if let Ok(out) = crate::config::system_command("powershell")
        .creation_flags(CREATE_NO_WINDOW)
        .args(["-NoProfile", "-NonInteractive", "-Command", ps_script])
        .output()
    {
        if out.status.success() {
            return decode_windows_cmd_output(&out.stdout)
                .lines()
                .map(|l| l.trim().to_string())
                .filter(|l| !l.is_empty())
                .collect();
        }
    }
    Vec::new()
}

#[cfg(not(windows))]
fn enumerate_enabled_boot_scheduled_tasks() -> Vec<String> {
    Vec::new()
}

/// 解析 Windows 计划任务导出的 XML：确认任务存在登录/开机触发器且未处于禁用状态
pub fn parse_schtasks_xml_autostart_enabled(xml: &str) -> bool {
    let compact: String = xml
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .to_ascii_lowercase();
    if !compact.contains("<logontrigger") && !compact.contains("<boottrigger") {
        return false;
    }
    // `<Settings>` 中 `<Enabled>false</Enabled>` 表示整个任务已禁用
    if let Some(settings_start) = compact.find("<settings>") {
        if let Some(settings_end) = compact[settings_start..].find("</settings>") {
            let settings_blk = &compact[settings_start..settings_start + settings_end];
            if settings_blk.contains("<enabled>false</enabled>") {
                return false;
            }
        }
    }
    // 若存在触发器，至少有一个 LogonTrigger/BootTrigger 未显式 `<Enabled>false</Enabled>`
    for tag in ["<logontrigger", "<boottrigger"] {
        let mut search_from = 0usize;
        while let Some(rel) = compact[search_from..].find(tag) {
            let start = search_from + rel;
            let close_tag = if tag == "<logontrigger" {
                "</logontrigger>"
            } else {
                "</boottrigger>"
            };
            let end = compact[start..]
                .find(close_tag)
                .map(|e| start + e)
                .unwrap_or(compact.len());
            let trig_blk = &compact[start..end];
            if !trig_blk.contains("<enabled>false</enabled>") {
                return true;
            }
            search_from = end;
        }
    }
    false
}

/// 判断启动项名称/命令是否属于本工具自身（防止开启 FD Claude Guard 自启后被误报为 Claude Desktop 自启）
fn is_self_guard_startup_entry(text_lower: &str) -> bool {
    if text_lower.contains("fd-claude-guard")
        || text_lower.contains("fd claude guard")
        || text_lower.contains("fdclaudeguard")
        || text_lower.contains("fdtools")
    {
        return true;
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(stem) = exe.file_stem().and_then(|s| s.to_str()) {
            let stem_lower = stem.to_lowercase();
            if stem_lower.len() >= 4 && text_lower.contains(&stem_lower) {
                return true;
            }
        }
    }
    false
}

/// 纯函数：判断注册表 Run 项的名称或解码后的命令行值是否命中目标关键字（自动排除本工具自身）
pub(crate) fn matches_startup_run_entry(
    raw_name: &str,
    decoded_val: &str,
    keywords: &[&str],
) -> bool {
    let name = raw_name.to_lowercase();
    let val = decoded_val.to_lowercase();
    if is_self_guard_startup_entry(&name) || is_self_guard_startup_entry(&val) {
        return false;
    }
    keywords.iter().any(|k| name.contains(k) || val.contains(k))
}

/// 判断 StartupApproved 注册表二进制值是否被用户禁用（Windows 规范：首字节为奇数如 0x03/0x07 表示已禁用，偶数为启用）
#[cfg(windows)]
fn is_startup_approved_disabled(hive: winreg::HKEY, subkey: &str, value_name: &str) -> bool {
    use winreg::RegKey;
    let Ok(key) = RegKey::predef(hive).open_subkey(subkey) else {
        return false;
    };
    let Ok(raw) = key.get_raw_value(value_name) else {
        return false;
    };
    raw.bytes.first().map(|&b| b % 2 == 1).unwrap_or(false)
}

#[cfg(windows)]
fn has_startup_match(keywords: &[&str]) -> bool {
    use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
    use winreg::RegKey;

    let run_pairs = [
        (
            HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
        ),
        (
            HKEY_LOCAL_MACHINE,
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
        ),
        (
            HKEY_LOCAL_MACHINE,
            r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32",
        ),
    ];
    for (hive, run_subkey, approved_subkey) in run_pairs {
        if let Ok(key) = RegKey::predef(hive).open_subkey(run_subkey) {
            for (raw_name, raw_val) in key.enum_values().flatten() {
                let decoded_val = key
                    .get_value::<String, _>(&raw_name)
                    .ok()
                    .unwrap_or_else(|| {
                        if matches!(
                            raw_val.vtype,
                            winreg::enums::REG_SZ | winreg::enums::REG_EXPAND_SZ
                        ) {
                            crate::killswitch::decode_reg_sz_utf16le(&raw_val.bytes)
                        } else {
                            String::new()
                        }
                    });
                if matches_startup_run_entry(&raw_name, &decoded_val, keywords) {
                    // 遵循 Windows StartupApproved：用户在系统设置中关闭自启时首字节为奇数，视为已禁用
                    if is_startup_approved_disabled(hive, approved_subkey, &raw_name) {
                        continue;
                    }
                    return true;
                }
            }
        }
    }

    let mut startup_dirs: Vec<(winreg::HKEY, std::path::PathBuf)> = Vec::new();
    if let Some(cfg_dir) = dirs::config_dir() {
        startup_dirs.push((
            HKEY_CURRENT_USER,
            cfg_dir
                .join("Microsoft")
                .join("Windows")
                .join("Start Menu")
                .join("Programs")
                .join("Startup"),
        ));
    }
    if let Ok(prog_data) = std::env::var("ProgramData") {
        startup_dirs.push((
            HKEY_LOCAL_MACHINE,
            std::path::PathBuf::from(prog_data)
                .join("Microsoft")
                .join("Windows")
                .join("Start Menu")
                .join("Programs")
                .join("Startup"),
        ));
    }
    for (hive, startup_dir) in startup_dirs {
        if let Ok(entries) = fs::read_dir(startup_dir) {
            for entry in entries.flatten() {
                let raw_fname = entry.file_name().to_string_lossy().to_string();
                let fname = raw_fname.to_lowercase();
                if is_self_guard_startup_entry(&fname) {
                    continue;
                }
                if keywords.iter().any(|k| fname.contains(k)) {
                    if is_startup_approved_disabled(
                        hive,
                        r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder",
                        &raw_fname,
                    ) {
                        continue;
                    }
                    return true;
                }
            }
        }
    }

    false
}

#[cfg(not(windows))]
fn has_startup_match(_keywords: &[&str]) -> bool {
    false
}

/// 只读检查 Windows MSIX StartupTask 注册表状态（State == 2 表示用户已启用）
#[cfg(windows)]
fn detect_msix_claude_startup_task() -> bool {
    use winreg::enums::HKEY_CURRENT_USER;
    use winreg::RegKey;

    let base = r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\SystemAppData";
    let Ok(root) = RegKey::predef(HKEY_CURRENT_USER).open_subkey(base) else {
        return false;
    };

    for pkg in root.enum_keys().flatten() {
        let lower = pkg.to_lowercase();
        if !lower.contains("claude") && !lower.contains("anthropic") {
            continue;
        }
        if let Ok(pkg_key) = root.open_subkey(&pkg) {
            for task in pkg_key.enum_keys().flatten() {
                if let Ok(task_key) = pkg_key.open_subkey(&task) {
                    if let Ok(state) = task_key.get_value::<u32, _>("State") {
                        // Windows StartupTask State: 2 = Enabled, 4 = EnabledByPolicy
                        if state == 2 || state == 4 {
                            return true;
                        }
                    }
                }
            }
        }
    }
    false
}

#[cfg(not(windows))]
fn detect_msix_claude_startup_task() -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batch3_startup_audit_excludes_fd_claude_guard_display_and_product_names() {
        assert!(is_self_guard_startup_entry("fd claude guard"));
        assert!(is_self_guard_startup_entry("fd-claude-guard"));
        assert!(is_self_guard_startup_entry(r"c:\program files\fd claude guard\fd-claude-guard.exe --autostart"));
        assert!(!is_self_guard_startup_entry(r"c:\users\u\appdata\local\anthropicclaude\claude.exe"));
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
    fn schtasks_xml_utf16le_bom_bytes_decode_and_parse_without_false_negative() {
        let xml = build_autostart_task_xml(r"C:\用户\测试\Clash Verge\clash-verge.exe");
        let mut raw_utf16le = Vec::with_capacity(2 + xml.len() * 2);
        raw_utf16le.extend_from_slice(&[0xFF, 0xFE]);
        for u in xml.encode_utf16() {
            raw_utf16le.extend_from_slice(&u.to_le_bytes());
        }

        // 反向证伪：直接 from_utf8_lossy 解码 UTF-16LE BOM 字节会夹杂 \0，导致标签与路径解析彻底失败
        let wrong = String::from_utf8_lossy(&raw_utf16le);
        assert!(!parse_schtasks_xml_autostart_enabled(&wrong));
        assert!(extract_task_xml_command_path(&wrong).is_none());

        // 正确路径：统一经 decode_windows_cmd_output 解码后无损还原中文路径并检出登录触发器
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
        // 真实 CP936/GBK 字节："错误: 拒绝访问。\r\n以太网"
        let gbk: Vec<u8> = [
            &[0xB4u8, 0xED, 0xCE, 0xF3][..], // 错误
            b": ",
            &[0xBE, 0xDC, 0xBE, 0xF8, 0xB7, 0xC3, 0xCE, 0xCA], // 拒绝访问
            &[0xA1, 0xA3],                                     // 。
            b"\r\n",
            &[0xD2, 0xD4, 0xCC, 0xAB, 0xCD, 0xF8], // 以太网
        ]
        .concat();

        // 反向证伪：裸 from_utf8_lossy 必然产生 U+FFFD 乱码
        let wrong = String::from_utf8_lossy(&gbk);
        assert!(wrong.contains('\u{FFFD}'));
        assert!(!wrong.contains("拒绝访问"));

        let decoded = decode_windows_bytes_with_code_page(&gbk, 936);
        assert_eq!(decoded, "错误: 拒绝访问。\r\n以太网");

        let oem_cp = unsafe { windows_sys::Win32::Globalization::GetOEMCP() };
        if oem_cp == 936 {
            assert_eq!(decode_windows_cmd_output(&gbk), "错误: 拒绝访问。\r\n以太网");
        }
    }

    #[test]
    fn startup_run_reg_sz_utf16le_bytes_match_without_debug_or_utf8_bug() {
        let cmdline = r#""C:\Users\张三\AppData\Local\Programs\Clash Verge\clash-verge.exe" --silent"#;
        let raw_utf16le: Vec<u8> = cmdline
            .encode_utf16()
            .chain(std::iter::once(0u16))
            .flat_map(|w| w.to_le_bytes())
            .collect();

        // 反向证伪 1：裸 from_utf8_lossy 会夹杂 \0，在值名不含关键字时彻底漏检
        let wrong_utf8 = String::from_utf8_lossy(&raw_utf16le);
        assert!(!matches_startup_run_entry("MyProxyLauncher", &wrong_utf8, &["clash"]));
        // 反向证伪 2：旧实现 format!("{:?}", RegValue) 只输出字节数组表示，同样彻底漏检
        let wrong_debug = format!("RegValue {{ bytes: {:?}, vtype: REG_SZ }}", raw_utf16le);
        assert!(!matches_startup_run_entry("MyProxyLauncher", &wrong_debug, &["clash"]));

        // 正确 UTF-16LE 解码：无损还原含中文路径并命中关键字，同时排除本工具自身
        let decoded = crate::killswitch::decode_reg_sz_utf16le(&raw_utf16le);
        assert_eq!(decoded, cmdline);
        assert!(matches_startup_run_entry("MyProxyLauncher", &decoded, &["clash"]));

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
    fn decode_windows_cmd_output_handles_utf16le_without_bom() {
        let raw_no_bom: Vec<u8> = "Active=TRUE|Rule=FDClaudeGuard\0"
            .encode_utf16()
            .flat_map(|w| w.to_le_bytes())
            .collect();
        assert!(std::str::from_utf8(&raw_no_bom).unwrap().contains('\0'));
        assert_eq!(decode_windows_cmd_output(&raw_no_bom), "Active=TRUE|Rule=FDClaudeGuard");
        // 含低字节为 0x00 的高频汉字（一 U+4E00、最 U+6700）与末尾 NUL 同样无损还原
        let cjk_no_bom: Vec<u8> = "一条最新规则: Active=TRUE|Rule=FDClaudeGuard\0"
            .encode_utf16()
            .flat_map(|w| w.to_le_bytes())
            .collect();
        assert_eq!(
            decode_windows_cmd_output(&cjk_no_bom),
            "一条最新规则: Active=TRUE|Rule=FDClaudeGuard"
        );
    }
}
