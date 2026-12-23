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

/// R-P2-2 + P1-02：兜底识别无 BOM 的纯中文 UTF-16LE（例如 `"拒绝访问"` U+62D2/U+7EDD/U+8BBF/U+95EE 不含任何 `0x00` 字节），
/// 严格仅在合法 UTF-8 与严格代码页（`MB_ERR_INVALID_CHARS` 且无非法 C0 控制字符）均失败后调用，绝不误伤 CP936 繁体/GBK 或带 ANSI CSI 颜色码的文本。
fn try_decode_cjk_utf16le_no_bom(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 4 || !bytes.len().is_multiple_of(2) {
        return None;
    }
    let mut trimmed = bytes;
    while trimmed.len() >= 2 && trimmed[trimmed.len() - 2] == 0 && trimmed[trimmed.len() - 1] == 0 {
        trimmed = &trimmed[..trimmed.len() - 2];
    }
    if trimmed.len() < 4 {
        return None;
    }
    let mut units = Vec::with_capacity(trimmed.len() / 2);
    let mut cjk_count = 0usize;
    for &[lo, hi] in trimmed.as_chunks::<2>().0 {
        let u = u16::from_le_bytes([lo, hi]);
        let is_cjk = (0x4E00..=0x9FFF).contains(&u)
            || (0x3400..=0x4DBF).contains(&u)
            || (0x3000..=0x303F).contains(&u)
            || (0xFF00..=0xFFEF).contains(&u);
        let is_safe_ascii = u == 0x09 || u == 0x0A || u == 0x0D || (0x20..=0x7E).contains(&u);
        if !is_cjk && !is_safe_ascii {
            return None;
        }
        if is_cjk {
            cjk_count += 1;
        }
        units.push(u);
    }
    if cjk_count >= 2 && cjk_count * 2 >= units.len() {
        String::from_utf16(&units).ok()
    } else {
        None
    }
}

/// 校验严格代码页解码结果是否不含除 `\t`、`\n`、`\r` 及合法 ANSI CSI 转义序列起始符 `\x1B[` 以外的非法 C0 控制字符
/// （拦截 `\x00..=\x08`、`\x0B..=\x0C`、`\x0E..=\x1A`、孤立 `\x1B`、`\x1C..=\x1F`、`\x7F`，防无 BOM 中文 UTF-16LE 如 `"则"` U+5219 被 DBCS 凑字误吃）。
#[cfg(windows)]
fn has_no_illegal_c0_ctrl(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            0x1B if bytes.get(i + 1) == Some(&b'[') => {
                i += 2;
                continue;
            }
            0x00..=0x08 | 0x0B..=0x0C | 0x0E..=0x1F | 0x7F => return false,
            _ => {}
        }
        i += 1;
    }
    true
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
/// 严格优先级：空串 → UTF-16LE BOM → 含 0x00 特征无 BOM UTF-16LE → 合法 UTF-8 → 严格代码页（无非法 C0 控制字符）
/// → 纯中文无 BOM UTF-16LE 兜底 → 宽松代码页 → `from_utf8_lossy`。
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
            .filter(|s| has_no_illegal_c0_ctrl(s))
        {
            return s;
        }
    }
    if let Some(s) = try_decode_cjk_utf16le_no_bom(bytes) {
        return s;
    }
    #[cfg(windows)]
    if let Some(s) = decode_windows_bytes_mbtowc(bytes, code_page, 0) {
        return s;
    }
    #[cfg(not(windows))]
    let _ = code_page;
    String::from_utf8_lossy(bytes).into_owned()
}

/// 安全解码 Windows 原生控制台命令输出：
/// 空串 → UTF-16LE BOM → 含 0x00 特征无 BOM UTF-16LE → 合法 UTF-8 → 严格 CP_OEMCP / CP_ACP（无非法 C0 控制字符）
/// → 纯中文无 BOM UTF-16LE 兜底 → 宽松 CP_OEMCP / CP_ACP → `from_utf8_lossy`。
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
            .filter(|s| has_no_illegal_c0_ctrl(s))
            .or_else(|| {
                decode_windows_bytes_mbtowc(bytes, CP_ACP, MB_ERR_INVALID_CHARS)
                    .filter(|s| has_no_illegal_c0_ctrl(s))
            })
        {
            return s;
        }
    }
    if let Some(s) = try_decode_cjk_utf16le_no_bom(bytes) {
        return s;
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Globalization::{CP_ACP, CP_OEMCP};
        if let Some(s) = decode_windows_bytes_mbtowc(bytes, CP_OEMCP, 0)
            .or_else(|| decode_windows_bytes_mbtowc(bytes, CP_ACP, 0))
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
    // R-P2-2：`&amp;` 必须在最后反转义，防止 "&amp;lt;" 被二次解成 "<"
    let unescaped = raw
        .replace("&quot;", "\"")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&apos;", "'")
        .replace("&amp;", "&");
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
        .ok() // 取不到当前 exe 路径时按 None 处理（仅影响是否判定需要修复）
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
            crate::cmd_obs::swallow_io("startup_audit", "autostart_cleanup_legacy_run", "delete_value", run_key.delete_value(old_name));
        }
    }

    if enable {
        let exe = std::env::current_exe().map_err(|e| format!("无法获取当前程序路径: {e}"))?;
        let exe_str = exe.to_string_lossy();
        if exe_str.trim().is_empty() || !exe.exists() {
            return Err(crate::cmd_obs::err("sync_windows_autostart_task", "无法定位当前程序可执行文件，取消注册开机自启计划任务。"));
        }
        // 安全铁律：仅允许受系统 ACL 保护的 Program Files 目录注册 /RL HIGHEST 管理员自启任务，彻底堵死可写路径 LPE
        if !crate::killswitch::is_protected_program_files_exe(&exe_str) {
            return Err(crate::cmd_obs::err("sync_windows_autostart_task",
                "安全拦截：为防止本地提权风险，仅允许安装于受系统保护的 Program Files 目录时注册管理员开机自启；请使用官方安装包安装至默认目录。",
            ));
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
            crate::cmd_obs::swallow("startup_audit", "autostart_write_tmp_xml", "sync_all", f.sync_all());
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
        crate::cmd_obs::swallow_io("startup_audit", "autostart_write_tmp_xml", "remove_tmp", fs::remove_file(&tmp_xml));
        let out = out.map_err(|e| format!("调用 schtasks 注册开机自启失败: {e}"))?;
        if !out.status.success() {
            let stderr = decode_windows_cmd_output(&out.stderr);
            let stdout = decode_windows_cmd_output(&out.stdout);
            return Err(crate::cmd_obs::err("sync_windows_autostart_task", format!(
                "注册 Windows 管理员开机自启计划任务失败（请确认以管理员权限运行）: {} {}",
                stderr.trim(),
                stdout.trim()
            )));
        }
        // 同步清除管理员侧「用户已主动关闭自启」意图标记（同时顺手清理旧版 32 位 WOW6432Node 残留，避免视图分裂）
        if let Ok((reg_key, _)) =
            crate::cmd_obs::tap("startup_audit", "autostart_optout", "create_subkey", RegKey::predef(winreg::enums::HKEY_LOCAL_MACHINE).create_subkey(r"Software\FD Claude Guard"))
        {
            crate::cmd_obs::swallow_io("startup_audit", "autostart_optout_clear", "set_value", reg_key.set_value("AutoStartOptOut", &0u32));
        }
        if let Ok(wow_key) = RegKey::predef(winreg::enums::HKEY_LOCAL_MACHINE)
            .open_subkey_with_flags(r"Software\WOW6432Node\FD Claude Guard", KEY_WRITE)
        {
            crate::cmd_obs::swallow_io("startup_audit", "autostart_optout_clear", "wow_delete_value", wow_key.delete_value("AutoStartOptOut"));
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
                return Err(crate::cmd_obs::err("sync_windows_autostart_task", format!("删除开机自启计划任务失败: {}", stderr.trim())));
            }
        }
        // 写入受管理员 ACL 保护的持久意图标记，确保后续手工双击新版安装包选择「先卸载旧版」时绝不复活用户已禁用的自启任务
        if let Ok((reg_key, _)) =
            crate::cmd_obs::tap("startup_audit", "autostart_optout", "create_subkey", RegKey::predef(winreg::enums::HKEY_LOCAL_MACHINE).create_subkey(r"Software\FD Claude Guard"))
        {
            crate::cmd_obs::swallow_io("startup_audit", "autostart_optout_set", "set_value", reg_key.set_value("AutoStartOptOut", &1u32));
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

/// A8：快速路径启动项只读扫描结果（<30ms，零 PowerShell，超时慢检时完整保留）
#[derive(Debug, Clone, Default)]
pub struct FastStartupProbe {
    pub clash_source: Option<&'static str>,
    pub claude_enabled: bool,
}

/// A8：仅执行快速路径扫描（verge.yaml / Run 注册表 / Startup 目录 / MSIX / 精确任务名）
pub fn probe_windows_startup_fast() -> FastStartupProbe {
    std::thread::scope(|s| {
        let clash_fast = s.spawn(detect_clash_autostart_fast);
        let claude_fast = s.spawn(detect_claude_autostart_fast);
        let clash_source = clash_fast.join().unwrap_or_else(|_| {
            crate::cmd_obs::note("startup_audit", "detect_autostart", "clash_thread_panic", "Clash 自启探测线程 panic");
            None
        });
        let claude_enabled = claude_fast.join().unwrap_or_else(|_| {
            crate::cmd_obs::note("startup_audit", "detect_autostart", "claude_thread_panic", "Claude 自启探测线程 panic");
            false
        });
        FastStartupProbe { clash_source, claude_enabled }
    })
}

/// A8：根据快检结果与可选慢检计划任务结果构建审计报告；保留快检结果并回报未完成原因。
pub fn build_startup_audit_from_parts(
    guard_boot_enabled: bool,
    fast: &FastStartupProbe,
    slow_tasks: Result<Option<&[String]>, &str>,
) -> (StartupAuditReport, Option<String>) {
    let (clash_source, claude_enabled, incomplete_reason) = match slow_tasks {
        Ok(Some(tasks)) => {
            let clash_src = fast.clash_source.or_else(|| {
                if matches_scheduled_task_lines(tasks, &["clash-verge", "clash verge"]) {
                    Some("scheduled_task")
                } else {
                    None
                }
            });
            let claude_on = fast.claude_enabled || matches_scheduled_task_lines(tasks, &["claude"]);
            (clash_src, claude_on, None)
        }
        Ok(None) => (fast.clash_source, fast.claude_enabled, None),
        Err(reason) => (fast.clash_source, fast.claude_enabled, Some(reason.to_string())),
    };
    let clash_enabled = clash_source.is_some();

    let entries = vec![
        StartupEntry {
            app: "FD Claude Guard".into(),
            enabled: guard_boot_enabled,
            risk_level: if guard_boot_enabled { "ok".into() } else { "neutral".into() },
            detail: if guard_boot_enabled {
                "已通过 Windows 高权限计划任务注册开机自启（开机自动护航）".into()
            } else {
                "当前未注册开机自启任务，建议在上方开启以提供开机防裸奔护航".into()
            },
        },
        StartupEntry {
            app: "Clash Verge Rev".into(),
            enabled: clash_enabled,
            risk_level: if clash_enabled { "ok".into() } else { "warn".into() },
            detail: match (clash_source, incomplete_reason.as_deref()) {
                (Some("scheduled_task"), _) => "已通过 Windows 计划任务开启开机自启，有助于确保代理早于应用就绪".into(),
                (Some(_), _) => "已开启开机自启，有助于确保代理早于应用就绪".into(),
                (None, Some(r)) => format!("快速扫描未发现 Clash Verge 开机自启，计划任务全量枚举未能核验（{r}）"),
                (None, None) => "未检测到 Clash Verge 开机自启，开机后请先启动代理再打开 Claude".into(),
            },
        },
        StartupEntry {
            app: "Claude Desktop".into(),
            enabled: claude_enabled,
            risk_level: if claude_enabled || incomplete_reason.is_some() { "warn".into() } else { "ok".into() },
            detail: match (claude_enabled, incomplete_reason.as_deref()) {
                (true, _) => "风险提示：检测到 Claude 已设开机自启！若早于 Clash 虚拟网卡启动，开机前 5 秒可能裸奔直连；我们绝不擅自删除你的启动项，建议手动关闭".into(),
                (false, Some(r)) => format!("快速扫描未发现 Claude 自启，但计划任务全量枚举未能核验（{r}）"),
                (false, None) => "未发现 Claude 开机自启项，无开机抢跑裸奔风险".into(),
            },
        },
    ];

    (
        StartupAuditReport {
            entries,
            claude_autostart_risk: claude_enabled,
        },
        incomplete_reason,
    )
}

/// 100% 只读扫描 Windows 开机启动项（Run 注册表含 StartupApproved 禁用位、用户与公共 Startup 目录、计划任务、MSIX StartupTask、Clash verge.yaml）
/// 铁律：绝不修改、禁用或删除用户的任何启动项，仅如实汇报顺序竞争风险
pub fn audit_windows_startup_items(guard_boot_enabled: bool) -> StartupAuditReport {
    let fast = probe_windows_startup_fast();
    let slow = if fast.clash_source.is_some() && fast.claude_enabled {
        Ok(None)
    } else {
        enumerate_boot_scheduled_tasks_checked().map(Some)
    };
    let (report, _) = match &slow {
        Ok(Some(v)) => build_startup_audit_from_parts(guard_boot_enabled, &fast, Ok(Some(v.as_slice()))),
        Ok(None) => build_startup_audit_from_parts(guard_boot_enabled, &fast, Ok(None)),
        Err(e) => build_startup_audit_from_parts(guard_boot_enabled, &fast, Err(e.as_str())),
    };
    report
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
        if let Ok(out) = crate::cmd_obs::tap("startup_audit", "probe_scheduled_task", "schtasks_query", crate::config::system_command("schtasks")
            .creation_flags(CREATE_NO_WINDOW)
            .args(["/Query", "/TN", task_name, "/XML"])
            .output())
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

/// A8：枚举非系统启用态开机/登录计划任务，命令启动失败或返回非 0 退出码时如实返回 `Err`（禁 Fail-Open）。
#[cfg(windows)]
pub fn enumerate_boot_scheduled_tasks_checked() -> Result<Vec<String>, String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let ps_script = "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; \
        Get-ScheduledTask -ErrorAction Stop | Where-Object { $_.TaskPath -notlike '\\Microsoft\\*' -and $_.State -ne 'Disabled' } | ForEach-Object { \
            $hasBoot = ($_.Triggers | Where-Object { $_.CimClass.CimClassName -match 'LogonTrigger|BootTrigger' -and $_.Enabled -ne $false }).Count -gt 0; \
            if ($hasBoot) { \
                $acts = ($_.Actions | ForEach-Object { \"$($_.Execute) $($_.Arguments)\" }) -join ' '; \
                Write-Output (\"$($_.TaskName) | $acts\").ToLowerInvariant() \
            } \
        }";
    let out = crate::cmd_obs::tap(
        "startup_audit",
        "probe_scheduled_task",
        "powershell_enum",
        crate::config::system_command("powershell")
            .creation_flags(CREATE_NO_WINDOW)
            .args(["-NoProfile", "-NonInteractive", "-Command", ps_script])
            .output(),
    )
    .map_err(|e| format!("启动 PowerShell 枚举计划任务失败: {e}"))?;
    if !out.status.success() {
        let stderr = decode_windows_cmd_output(&out.stderr);
        let detail = stderr.trim();
        return Err(if detail.is_empty() {
            format!("PowerShell 枚举计划任务失败 (exit={})", out.status)
        } else {
            format!("PowerShell 枚举计划任务失败: {detail}")
        });
    }
    Ok(decode_windows_cmd_output(&out.stdout)
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect())
}

#[cfg(not(windows))]
pub fn enumerate_boot_scheduled_tasks_checked() -> Result<Vec<String>, String> {
    Ok(Vec::new())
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
mod tests;
