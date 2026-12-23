//! 系统层撤回的失败汇总、写后回读校验与稳定网卡标识定位（v0.5.28 A5）。

use super::obs;
use super::{
    encode_ps_utf8_base64_expr, is_allowed_rollback_env_var_name, is_current_process_elevated,
    is_safe_env_var_value, notify_windows_env_and_inet_refresh, run_ps_elevated_checked,
    should_restore_env_var_value, try_update_baseline, validate_webrtc_rollback_entry,
    AdapterIpv6State, Ipv6Baseline, LocationBaseline, SystemBaseline, WebRtcBaseline,
};
use serde_json::Value;

/// A5 纯函数：生成 IPv6 物理网卡与 `DisabledComponents` 恢复脚本。
/// 优先按稳定 `InterfaceGuid` 匹配网卡，无 GUID 时按 Base64 解码的 `Name` 匹配，不再依赖易变的 `InterfaceIndex`。
pub(crate) fn build_ipv6_restore_ps_script(v6: &Ipv6Baseline) -> String {
    let mut cmds: Vec<String> = Vec::new();
    for a in &v6.adapters {
        if !a.enabled {
            continue;
        }
        let name_expr = encode_ps_utf8_base64_expr(&a.name);
        let lookup = match a.adapter_guid.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(guid) => {
                let guid_expr = encode_ps_utf8_base64_expr(guid);
                format!(
                    "$g={guid_expr}; $n={name_expr}; $ad = Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Where-Object {{ $_.InterfaceGuid -ieq $g }} | Select-Object -First 1; if (-not $ad) {{ $ad = Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Where-Object {{ $_.Name -ieq $n }} | Select-Object -First 1 }}"
                )
            }
            None => format!(
                "$n={name_expr}; $ad = Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Where-Object {{ $_.Name -ieq $n }} | Select-Object -First 1"
            ),
        };
        cmds.push(format!(
            "& {{ {lookup}; if ($ad) {{ $ad | Enable-NetAdapterBinding -ComponentID ms_tcpip6 -Confirm:$false -ErrorAction Stop }} }}"
        ));
    }
    match v6.disabled_components {
        Some(orig) => {
            cmds.push(format!(
                "if (!(Test-Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\Tcpip6\\Parameters')) {{ New-Item -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\Tcpip6\\Parameters' -Force -ErrorAction Stop | Out-Null }}; Set-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\Tcpip6\\Parameters' -Name 'DisabledComponents' -Value {orig} -Type DWord -Force -ErrorAction Stop"
            ));
        }
        None => {
            cmds.push(
                "if (Get-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\Tcpip6\\Parameters' -Name 'DisabledComponents' -ErrorAction SilentlyContinue) { Remove-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\Tcpip6\\Parameters' -Name 'DisabledComponents' -ErrorAction Stop }".into(),
            );
        }
    }
    cmds.push("& { $ErrorActionPreference = 'Continue'; netsh interface teredo set state default 2>&1 | Out-Null; netsh interface 6to4 set state default 2>&1 | Out-Null; netsh interface isatap set state default 2>&1 | Out-Null; $global:LASTEXITCODE = 0 }".into());
    cmds.join("; ")
}

/// A5 纯函数：核验 IPv6 写后回读结果（按 GUID 优先、次选 Name 匹配，不依赖 `InterfaceIndex`）。
pub(crate) fn verify_ipv6_restored_values(
    expected: &Ipv6Baseline,
    live_adapters: &[AdapterIpv6State],
    live_disabled_components: Option<u32>,
) -> Vec<String> {
    let mut failures = Vec::new();
    for exp in &expected.adapters {
        if !exp.enabled {
            continue;
        }
        let matched = exp
            .adapter_guid
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .and_then(|g| {
                live_adapters.iter().find(|live| {
                    live.adapter_guid
                        .as_deref()
                        .is_some_and(|lg| lg.trim().eq_ignore_ascii_case(g))
                })
            })
            .or_else(|| {
                live_adapters
                    .iter()
                    .find(|live| live.name.trim().eq_ignore_ascii_case(exp.name.trim()))
            });
        match matched {
            Some(live) if live.enabled => {}
            Some(_) => failures.push(format!("物理网卡「{}」ms_tcpip6 回读仍为禁用", exp.name)),
            None => failures.push(format!("物理网卡「{}」当前未连接，接回后重试即可", exp.name)),
        }
    }
    if live_disabled_components != expected.disabled_components {
        failures.push(format!(
            "DisabledComponents 回读不匹配（期望={:?}，当前={:?}）",
            expected.disabled_components, live_disabled_components
        ));
    }
    failures
}

/// A5 纯函数：核验系统定位 4 处值写后回读结果。
pub(crate) fn verify_location_restored_values(
    expected: &LocationBaseline,
    actual_hkcu: Option<&str>,
    actual_non_packaged: Option<&str>,
    actual_hklm: Option<&str>,
    actual_lfsvc_start: Option<u32>,
) -> Vec<String> {
    let mut failures = Vec::new();
    let cmp_opt = |label: &str, exp: Option<&str>, act: Option<&str>, out: &mut Vec<String>| {
        let same = match (exp, act) {
            (Some(e), Some(a)) => e.trim().eq_ignore_ascii_case(a.trim()),
            (None, None) => true,
            _ => false,
        };
        if !same {
            out.push(format!("{label} 回读不一致（期望={exp:?}，当前={act:?}）"));
        }
    };
    cmp_opt("HKCU\\location\\Value", expected.hkcu_value.as_deref(), actual_hkcu, &mut failures);
    cmp_opt(
        "HKCU\\location\\NonPackaged\\Value",
        expected.non_packaged_value.as_deref(),
        actual_non_packaged,
        &mut failures,
    );
    cmp_opt("HKLM\\location\\Value", expected.hklm_value.as_deref(), actual_hklm, &mut failures);
    let exp_start = expected.lfsvc_start.unwrap_or(3);
    if actual_lfsvc_start != Some(exp_start) {
        failures.push(format!(
            "lfsvc\\Start 回读不一致（期望={exp_start}，当前={actual_lfsvc_start:?}）"
        ));
    }
    failures
}

/// A5 纯函数：核验 WebRTC 写后回读结果。
pub(crate) fn verify_webrtc_restored_values(
    expected: &WebRtcBaseline,
    actuals: &[(String, String, Option<String>)],
) -> Vec<String> {
    let mut failures = Vec::new();
    for exp in &expected.entries {
        let act = actuals
            .iter()
            .find(|(h, sk, _)| h == &exp.hive && sk.eq_ignore_ascii_case(&exp.subkey))
            .and_then(|(_, _, v)| v.as_deref());
        let same = match (exp.original_value.as_deref(), act) {
            (Some(e), Some(a)) => e.trim().eq_ignore_ascii_case(a.trim()),
            (None, None) => true,
            _ => false,
        };
        if !same {
            failures.push(format!(
                "{}\\{} 回读不一致（期望={:?}，当前={:?}）",
                exp.hive, exp.subkey, exp.original_value, act
            ));
        }
    }
    failures
}

/// A5 纯函数：核验系统代理与环境变量写后回读结果。
pub(crate) fn verify_sys_env_restored_values(
    expected_hkcu: &[(String, String)],
    actual_hkcu: &[(String, Option<String>)],
    expected_hklm: &[(String, String)],
    actual_hklm: &[(String, Option<String>)],
    expected_wininet: (Option<u32>, Option<&str>, Option<&str>, Option<&str>),
    actual_wininet: (Option<u32>, Option<&str>, Option<&str>, Option<&str>),
) -> Vec<String> {
    let mut failures = Vec::new();
    let check_pairs = |scope: &str,
                       exp: &[(String, String)],
                       act: &[(String, Option<String>)],
                       out: &mut Vec<String>| {
        for (k, ev) in exp {
            let av = act.iter().find(|(ak, _)| ak == k).and_then(|(_, v)| v.as_deref());
            if av != Some(ev.as_str()) {
                out.push(format!("{scope}\\{k} 回读不一致（期望={ev:?}，当前={av:?}）"));
            }
        }
    };
    check_pairs("HKCU\\Environment", expected_hkcu, actual_hkcu, &mut failures);
    check_pairs("HKLM\\Environment", expected_hklm, actual_hklm, &mut failures);
    if let Some(exp_en) = expected_wininet.0 {
        if actual_wininet.0 != Some(exp_en) {
            failures.push(format!("WinINET ProxyEnable 回读不一致（期望={exp_en}，当前={:?}）", actual_wininet.0));
        }
    }
    for (name, exp_s, act_s) in [
        ("ProxyServer", expected_wininet.1, actual_wininet.1),
        ("AutoConfigURL", expected_wininet.2, actual_wininet.2),
        ("ProxyOverride", expected_wininet.3, actual_wininet.3),
    ] {
        if let Some(es) = exp_s {
            if act_s != Some(es) {
                failures.push(format!("WinINET {name} 回读不一致（期望={es:?}，当前={act_s:?}）"));
            }
        }
    }
    failures
}

/// Windows 辅助：采集当前物理网卡 IPv6 绑定与 `DisabledComponents`（供 A4 采集与 A5 写后回读共用）
#[cfg(windows)]
pub(crate) fn probe_live_ipv6_state() -> Result<(Vec<AdapterIpv6State>, Option<u32>), String> {
    use std::os::windows::process::CommandExt;
    use winreg::enums::HKEY_LOCAL_MACHINE;
    use winreg::RegKey;

    let out = crate::config::system_command("powershell")
        .creation_flags(super::CREATE_NO_WINDOW)
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; Get-NetAdapter -Physical -ErrorAction Stop | ForEach-Object { $a = $_; $b = ($a | Get-NetAdapterBinding -ComponentID ms_tcpip6 -ErrorAction SilentlyContinue | Select-Object -First 1); if ($b) { \"$($a.ifIndex)|$($a.Name)|$($b.Enabled)|$($a.InterfaceGuid)\" } }",
        ])
        .output()
        .map_err(|e| {
            let msg = format!("启动 PowerShell 采集 IPv6 状态失败: {e}");
            obs::fail("ipv6_probe_spawn_failed", "sys_ipv6_adapters", &msg);
            msg
        })?;
    let stdout = crate::startup_audit::decode_windows_cmd_output(&out.stdout);
    let stderr = crate::startup_audit::decode_windows_cmd_output(&out.stderr);
    let adapters = super::io_strict::parse_ipv6_baseline_output(out.status.success(), &stdout, &stderr)?;
    let disabled_components: Option<u32> =
        match RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey(r"SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters") {
            Ok(k) => match k.get_value::<u32, _>("DisabledComponents") {
                Ok(v) => Some(v),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                Err(e) => return Err(format!("读取 DisabledComponents 失败: {e}")),
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(format!("打开 Tcpip6\\Parameters 注册表失败: {e}")),
        };
    Ok((adapters, disabled_components))
}

#[cfg(windows)]
fn read_optional_reg_string(hive: winreg::HKEY, subkey: &str, name: &str) -> Result<Option<String>, String> {
    use winreg::RegKey;
    match RegKey::predef(hive).open_subkey(subkey) {
        Ok(k) => match k.get_value::<String, _>(name) {
            Ok(v) => Ok(Some(v)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("读取 {subkey}\\{name} 失败: {e}")),
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("打开 {subkey} 失败: {e}")),
    }
}

#[cfg(windows)]
fn write_or_delete_hkcu_string(subkey: &str, name: &str, expected: Option<&str>) -> Result<(), String> {
    use winreg::enums::{HKEY_CURRENT_USER, KEY_SET_VALUE};
    use winreg::RegKey;
    match expected {
        Some(v) => {
            let (key, _) = RegKey::predef(HKEY_CURRENT_USER)
                .create_subkey(subkey)
                .map_err(|e| format!("打开/创建 HKCU\\{subkey} 失败: {e}"))?;
            key.set_value(name, &v.trim())
                .map_err(|e| format!("写入 HKCU\\{subkey}\\{name} 失败: {e}"))
        }
        None => match RegKey::predef(HKEY_CURRENT_USER).open_subkey_with_flags(subkey, KEY_SET_VALUE) {
            Ok(key) => match key.delete_value(name) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(format!("删除 HKCU\\{subkey}\\{name} 失败: {e}")),
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!("打开 HKCU\\{subkey} 失败: {e}")),
        },
    }
}

pub(crate) fn rollback_ipv6_inner_impl(bl: &SystemBaseline) -> Result<String, String> {
    let Some(ref v6) = bl.sys_ipv6 else {
        return Ok("本工具未修改过 IPv6，无需撤回。".into());
    };
    #[cfg(windows)]
    {
        let script = build_ipv6_restore_ps_script(v6);
        run_ps_elevated_checked(&script, "恢复物理网卡 IPv6 与 Teredo/6to4/ISATAP 原状")?;
        let (live_adapters, live_dc) = probe_live_ipv6_state()?;
        let failures = verify_ipv6_restored_values(v6, &live_adapters, live_dc);
        if !failures.is_empty() {
            let joined = failures.join("；");
            obs::fail("ipv6_rollback_verify_failed", "sys_ipv6", &joined);
            return Err(format!("IPv6 恢复后回读校验未通过（已保留基线）：{joined}"));
        }
    }
    try_update_baseline(|b| {
        if b.sys_ipv6.is_some() {
            b.sys_ipv6 = None;
            Ok(true)
        } else {
            Ok(false)
        }
    })?;
    Ok(format!(
        "已按基线恢复 {} 张物理网卡的 IPv6 绑定，并将 DisabledComponents 精确还原为 {}。",
        v6.adapters.len(),
        v6.disabled_components
            .map(|n| n.to_string())
            .unwrap_or_else(|| "未设置(已清除)".into())
    ))
}

pub(crate) fn rollback_location_inner_impl(bl: &SystemBaseline) -> Result<String, String> {
    let Some(ref loc) = bl.sys_location else {
        return Ok("本工具未修改过系统定位，无需撤回。".into());
    };
    #[cfg(windows)]
    {
        use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
        use winreg::RegKey;
        const CONSENT: &str =
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location";
        const NON_PACKAGED: &str =
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location\NonPackaged";

        let mut failures: Vec<String> = Vec::new();
        for (subkey, orig) in [(CONSENT, loc.hkcu_value.as_deref()), (NON_PACKAGED, loc.non_packaged_value.as_deref())] {
            if let Err(e) = write_or_delete_hkcu_string(subkey, "Value", orig) {
                obs::fail("registry_write_failed", "location_consent", &e);
                failures.push(e);
            }
        }
        let startup_str = match loc.lfsvc_start.unwrap_or(3) {
            2 => "Automatic",
            4 => "Disabled",
            _ => "Manual",
        };
        let validated_hklm_val: Option<&'static str> = match loc.hklm_value.as_deref() {
            Some(v) if v.trim().eq_ignore_ascii_case("Allow") => Some("Allow"),
            Some(v) if v.trim().eq_ignore_ascii_case("Deny") => Some("Deny"),
            Some(other) => {
                return Err(format!(
                    "安全拦截：system-baseline.json 包含非法的系统定位策略值 ({other})，仅允许 Allow / Deny"
                ));
            }
            None => None,
        };
        let hklm_cmd = match validated_hklm_val {
            Some(v) => format!(
                "$p='HKLM:\\{CONSENT}'; if (!(Test-Path $p)) {{ New-Item -Path $p -Force -ErrorAction Stop | Out-Null }}; Set-ItemProperty -Path $p -Name Value -Value '{v}' -Force -ErrorAction Stop"
            ),
            None => format!(
                "if (Get-ItemProperty -Path 'HKLM:\\{CONSENT}' -Name Value -ErrorAction SilentlyContinue) {{ Remove-ItemProperty -Path 'HKLM:\\{CONSENT}' -Name Value -ErrorAction Stop }}"
            ),
        };
        let script = format!("{hklm_cmd}; Set-Service -Name lfsvc -StartupType {startup_str} -ErrorAction Stop");
        if let Err(e) = run_ps_elevated_checked(&script, "恢复 Windows 系统定位与 lfsvc 服务") {
            failures.push(e);
        }
        let actual_hkcu = read_optional_reg_string(HKEY_CURRENT_USER, CONSENT, "Value")
            .unwrap_or_else(|e| { failures.push(e); None });
        let actual_np = read_optional_reg_string(HKEY_CURRENT_USER, NON_PACKAGED, "Value")
            .unwrap_or_else(|e| { failures.push(e); None });
        let actual_hklm = read_optional_reg_string(HKEY_LOCAL_MACHINE, CONSENT, "Value")
            .unwrap_or_else(|e| { failures.push(e); None });
        let actual_lfsvc = match RegKey::predef(HKEY_LOCAL_MACHINE)
            .open_subkey(r"SYSTEM\CurrentControlSet\Services\lfsvc")
            .and_then(|k| k.get_value::<u32, _>("Start"))
        {
            Ok(v) => Some(v),
            Err(e) => {
                failures.push(format!("回读 lfsvc\\Start 失败: {e}"));
                None
            }
        };
        failures.extend(verify_location_restored_values(
            loc,
            actual_hkcu.as_deref(),
            actual_np.as_deref(),
            actual_hklm.as_deref(),
            actual_lfsvc,
        ));
        if !failures.is_empty() {
            let joined = failures.join("；");
            obs::fail("location_rollback_verify_failed", "sys_location", &joined);
            return Err(format!("系统定位恢复未完全成功（已保留基线）：{joined}"));
        }
    }
    try_update_baseline(|b| {
        if b.sys_location.is_some() {
            b.sys_location = None;
            Ok(true)
        } else {
            Ok(false)
        }
    })?;
    Ok("已按基线还原 Windows 设备/用户/桌面定位权限与 lfsvc 服务原启动类型。".into())
}

/// 纯函数：生成浏览器 HKLM WebRTC 策略回滚脚本（仅在键不存在时才 `New-Item`，绝不清空已有企业/用户浏览器策略）
pub(crate) fn build_webrtc_hklm_restore_ps_script(entries: &[(&str, Option<&str>)]) -> String {
    let mut cmds = Vec::with_capacity(entries.len());
    for (canonical_subkey, original_value) in entries {
        let reg_path = format!(r"HKLM:\{canonical_subkey}");
        match original_value {
            Some(v) => cmds.push(format!(
                "if (!(Test-Path '{reg_path}')) {{ New-Item -Path '{reg_path}' -Force -ErrorAction Stop | Out-Null }}; Set-ItemProperty -Path '{reg_path}' -Name 'WebRtcIPHandling' -Value '{}' -Type String -ErrorAction Stop",
                v.trim()
            )),
            None => cmds.push(format!(
                "if (Get-ItemProperty -Path '{reg_path}' -Name 'WebRtcIPHandling' -ErrorAction SilentlyContinue) {{ Remove-ItemProperty -Path '{reg_path}' -Name 'WebRtcIPHandling' -ErrorAction Stop }}"
            )),
        }
    }
    cmds.join("; ")
}

pub(crate) fn rollback_webrtc_inner_impl(bl: &SystemBaseline) -> Result<String, String> {
    let Some(ref w) = bl.sys_webrtc else {
        return Ok("本工具未写入过浏览器 WebRTC 策略，无需撤回。".into());
    };
    #[cfg(windows)]
    {
        use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
        let mut failures: Vec<String> = Vec::new();
        let mut hklm_entries: Vec<(&'static str, Option<&str>)> = Vec::new();
        let mut validated: Vec<(&str, &'static str, Option<&str>)> = Vec::new();
        for e in &w.entries {
            let canonical_subkey =
                validate_webrtc_rollback_entry(&e.subkey, e.original_value.as_deref())?;
            validated.push((e.hive.as_str(), canonical_subkey, e.original_value.as_deref()));
            if e.hive == "HKCU" {
                if let Err(err) =
                    write_or_delete_hkcu_string(canonical_subkey, "WebRtcIPHandling", e.original_value.as_deref())
                {
                    obs::fail("registry_write_failed", "WebRtcIPHandling", &err);
                    failures.push(err);
                }
            } else if e.hive == "HKLM" {
                hklm_entries.push((canonical_subkey, e.original_value.as_deref()));
            }
        }
        if !hklm_entries.is_empty() {
            let script = build_webrtc_hklm_restore_ps_script(&hklm_entries);
            if let Err(e) = run_ps_elevated_checked(&script, "清理浏览器 WebRTC 组策略") {
                failures.push(e);
            }
        }
        let mut actuals = Vec::with_capacity(validated.len());
        for (hive, subkey, _) in validated {
            let root = if hive == "HKLM" { HKEY_LOCAL_MACHINE } else { HKEY_CURRENT_USER };
            let val = match read_optional_reg_string(root, subkey, "WebRtcIPHandling") {
                Ok(v) => v,
                Err(e) => {
                    failures.push(e);
                    None
                }
            };
            actuals.push((hive.to_string(), subkey.to_string(), val));
        }
        failures.extend(verify_webrtc_restored_values(w, &actuals));
        if !failures.is_empty() {
            let joined = failures.join("；");
            obs::fail("webrtc_rollback_verify_failed", "sys_webrtc", &joined);
            return Err(format!("WebRTC 策略恢复未完全成功（已保留基线）：{joined}"));
        }
    }
    try_update_baseline(|b| {
        if b.sys_webrtc.is_some() {
            b.sys_webrtc = None;
            Ok(true)
        } else {
            Ok(false)
        }
    })?;
    Ok("已清理/还原浏览器 WebRtcIPHandling 策略（重启浏览器后“由你的组织管理”提示将消失）。".into())
}

#[cfg(windows)]
type EnvReadbackPairs = (Vec<(String, String)>, Vec<(String, Option<String>)>);

#[cfg(windows)]
fn restore_hkcu_env_checked(
    env_bl: &super::SysEnvBaseline,
    failures: &mut Vec<String>,
) -> EnvReadbackPairs {
    use winreg::enums::{HKEY_CURRENT_USER, KEY_READ, KEY_WRITE};
    use winreg::RegKey;
    let mut expected = Vec::new();
    let mut actual = Vec::new();
    if env_bl.hkcu_env.is_empty() {
        return (expected, actual);
    }
    let key = match RegKey::predef(HKEY_CURRENT_USER).open_subkey_with_flags("Environment", KEY_READ | KEY_WRITE) {
        Ok(k) => k,
        Err(e) => {
            obs::fail("registry_open_failed", "HKCU_Environment", &e.to_string());
            failures.push(format!("打开 HKCU\\Environment 失败: {e}"));
            return (expected, actual);
        }
    };
    for (k, v) in &env_bl.hkcu_env {
        if !is_allowed_rollback_env_var_name(k) {
            continue;
        }
        if let Some(val) = v {
            let cur_live: Option<String> = match key.get_value(k) {
                Ok(s) => Some(s),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                Err(e) => {
                    failures.push(format!("读取 HKCU\\Environment\\{k} 失败: {e}"));
                    continue;
                }
            };
            if is_safe_env_var_value(val) && should_restore_env_var_value(k, val, cur_live.as_deref()) {
                expected.push((k.clone(), val.clone()));
                if let Err(e) = key.set_value(k, val) {
                    obs::fail("registry_write_failed", k, &e.to_string());
                    failures.push(format!("写入 HKCU\\Environment\\{k} 失败: {e}"));
                }
            }
        }
    }
    for (k, _) in &expected {
        let live = match key.get_value::<String, _>(k) {
            Ok(s) => Some(s),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => {
                failures.push(format!("回读 HKCU\\Environment\\{k} 失败: {e}"));
                None
            }
        };
        actual.push((k.clone(), live));
    }
    (expected, actual)
}

#[cfg(windows)]
fn restore_hklm_env_checked(
    env_bl: &super::SysEnvBaseline,
    failures: &mut Vec<String>,
) -> Result<EnvReadbackPairs, String> {
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE};
    use winreg::RegKey;
    const HKLM_ENV_PATH: &str = r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment";
    let mut expected = Vec::new();
    let mut actual = Vec::new();
    if env_bl.hklm_env.is_empty() {
        return Ok((expected, actual));
    }
    let hklm_ro = match RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(HKLM_ENV_PATH, KEY_READ) {
        Ok(ro) => Some(ro),
        Err(e) => {
            obs::fail("registry_open_failed", "HKLM_Environment(read)", &e.to_string());
            failures.push(format!("读取 HKLM\\Environment 失败: {e}"));
            None
        }
    };
    for (k, v) in &env_bl.hklm_env {
        if !is_allowed_rollback_env_var_name(k) {
            return Err(format!("安全拦截：system-baseline.json 包含非代理环境变量键名 ({k})，已拒绝提权写入 HKLM"));
        }
        if let Some(val) = v {
            if !is_safe_env_var_value(val) {
                return Err(format!("安全拦截：环境变量 {k} 原值包含非法控制字符或危险引号，已拒绝提权写入 HKLM"));
            }
            let cur_live: Option<String> = match hklm_ro.as_ref().map(|ro| ro.get_value::<String, _>(k)) {
                Some(Ok(s)) => Some(s),
                Some(Err(e)) if e.kind() == std::io::ErrorKind::NotFound => None,
                Some(Err(e)) => {
                    failures.push(format!("读取 HKLM\\Environment\\{k} 失败: {e}"));
                    continue;
                }
                None => None,
            };
            if should_restore_env_var_value(k, val, cur_live.as_deref()) {
                expected.push((k.trim().to_string(), val.clone()));
            }
        }
    }
    if !expected.is_empty() {
        let wrote_directly = is_current_process_elevated()
            && match RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(HKLM_ENV_PATH, KEY_WRITE) {
                Ok(hklm_key) => expected.iter().all(|(k, v)| hklm_key.set_value(k, v).is_ok()),
                Err(_) => false,
            };
        if !wrote_directly {
            let hklm_cmds: Vec<String> = expected
                .iter()
                .map(|(k, v)| {
                    let val_expr = encode_ps_utf8_base64_expr(v);
                    format!("Set-ItemProperty -Path 'HKLM:\\{HKLM_ENV_PATH}' -Name '{k}' -Value ({val_expr}) -ErrorAction Stop")
                })
                .collect();
            if let Err(e) = run_ps_elevated_checked(&hklm_cmds.join("; "), "恢复系统级环境变量") {
                failures.push(e);
            }
        }
        for (k, _) in &expected {
            let live = match read_optional_reg_string(HKEY_LOCAL_MACHINE, HKLM_ENV_PATH, k) {
                Ok(v) => v,
                Err(e) => { failures.push(e); None }
            };
            actual.push((k.clone(), live));
        }
    }
    Ok((expected, actual))
}

#[cfg(windows)]
fn restore_wininet_checked(
    env_bl: &super::SysEnvBaseline,
    failures: &mut Vec<String>,
) -> (Option<u32>, Option<String>, Option<String>, Option<String>) {
    use winreg::enums::{HKEY_CURRENT_USER, KEY_READ, KEY_WRITE};
    use winreg::RegKey;
    const INET_PATH: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    let need = env_bl.wininet_proxy_enable.is_some()
        || env_bl.wininet_proxy_server.is_some()
        || env_bl.wininet_auto_config_url.is_some()
        || env_bl.wininet_proxy_override.is_some();
    if !need {
        return (None, None, None, None);
    }
    let (mut en_out, mut srv_out, mut pac_out, mut ovr_out) = (None, None, None, None);
    match RegKey::predef(HKEY_CURRENT_USER).open_subkey_with_flags(INET_PATH, KEY_READ | KEY_WRITE) {
        Ok(inet) => {
            if let Some(en) = env_bl.wininet_proxy_enable {
                if let Err(e) = inet.set_value("ProxyEnable", &en) {
                    obs::fail("registry_write_failed", "ProxyEnable", &e.to_string());
                    failures.push(format!("写入 WinINET ProxyEnable 失败: {e}"));
                }
                en_out = match inet.get_value::<u32, _>("ProxyEnable") {
                    Ok(v) => Some(v),
                    Err(e) => { failures.push(format!("回读 ProxyEnable 失败: {e}")); None }
                };
            }
            for (name, exp_opt, slot) in [
                ("ProxyServer", &env_bl.wininet_proxy_server, &mut srv_out),
                ("AutoConfigURL", &env_bl.wininet_auto_config_url, &mut pac_out),
                ("ProxyOverride", &env_bl.wininet_proxy_override, &mut ovr_out),
            ] {
                if let Some(val) = exp_opt {
                    if let Err(e) = inet.set_value(name, val) {
                        obs::fail("registry_write_failed", name, &e.to_string());
                        failures.push(format!("写入 WinINET {name} 失败: {e}"));
                    }
                    *slot = match inet.get_value::<String, _>(name) {
                        Ok(v) => Some(v),
                        Err(e) => { failures.push(format!("回读 {name} 失败: {e}")); None }
                    };
                }
            }
        }
        Err(e) => {
            obs::fail("registry_open_failed", "WinINET", &e.to_string());
            failures.push(format!("打开 WinINET 注册表项失败: {e}"));
        }
    }
    (en_out, srv_out, pac_out, ovr_out)
}

pub(crate) fn rollback_sys_env_inner_impl(bl: &SystemBaseline) -> Result<String, String> {
    let Some(ref env_bl) = bl.sys_env else {
        return Ok("本工具未修改过系统代理或环境变量，无需撤回。".into());
    };
    #[cfg(windows)]
    {
        let mut failures: Vec<String> = Vec::new();
        let (expected_hkcu, actual_hkcu) = restore_hkcu_env_checked(env_bl, &mut failures);
        let (expected_hklm, actual_hklm) = restore_hklm_env_checked(env_bl, &mut failures)?;
        let (actual_en, actual_srv, actual_pac, actual_ovr) = restore_wininet_checked(env_bl, &mut failures);
        notify_windows_env_and_inet_refresh();

        failures.extend(verify_sys_env_restored_values(
            &expected_hkcu,
            &actual_hkcu,
            &expected_hklm,
            &actual_hklm,
            (
                env_bl.wininet_proxy_enable,
                env_bl.wininet_proxy_server.as_deref(),
                env_bl.wininet_auto_config_url.as_deref(),
                env_bl.wininet_proxy_override.as_deref(),
            ),
            (actual_en, actual_srv.as_deref(), actual_pac.as_deref(), actual_ovr.as_deref()),
        ));
        if !failures.is_empty() {
            let joined = failures.join("；");
            obs::fail("sys_env_rollback_verify_failed", "sys_env", &joined);
            return Err(format!("系统代理与环境变量恢复未完全成功（已保留基线）：{joined}"));
        }
    }

    if let Some(ref base_url) = env_bl.claude_settings_base_url {
        let settings_path_opt = crate::config::resolve_claude_cli_dir().map(|d| d.join("settings.json"));
        if let Some(settings_path) = settings_path_opt {
            if settings_path.exists() {
                crate::config::ensure_no_reparse_point_in_path(&settings_path, "还原 settings.json 失败")?;
                let raw = crate::account_audit::read_text_shared_strict(&settings_path)
                    .map_err(|e| format!("读取 ~/.claude/settings.json 失败，已保留基线未清空: {e}"))?;
                let mut val: Value = serde_json::from_str(raw.trim_start_matches('\u{feff}'))
                    .map_err(|e| format!("解析 ~/.claude/settings.json 失败，已保留基线未清空: {e}"))?;
                if let Some(obj) = val.as_object_mut() {
                    let env_map = obj.entry("env").or_insert_with(|| Value::Object(serde_json::Map::new()));
                    if let Some(m) = env_map.as_object_mut() {
                        let cur_val = m.get("ANTHROPIC_BASE_URL").and_then(Value::as_str);
                        if should_restore_env_var_value("ANTHROPIC_BASE_URL", base_url, cur_val) {
                            m.insert("ANTHROPIC_BASE_URL".into(), Value::String(base_url.clone()));
                        }
                    }
                }
                let pretty = serde_json::to_string_pretty(&val)
                    .map_err(|e| format!("序列化 ~/.claude/settings.json 失败: {e}"))?;
                crate::config::atomic_write_text_safe(
                    &settings_path,
                    &pretty,
                    "写回 ~/.claude/settings.json 失败，已保留基线未清空",
                )?;
            }
        }
    }

    try_update_baseline(|b| {
        if b.sys_env.is_some() {
            b.sys_env = None;
            Ok(true)
        } else {
            Ok(false)
        }
    })?;
    Ok("已按基线还原修改前的系统代理、环境变量与 Claude settings.json 原值。".into())
}

/// 提权脚本失败后对本次新建基线的处置决策
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ElevatedFailureBaselineDisposition {
    /// 确认系统仍与基线完全一致（无任何改动）→ 清除本次新建的基线
    ClearUnchanged,
    /// 已部分生效或原本就有既有基线 → 必须保留基线并提示可到清理恢复中撤回
    KeepPartiallyApplied(String),
    /// 回读核验失败 → 保守保留基线并提示可到清理恢复中撤回
    KeepReadbackFailed(String),
}

/// 纯函数：根据调用前是否已有基线与写后回读差异，决定提权失败后是否清除本次新建基线。
/// 仅当 `!had_baseline_before && readback_diffs == Ok(&[])` 时才允许清除；部分改动或回读失败均必须保留。
pub(crate) fn decide_new_baseline_after_elevated_failure(
    had_baseline_before: bool,
    readback_diffs: Result<&[String], &str>,
) -> ElevatedFailureBaselineDisposition {
    if had_baseline_before {
        return ElevatedFailureBaselineDisposition::KeepPartiallyApplied(
            "已保留既有基线，可前往「系统设置 → 清理恢复」一键撤回".into(),
        );
    }
    match readback_diffs {
        Ok([]) => ElevatedFailureBaselineDisposition::ClearUnchanged,
        Ok(diffs) => ElevatedFailureBaselineDisposition::KeepPartiallyApplied(format!(
            "检测到部分设置可能已生效（{}），已保留基线，可前往「系统设置 → 清理恢复」一键撤回",
            diffs.join("；")
        )),
        Err(reason) => ElevatedFailureBaselineDisposition::KeepReadbackFailed(format!(
            "未能回读核验当前状态（{reason}），为确保可撤回已保留基线，可前往「系统设置 → 清理恢复」查看或撤回"
        )),
    }
}

fn apply_disposition(
    disposition: ElevatedFailureBaselineDisposition,
    clear_fn: impl FnOnce(),
    base_err: String,
) -> String {
    match disposition {
        ElevatedFailureBaselineDisposition::ClearUnchanged => {
            clear_fn();
            base_err
        }
        ElevatedFailureBaselineDisposition::KeepPartiallyApplied(note)
        | ElevatedFailureBaselineDisposition::KeepReadbackFailed(note) => {
            format!("{base_err}（{note}）")
        }
    }
}

/// IPv6 禁用提权失败后的基线处置：仅当回读确认物理网卡绑定与 `DisabledComponents` 均未改动时才清除新建基线
pub fn finalize_ipv6_baseline_on_fix_failure(had_baseline_before: bool, base_err: String) -> String {
    if had_baseline_before {
        return format!("{base_err}（已保留既有基线，可前往「系统设置 → 清理恢复」一键撤回）");
    }
    #[cfg(windows)]
    let diffs_res: Result<Vec<String>, String> = match super::load_baseline_strict() {
        Ok(bl) => match bl.sys_ipv6.as_ref() {
            Some(v6) => probe_live_ipv6_state()
                .map(|(live_adapters, live_dc)| verify_ipv6_restored_values(v6, &live_adapters, live_dc)),
            None => Ok(Vec::new()),
        },
        Err(e) => Err(e),
    };
    #[cfg(not(windows))]
    let diffs_res: Result<Vec<String>, String> = Ok(Vec::new());

    let disp = decide_new_baseline_after_elevated_failure(
        had_baseline_before,
        diffs_res.as_deref().map_err(String::as_str),
    );
    apply_disposition(disp, super::clear_ipv6_baseline, base_err)
}

/// 系统定位禁用提权失败后的基线处置：仅当回读确认 HKCU/HKLM/lfsvc 均未改动时才清除新建基线
pub fn finalize_location_baseline_on_fix_failure(
    had_baseline_before: bool,
    base_err: String,
) -> String {
    if had_baseline_before {
        return format!("{base_err}（已保留既有基线，可前往「系统设置 → 清理恢复」一键撤回）");
    }
    #[cfg(windows)]
    let diffs_res: Result<Vec<String>, String> = (|| {
        use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
        use winreg::RegKey;
        const CONSENT: &str =
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location";
        const NON_PACKAGED: &str =
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location\NonPackaged";

        let bl = super::load_baseline_strict()?;
        let Some(ref loc) = bl.sys_location else {
            return Ok(Vec::new());
        };
        let actual_hkcu = read_optional_reg_string(HKEY_CURRENT_USER, CONSENT, "Value")?;
        let actual_np = read_optional_reg_string(HKEY_CURRENT_USER, NON_PACKAGED, "Value")?;
        let actual_hklm = read_optional_reg_string(HKEY_LOCAL_MACHINE, CONSENT, "Value")?;
        let actual_lfsvc = match RegKey::predef(HKEY_LOCAL_MACHINE)
            .open_subkey(r"SYSTEM\CurrentControlSet\Services\lfsvc")
        {
            Ok(k) => match k.get_value::<u32, _>("Start") {
                Ok(v) => Some(v),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                Err(e) => return Err(format!("回读 lfsvc\\Start 失败: {e}")),
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(format!("打开 lfsvc 注册表失败: {e}")),
        };
        let mut diffs = verify_location_restored_values(
            loc,
            actual_hkcu.as_deref(),
            actual_np.as_deref(),
            actual_hklm.as_deref(),
            actual_lfsvc,
        );
        if loc.lfsvc_start.is_none() && actual_lfsvc.is_none() {
            diffs.retain(|d| !d.starts_with("lfsvc\\Start"));
        }
        Ok(diffs)
    })();
    #[cfg(not(windows))]
    let diffs_res: Result<Vec<String>, String> = Ok(Vec::new());

    let disp = decide_new_baseline_after_elevated_failure(
        had_baseline_before,
        diffs_res.as_deref().map_err(String::as_str),
    );
    apply_disposition(disp, super::clear_location_baseline, base_err)
}

/// 浏览器 WebRTC 策略写入提权失败后的基线处置：仅当回读确认全部浏览器 HKCU/HKLM 均未改动时才清除新建基线
pub fn finalize_webrtc_baseline_on_fix_failure(
    had_baseline_before: bool,
    base_err: String,
) -> String {
    if had_baseline_before {
        return format!("{base_err}（已保留既有基线，可前往「系统设置 → 清理恢复」一键撤回）");
    }
    #[cfg(windows)]
    let diffs_res: Result<Vec<String>, String> = (|| {
        use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
        let bl = super::load_baseline_strict()?;
        let Some(ref w) = bl.sys_webrtc else {
            return Ok(Vec::new());
        };
        let mut actuals = Vec::with_capacity(w.entries.len());
        for e in &w.entries {
            let canonical_subkey =
                validate_webrtc_rollback_entry(&e.subkey, e.original_value.as_deref())?;
            let root = if e.hive == "HKLM" { HKEY_LOCAL_MACHINE } else { HKEY_CURRENT_USER };
            let val = read_optional_reg_string(root, canonical_subkey, "WebRtcIPHandling")?;
            actuals.push((e.hive.clone(), canonical_subkey.to_string(), val));
        }
        Ok(verify_webrtc_restored_values(w, &actuals))
    })();
    #[cfg(not(windows))]
    let diffs_res: Result<Vec<String>, String> = Ok(Vec::new());

    let disp = decide_new_baseline_after_elevated_failure(
        had_baseline_before,
        diffs_res.as_deref().map_err(String::as_str),
    );
    apply_disposition(disp, super::clear_webrtc_baseline, base_err)
}
