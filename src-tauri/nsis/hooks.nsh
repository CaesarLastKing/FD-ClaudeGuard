; FD Claude Guard NSIS Install & Uninstall Hook
; 1. 安装前自动结束运行中实例，并检测静默卸载历史 currentUser（%LOCALAPPDATA%\FD Claude Guard）残留，避免双份共存
; 2. 安装完成后自动跳过等待页并刷新图标缓存
; 3. 仅在真正卸载（$UpdateMode <> 1）时清理防火墙守护规则与计划任务，确保卸载后网络恢复正常

!macro NSIS_HOOK_PREINSTALL
  ; 锁死受系统 ACL 保护的默认安装目录（不允许自定义用户可写目录，彻底根除 /RL HIGHEST 自启 LPE 攻击面）
  GetFullPathName $5 "$INSTDIR"
  StrLen $7 "$PROGRAMFILES64\"
  StrCpy $8 "$5" $7
  StrLen $9 "$PROGRAMFILES32\"
  StrCpy $R0 "$5" $9
  ${If} $8 != "$PROGRAMFILES64\"
  ${AndIf} $R0 != "$PROGRAMFILES32\"
    ; Tauri Updater 被动更新模式 ($PassiveMode == 1) 下静默切换不弹阻塞窗
    ${If} $PassiveMode <> 1
      MessageBox MB_OK|MB_ICONSTOP "安全限制：FD Claude Guard 仅允许安装于受系统保护的 Program Files 目录（$PROGRAMFILES64\FD Claude Guard），不支持自定义目录。安装器已自动切换回默认受保护目录。" /SD IDOK
    ${EndIf}
    ; 先静默结束可能仍在运行的旧实例后再安全清理旧非法目录下的主程序三件套（先校验非 NTFS Junction 且绝不 RMDir /r）
    nsExec::ExecToStack '"$SYSDIR\taskkill.exe" /F /T /IM fd-claude-guard.exe'
    Pop $0
    Pop $1
    Sleep 400
    StrCpy $INSTDIR "$PROGRAMFILES64\FD Claude Guard"
    ; P0 关键：Tauri v2 模板在调用 NSIS_HOOK_PREINSTALL 之前已先执行过 SetOutPath $INSTDIR，
    ; 改写 $INSTDIR 后必须立刻重设 SetOutPath，确保后续 File 指令将二进制与 sidecar 写入受保护目标目录；
    ; 红队安全加固：管理员安装器绝不对任意用户可控的旧 $5 路径执行 Delete / RMDir（杜绝祖先目录 Junction / TOCTOU 任意文件删除 LPE）。
    SetOutPath "$INSTDIR"
  ${EndIf}

  ; 先静默结束可能仍在运行的旧实例（含旧版 currentUser 与 perMachine 实例），防止文件占用或单实例锁冲突
  nsExec::ExecToStack '"$SYSDIR\taskkill.exe" /F /T /IM fd-claude-guard.exe'
  Pop $0
  Pop $1
  Sleep 400

  ; 显式切至 current 用户上下文，安全清理历史 currentUser 模式（%LOCALAPPDATA%\FD Claude Guard）残留
  ; 绝对红线（封堵 LPE 与 Junction 攻击）：管理员安装器严禁执行用户可写目录中的 uninstall.exe，严禁对用户目录使用 RMDir /r！
  SetShellVarContext current
  System::Call 'kernel32::GetFileAttributesW(w "$LOCALAPPDATA\FD Claude Guard") i .r2'
  ${If} $2 <> -1
    IntOp $2 $2 & 0x0400
    ${If} $2 = 0
      Delete "$LOCALAPPDATA\FD Claude Guard\fd-claude-guard.exe"
      Delete "$LOCALAPPDATA\FD Claude Guard\fd-quota-bridge.exe"
      Delete "$LOCALAPPDATA\FD Claude Guard\uninstall.exe"
      RMDir "$LOCALAPPDATA\FD Claude Guard"
    ${EndIf}
  ${EndIf}
  ; 清理可能残留的旧 currentUser 桌面/开始菜单快捷方式与 HKCU 卸载注册表项（均禁 RMDir /r）
  Delete "$DESKTOP\FD Claude Guard.lnk"
  Delete "$SMPROGRAMS\FD Claude Guard.lnk"
  System::Call 'kernel32::GetFileAttributesW(w "$SMPROGRAMS\FD Claude Guard") i .r2'
  ${If} $2 <> -1
    IntOp $2 $2 & 0x0400
    ${If} $2 = 0
      Delete "$SMPROGRAMS\FD Claude Guard\FD Claude Guard.lnk"
      RMDir "$SMPROGRAMS\FD Claude Guard"
    ${EndIf}
  ${EndIf}
  DeleteRegKey HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\FD Claude Guard"
  DeleteRegKey HKCU "Software\FD Claude Guard"
  DeleteRegKey HKCU "Software\fdtools\FD Claude Guard"
  ; 严格恢复 perMachine 所需的 all 上下文，避免影响后续新版安装目录与公共快捷方式写入
  SetShellVarContext all
!macroend

!macro NSIS_HOOK_POSTINSTALL
  ; 仅当安装目录位于受系统 ACL 保护的 Program Files 目录时才注册 /RL HIGHEST 高权限登录自启任务（彻底封堵 LPE）
  GetFullPathName $6 "$INSTDIR"
  StrLen $7 "$PROGRAMFILES64\"
  StrCpy $8 "$6" $7
  StrLen $9 "$PROGRAMFILES32\"
  StrCpy $R0 "$6" $9
  ${If} $6 != ""
    ${If} $8 == "$PROGRAMFILES64\"
    ${OrIf} $R0 == "$PROGRAMFILES32\"
      ; 统一探测现有自启任务与用户关闭意图（0=全新首次安装可默认开启，1=已启用需刷新，2=已被用户禁用/曾主动关闭绝不复活）：
      ; 必须显式打开 Registry64 视图读取 64 位 HKLM\Software\FD Claude Guard\AutoStartOptOut（消除 32 位 NSIS WoW64 重定向分裂）
      nsExec::ExecToStack `"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "$$t = Get-ScheduledTask -TaskName FDClaudeGuard_AutoStart -ErrorAction SilentlyContinue; if ($$t) { if ($$t.State -ne 'Disabled') { exit 1 } else { exit 2 } }; try { $$rk = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64).OpenSubKey('Software\FD Claude Guard'); if ($$rk -and ($$rk.GetValue('AutoStartOptOut', 0) -eq 1)) { $$rk.Close(); exit 2 }; if ($$rk) { $$rk.Close() } } catch {}; $$cfgPath = Join-Path $$env:USERPROFILE '.fd-claude-guard\config.json'; if (Test-Path $$cfgPath) { $$item = Get-Item -LiteralPath $$cfgPath -Force -ErrorAction SilentlyContinue; if ($$item -and -not $$item.LinkType) { try { $$cfg = Get-Content -LiteralPath $$cfgPath -Raw -Encoding UTF8 | ConvertFrom-Json; if (($$cfg.bootStart -eq $$false) -or ($$cfg.boot_start -eq $$false)) { exit 2 } } catch {} } }; exit 0"`
      Pop $0
      Pop $1
      StrCpy $2 0
      ${If} $0 == 1
        StrCpy $2 1
      ${ElseIf} $0 == 0
        ${If} $UpdateMode <> 1
          StrCpy $2 1
        ${EndIf}
      ${EndIf}
      ${If} $2 == 1
        nsExec::ExecToStack '"$SYSDIR\schtasks.exe" /Create /F /SC ONLOGON /RL HIGHEST /TN "FDClaudeGuard_AutoStart" /TR "\"$6\fd-claude-guard.exe\" --autostart"'
        Pop $0
        Pop $1
        ; 关闭 schtasks 默认电池禁启、拔电强杀与 72h 超时终止，避免笔记本拔电或长开机时误杀护航进程
        nsExec::ExecToStack '"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "$$s = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Seconds 0); Set-ScheduledTask -TaskName FDClaudeGuard_AutoStart -Settings $$s | Out-Null"'
        Pop $0
        Pop $1
      ${EndIf}
    ${EndIf}
  ${EndIf}
  ; 若覆盖升级时已存在旧桌面/开始菜单快捷方式（含旧版自定义目录迁回 Program Files 场景），刷新指向当前受保护主程序并保留 AppUserModelId
  ${If} $UpdateMode == 1
  ${AndIf} $6 != ""
    ${If} ${FileExists} "$DESKTOP\FD Claude Guard.lnk"
      CreateShortCut "$DESKTOP\FD Claude Guard.lnk" "$6\fd-claude-guard.exe"
      !insertmacro SetLnkAppUserModelId "$DESKTOP\FD Claude Guard.lnk"
    ${EndIf}
    ${If} ${FileExists} "$SMPROGRAMS\FD Claude Guard.lnk"
      CreateShortCut "$SMPROGRAMS\FD Claude Guard.lnk" "$6\fd-claude-guard.exe"
      !insertmacro SetLnkAppUserModelId "$SMPROGRAMS\FD Claude Guard.lnk"
    ${EndIf}
  ${EndIf}
  ; 安装进度条完成后自动跳到「安装完成」页，不再停留在 Completed 界面多点一次 Next
  SetAutoClose true
  ; 安装或覆盖升级完成后主动通知 Windows Shell 刷新桌面/任务栏图标缓存
  System::Call 'shell32::SHChangeNotify(i 0x08000000, i 0, i 0, i 0)'
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  nsExec::ExecToStack '"$SYSDIR\taskkill.exe" /F /T /IM fd-claude-guard.exe'
  Pop $0
  Pop $1
  Sleep 500
  ${If} $UpdateMode <> 1
    ; 删除自启任务前先通过 Registry64 视图记录其是否已被用户手动设为 Disabled，防止手工双击新版安装包选择「安装前先卸载旧版」时因 WoW64 视图分裂丢失禁用意图
    nsExec::ExecToStack `"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "$$t = Get-ScheduledTask -TaskName FDClaudeGuard_AutoStart -ErrorAction SilentlyContinue; if ($$t -and $$t.State -eq 'Disabled') { try { $$base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64); $$sub = $$base.CreateSubKey('Software\FD Claude Guard'); $$sub.SetValue('AutoStartOptOut', 1, [Microsoft.Win32.RegistryValueKind]::DWord); $$sub.Close(); $$base.Close() } catch {} }"`
    Pop $0
    Pop $1
    ; 识别是否由新版安装器触发的「升级前先卸旧」（祖先进程含 FD Claude Guard*setup*.exe）：
    ; 升级场景下保留用户 Claude Code statusLine 配置且不弹卸载提示，仅真正卸载时执行全量清理
    nsExec::ExecToStack `"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "try { $$p = Get-CimInstance Win32_Process -Filter ('ProcessId=' + $$PID); for ($$i = 0; $$i -lt 3 -and $$p; $$i++) { $$ppid = $$p.ParentProcessId; if (-not $$ppid) { break }; $$p = Get-CimInstance Win32_Process -Filter ('ProcessId=' + $$ppid); if ($$p -and $$p.Name -match '(?i)fd.*claude.*guard.*setup.*\.exe') { exit 1 } } } catch {}; exit 0"`
    Pop $R9
    Pop $1
    ${If} $R9 <> 1
      ; 被动卸载模式（/P）与静默模式（/S）下不弹阻塞确认窗
      ${If} $PassiveMode <> 1
        MessageBox MB_OK|MB_ICONINFORMATION "卸载提示：卸载 FD Claude 安全启动器将同步清空防火墙守护规则、还原 Claude Code 额度桥接与开机自启计划任务，确保卸载后网络与 CLI 状态栏恢复正常。" /SD IDOK
      ${EndIf}
      ; 卸载删除 fd-quota-bridge.exe 前，若主程序位于受保护的 Program Files 目录，调用内置无窗 --uninstall-cleanup 安全还原 ~/.claude/settings.json 的 statusLine
      GetFullPathName $6 "$INSTDIR"
      StrLen $7 "$PROGRAMFILES64\"
      StrCpy $8 "$6" $7
      StrLen $9 "$PROGRAMFILES32\"
      StrCpy $R0 "$6" $9
      ${If} $6 != ""
        ${If} $8 == "$PROGRAMFILES64\"
        ${OrIf} $R0 == "$PROGRAMFILES32\"
          ${If} ${FileExists} "$6\fd-claude-guard.exe"
            nsExec::ExecToStack '"$6\fd-claude-guard.exe" --uninstall-cleanup'
            Pop $0
            Pop $1
          ${EndIf}
        ${EndIf}
      ${EndIf}
      nsExec::ExecToStack '"$SYSDIR\netsh.exe" advfirewall firewall delete rule name="FDClaudeGuard_KillSwitch_BlockOut"'
      Pop $0
      Pop $1
      nsExec::ExecToStack '"$SYSDIR\netsh.exe" advfirewall firewall delete rule name="FDClaudeGuard_KillSwitch_BlockOut_NativeHost"'
      Pop $0
      Pop $1
      nsExec::ExecToStack '"$SYSDIR\netsh.exe" advfirewall firewall delete rule name="FDClaudeGuard_KillSwitch_BlockOut_Cli"'
      Pop $0
      Pop $1
      nsExec::ExecToStack '"$SYSDIR\netsh.exe" advfirewall firewall delete rule name="FDClaudeGuard_KillSwitch_BlockOut_CoworkSvc"'
      Pop $0
      Pop $1
      nsExec::ExecToStack '"$SYSDIR\netsh.exe" advfirewall firewall delete rule name="FDClaudeGuard_KillSwitch_BlockOut_Helper"'
      Pop $0
      Pop $1
      nsExec::ExecToStack '"$SYSDIR\netsh.exe" advfirewall firewall delete rule name="FDClaudeGuard_KillSwitch_BlockOut_AnthropicCIDR"'
      Pop $0
      Pop $1
      nsExec::ExecToStack '"$SYSDIR\netsh.exe" advfirewall firewall delete rule name="FDClaudeGuard_KillSwitch_WakeWindow"'
      Pop $0
      Pop $1
      nsExec::ExecToStack '"$SYSDIR\netsh.exe" advfirewall firewall delete rule name="FDClaudeGuard_KillSwitch_WakeWindow_NativeHost"'
      Pop $0
      Pop $1
      nsExec::ExecToStack '"$SYSDIR\netsh.exe" advfirewall firewall delete rule name="FDClaudeGuard_KillSwitch_WakeWindow_Cli"'
      Pop $0
      Pop $1
      nsExec::ExecToStack '"$SYSDIR\netsh.exe" advfirewall firewall delete rule name="FDClaudeGuard_KillSwitch_WakeWindow_CoworkSvc"'
      Pop $0
      Pop $1
      nsExec::ExecToStack '"$SYSDIR\netsh.exe" advfirewall firewall delete rule name="FDClaudeGuard_KillSwitch_WakeWindow_Helper"'
      Pop $0
      Pop $1
      nsExec::ExecToStack '"$SYSDIR\netsh.exe" advfirewall firewall delete rule name="FDClaudeGuard_KillSwitch_WakeWindow_AnthropicCIDR"'
      Pop $0
      Pop $1
      nsExec::ExecToStack '"$SYSDIR\netsh.exe" advfirewall firewall delete rule name="FDClaudeGuard_KillSwitch_WakePreBlock_Helper"'
      Pop $0
      Pop $1
      nsExec::ExecToStack '"$SYSDIR\netsh.exe" advfirewall firewall delete rule name="FDClaudeGuard_KillSwitch_Probe"'
      Pop $0
      Pop $1
      nsExec::ExecToStack '"$SYSDIR\netsh.exe" advfirewall firewall delete rule name="FDGuard_Block_Claude_Out"'
      Pop $0
      Pop $1
      ; R2-P0-1 / P0-3：必须使用 NSIS 反引号包裹命令，避免单引号内 '' 词法分裂导致参数截断与栈失衡；按统一前缀通配清理所有多路径动态哈希防火墙规则（FDClaudeGuard_KillSwitch_*_<hash8>）
      nsExec::ExecToStack `"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -WindowStyle Hidden -Command "Get-NetFirewallRule -DisplayName 'FDClaudeGuard_KillSwitch_*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue"`
      Pop $0
      Pop $1
      nsExec::ExecToStack '"$SYSDIR\schtasks.exe" /Delete /F /TN "FDClaudeGuard_FirewallHelper"'
      Pop $0
      Pop $1
      nsExec::ExecToStack '"$SYSDIR\schtasks.exe" /Delete /F /TN "FDClaudeGuard_AutoStart"'
      Pop $0
      Pop $1
    ${EndIf}
  ${EndIf}
!macroend
