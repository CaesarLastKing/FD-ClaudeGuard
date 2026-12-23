; FD Claude Guard NSIS Install & Uninstall Hook
; 1. 安装前自动结束运行中实例，并检测静默卸载历史 currentUser（%LOCALAPPDATA%\FD Claude Guard）残留，避免双份共存
; 2. 安装完成后自动跳过等待页、将全部桌面/开始菜单快捷方式统一指向免 UAC 启动器 fd-launcher.exe 并刷新图标缓存
; 3. 仅在真正卸载（$UpdateMode <> 1）时清理防火墙守护规则、计划任务与指向 fd-launcher.exe 的快捷方式，确保卸载零残留

Var FDInstallDone

; GUI 安装结束回调：Tauri 默认 Finish 页勾选「创建桌面快捷方式」时会在 NSIS_HOOK_POSTINSTALL 之后才执行 CreateOrUpdateDesktopShortcut
; （会把目标写回 fd-claude-guard.exe）。此处仅在本次安装实际完成后，就地将桌面 .lnk 目标切为 fd-launcher.exe 并保留原 AppUserModelId 与主程序图标。
Function .onGUIEnd
  ${If} $FDInstallDone == "1"
    SetShellVarContext all
    GetFullPathName $6 "$INSTDIR"
    StrLen $7 "$PROGRAMFILES64\"
    StrCpy $8 "$6" $7
    StrLen $9 "$PROGRAMFILES32\"
    StrCpy $R0 "$6" $9
    ${If} $6 != ""
      ${If} $8 == "$PROGRAMFILES64\"
      ${OrIf} $R0 == "$PROGRAMFILES32\"
        ${If} ${FileExists} "$6\fd-launcher.exe"
        ${AndIf} ${FileExists} "$DESKTOP\FD Claude Guard.lnk"
          !insertmacro ComHlpr_CreateInProcInstance ${CLSID_ShellLink} ${IID_IShellLink} r0 ""
          ${If} $0 P<> 0
            ${IUnknown::QueryInterface} $0 '("${IID_IPersistFile}",.r1)'
            ${If} $1 P<> 0
              ${IPersistFile::Load} $1 '("$DESKTOP\FD Claude Guard.lnk", ${STGM_READWRITE}).r2'
              ${If} $2 >= 0
                ${IShellLink::SetPath} $0 '(w "$6\fd-launcher.exe")'
                ${IShellLink::SetIconLocation} $0 '(w "$6\fd-claude-guard.exe", 0)'
                ${IPersistFile::Save} $1 '("$DESKTOP\FD Claude Guard.lnk",1)'
              ${EndIf}
              ${IUnknown::Release} $1 ""
            ${EndIf}
            ${IUnknown::Release} $0 ""
          ${EndIf}
          System::Call 'shell32::SHChangeNotify(i 0x08000000, i 0, i 0, i 0)'
        ${EndIf}
      ${EndIf}
    ${EndIf}
  ${EndIf}
FunctionEnd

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
    ; 先静默结束可能仍在运行的旧实例，随后重定向回受系统 ACL 保护的 Program Files 目录（绝不对用户可控旧路径执行删除）
    nsExec::ExecToStack '"$SYSDIR\taskkill.exe" /F /T /IM fd-claude-guard.exe'
    Pop $0
    Pop $1
    nsExec::ExecToStack '"$SYSDIR\taskkill.exe" /F /T /IM fd-launcher.exe'
    Pop $0
    Pop $1
    Sleep 400
    StrCpy $INSTDIR "$PROGRAMFILES64\FD Claude Guard"
    ; P0 关键：Tauri v2 模板在调用 NSIS_HOOK_PREINSTALL 之前已先执行过 SetOutPath $INSTDIR，
    ; 改写 $INSTDIR 后必须立刻重设 SetOutPath，确保后续 File 指令将二进制与 sidecar 写入受保护目标目录；
    ; 红队安全加固：管理员安装器绝不对任意用户可控的旧 $5 路径执行 Delete / RMDir（杜绝祖先目录 Junction / TOCTOU 任意文件删除 LPE）。
    SetOutPath "$INSTDIR"
  ${EndIf}

  ; 先静默结束可能仍在运行的旧实例（含旧版 currentUser 与 perMachine 实例及残留启动器），防止文件占用或单实例锁冲突
  nsExec::ExecToStack '"$SYSDIR\taskkill.exe" /F /T /IM fd-claude-guard.exe'
  Pop $0
  Pop $1
  nsExec::ExecToStack '"$SYSDIR\taskkill.exe" /F /T /IM fd-launcher.exe'
  Pop $0
  Pop $1
  Sleep 400

  ; 显式切至 current 用户上下文，清理旧版 currentUser 模式的快捷方式与 HKCU 卸载注册表项
  ; 绝对红线（封堵 LPE 与 TOCTOU 攻击）：管理员安装器不再对用户可写目录 %LOCALAPPDATA%\FD Claude Guard 执行任何 Delete/RMDir，
  ; 旧版 currentUser 二进制进程已在上方结束、入口快捷方式与卸载注册表项在下方清除，原目录残留文件留着无害且彻底消除 TOCTOU 窗口。
  SetShellVarContext current
  ; 仅删除用户目录【根部】固定文件名的单个 .lnk：DeleteFile 作用于符号链接时删除的是链接本身、不会穿透到目标，且路径不经过任何用户可控子目录，故无 Junction 穿越风险。
  ; 严禁对 $SMPROGRAMS\FD Claude Guard\ 等用户可写子目录做 Delete/RMDir（检查与删除非原子，TOCTOU 可被换成 Junction）；该旧子目录快捷方式改由普通权限的 fd-launcher.exe 首次启动时清理。
  Delete "$DESKTOP\FD Claude Guard.lnk"
  Delete "$SMPROGRAMS\FD Claude Guard.lnk"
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
  ; 已存在的桌面/开始菜单快捷方式（全新安装与覆盖升级均适用，含旧版自定义目录迁回 Program Files 场景）统一刷新为指向免 UAC 启动器 fd-launcher.exe：
  ; 主程序已运行时启动器直接触发唤醒事件零 UAC 唤出控制台，未运行时再由启动器 ShellExecute 走正常 UAC；图标沿用主程序并保留 AppUserModelId（开始屏幕磁贴随 .lnk 同步生效）
  ${If} $6 != ""
    StrCpy $R1 "$6\fd-claude-guard.exe"
    ${If} ${FileExists} "$6\fd-launcher.exe"
      StrCpy $R1 "$6\fd-launcher.exe"
    ${EndIf}
    ${If} ${FileExists} "$DESKTOP\FD Claude Guard.lnk"
      CreateShortCut "$DESKTOP\FD Claude Guard.lnk" "$R1" "" "$6\fd-claude-guard.exe" 0
      !insertmacro SetLnkAppUserModelId "$DESKTOP\FD Claude Guard.lnk"
    ${EndIf}
    ${If} ${FileExists} "$SMPROGRAMS\FD Claude Guard.lnk"
      CreateShortCut "$SMPROGRAMS\FD Claude Guard.lnk" "$R1" "" "$6\fd-claude-guard.exe" 0
      !insertmacro SetLnkAppUserModelId "$SMPROGRAMS\FD Claude Guard.lnk"
    ${EndIf}
    ${If} $AppStartMenuFolder != ""
    ${AndIf} ${FileExists} "$SMPROGRAMS\$AppStartMenuFolder\FD Claude Guard.lnk"
      CreateShortCut "$SMPROGRAMS\$AppStartMenuFolder\FD Claude Guard.lnk" "$R1" "" "$6\fd-claude-guard.exe" 0
      !insertmacro SetLnkAppUserModelId "$SMPROGRAMS\$AppStartMenuFolder\FD Claude Guard.lnk"
    ${EndIf}
  ${EndIf}
  StrCpy $FDInstallDone "1"
  ; 安装进度条完成后自动跳到「安装完成」页，不再停留在 Completed 界面多点一次 Next
  SetAutoClose true
  ; 安装或覆盖升级完成后主动通知 Windows Shell 刷新桌面/任务栏图标缓存
  System::Call 'shell32::SHChangeNotify(i 0x08000000, i 0, i 0, i 0)'
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  nsExec::ExecToStack '"$SYSDIR\taskkill.exe" /F /T /IM fd-claude-guard.exe'
  Pop $0
  Pop $1
  nsExec::ExecToStack '"$SYSDIR\taskkill.exe" /F /T /IM fd-launcher.exe'
  Pop $0
  Pop $1
  Sleep 500
  ${If} $UpdateMode <> 1
    ; 删除自启任务前先通过 Registry64 视图记录其是否已被用户手动设为 Disabled，防止手工双击新版安装包选择「安装前先卸载旧版」时因 WoW64 视图分裂丢失禁用意图
    nsExec::ExecToStack `"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "$$t = Get-ScheduledTask -TaskName FDClaudeGuard_AutoStart -ErrorAction SilentlyContinue; if ($$t -and $$t.State -eq 'Disabled') { try { $$base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64); $$sub = $$base.CreateSubKey('Software\FD Claude Guard'); $$sub.SetValue('AutoStartOptOut', 1, [Microsoft.Win32.RegistryValueKind]::DWord); $$sub.Close(); $$base.Close() } catch {} }"`
    Pop $0
    Pop $1
    ; 识别是否由跨版本安装器触发的「升级/降级前先卸旧」（祖先进程为不同版本的 FD Claude Guard*setup*.exe）：
    ; 同版本安装包维护页选择「卸载」时 Tauri 模板不传 /UPDATE 且父进程版本号与当前 ${VERSION} 相同，必须执行全量清理；
    ; 仅当祖先安装器版本明确与当前已安装版本 ${VERSION} 不同（跨版本先卸旧）时才保留用户 statusLine 并跳过清理
    nsExec::ExecToStack `"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "try { $$cur = ('${VERSION}' -replace '^v','').Trim(); if ($$cur -match '^(\d+\.\d+\.\d+)\.0$$') { $$cur = $$Matches[1] }; $$p = Get-CimInstance Win32_Process -Filter ('ProcessId=' + $$PID); for ($$i = 0; $$i -lt 3 -and $$p; $$i++) { $$ppid = $$p.ParentProcessId; if (-not $$ppid) { break }; $$p = Get-CimInstance Win32_Process -Filter ('ProcessId=' + $$ppid); if ($$p -and $$p.Name -match '(?i)fd.*claude.*guard.*setup.*\.exe' -and $$p.ExecutablePath) { $$vi = (Get-Item -LiteralPath $$p.ExecutablePath -ErrorAction SilentlyContinue).VersionInfo; $$pv = ''; if ($$vi) { if ($$vi.ProductVersion) { $$pv = $$vi.ProductVersion.Trim() } elseif ($$vi.FileVersion) { $$pv = $$vi.FileVersion.Trim() } }; $$pv = ($$pv -replace '^v',''); if ($$pv -match '^(\d+\.\d+\.\d+)\.0$$') { $$pv = $$Matches[1] }; if ($$pv -and $$cur -and ($$pv -ne $$cur)) { exit 1 }; exit 0 } } } catch {}; exit 0"`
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

!macro NSIS_HOOK_POSTUNINSTALL
  ; Tauri 默认卸载仅清理目标为 fd-claude-guard.exe 的快捷方式；
  ; 因安装阶段已将快捷方式统一指向免 UAC 启动器 fd-launcher.exe，此处在真正卸载时补齐 Unpin 与清理，杜绝卸载后遗留死链
  ${If} $UpdateMode <> 1
    SetShellVarContext all
    ${If} $AppStartMenuFolder != ""
      !insertmacro IsShortcutTarget "$SMPROGRAMS\$AppStartMenuFolder\${PRODUCTNAME}.lnk" "$INSTDIR\fd-launcher.exe"
      Pop $0
      ${If} $0 = 1
        !insertmacro UnpinShortcut "$SMPROGRAMS\$AppStartMenuFolder\${PRODUCTNAME}.lnk"
        Delete "$SMPROGRAMS\$AppStartMenuFolder\${PRODUCTNAME}.lnk"
        RMDir "$SMPROGRAMS\$AppStartMenuFolder"
      ${EndIf}
    ${EndIf}
    !insertmacro IsShortcutTarget "$SMPROGRAMS\${PRODUCTNAME}.lnk" "$INSTDIR\fd-launcher.exe"
    Pop $0
    ${If} $0 = 1
      !insertmacro UnpinShortcut "$SMPROGRAMS\${PRODUCTNAME}.lnk"
      Delete "$SMPROGRAMS\${PRODUCTNAME}.lnk"
    ${EndIf}
    !insertmacro IsShortcutTarget "$DESKTOP\${PRODUCTNAME}.lnk" "$INSTDIR\fd-launcher.exe"
    Pop $0
    ${If} $0 = 1
      !insertmacro UnpinShortcut "$DESKTOP\${PRODUCTNAME}.lnk"
      Delete "$DESKTOP\${PRODUCTNAME}.lnk"
    ${EndIf}
  ${EndIf}
!macroend
