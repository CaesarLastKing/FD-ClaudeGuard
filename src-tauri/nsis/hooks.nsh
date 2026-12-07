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
    ; 先静默结束可能仍在运行的旧实例后再安全清理旧非法目录下的主程序三件套（绝不整目录 RMDir /r 防误删用户文件）
    nsExec::ExecToStack 'taskkill /F /T /IM fd-claude-guard.exe'
    Pop $0
    Pop $1
    Sleep 400
    ${If} $5 != ""
    ${AndIf} ${FileExists} "$5\fd-claude-guard.exe"
      Delete "$5\fd-claude-guard.exe"
      Delete "$5\fd-quota-bridge.exe"
      Delete "$5\uninstall.exe"
      RMDir "$5"
    ${EndIf}
    StrCpy $INSTDIR "$PROGRAMFILES64\FD Claude Guard"
    ; P0 关键：Tauri v2 模板在调用 NSIS_HOOK_PREINSTALL 之前已先执行过 SetOutPath $INSTDIR，
    ; 改写 $INSTDIR 后必须立刻重设 SetOutPath，确保后续 File 指令将二进制与 sidecar 写入受保护目标目录！
    SetOutPath "$INSTDIR"
  ${EndIf}

  ; 先静默结束可能仍在运行的旧实例（含旧版 currentUser 与 perMachine 实例），防止文件占用或单实例锁冲突
  nsExec::ExecToStack 'taskkill /F /T /IM fd-claude-guard.exe'
  Pop $0
  Pop $1
  Sleep 400

  ; 显式切至 current 用户上下文，精准定位历史 currentUser 模式（%LOCALAPPDATA%\FD Claude Guard）残留
  SetShellVarContext current
  ${If} ${FileExists} "$LOCALAPPDATA\FD Claude Guard\uninstall.exe"
    nsExec::ExecToStack '"$LOCALAPPDATA\FD Claude Guard\uninstall.exe" /S _?=$LOCALAPPDATA\FD Claude Guard'
    Pop $0
    Pop $1
    Sleep 800
  ${EndIf}
  ${If} ${FileExists} "$LOCALAPPDATA\FD Claude Guard\fd-claude-guard.exe"
    RMDir /r "$LOCALAPPDATA\FD Claude Guard"
  ${EndIf}
  ${If} ${FileExists} "$LOCALAPPDATA\FD Claude Guard\uninstall.exe"
    RMDir /r "$LOCALAPPDATA\FD Claude Guard"
  ${EndIf}
  ; 清理可能残留的旧 currentUser 快捷方式与 HKCU 卸载注册表项（静默忽略不存在项）
  Delete "$SMPROGRAMS\FD Claude Guard.lnk"
  RMDir /r "$SMPROGRAMS\FD Claude Guard"
  DeleteRegKey HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\FD Claude Guard"
  DeleteRegKey HKCU "Software\FD Claude Guard"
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
  ${AndIf} $8 == "$PROGRAMFILES64\"
  ${OrIf} $R0 == "$PROGRAMFILES32\"
    ${If} $UpdateMode <> 1
      nsExec::ExecToStack 'schtasks /Create /F /SC ONLOGON /RL HIGHEST /TN "FDClaudeGuard_AutoStart" /TR "\"$6\fd-claude-guard.exe\" --autostart"'
      Pop $0
      Pop $1
      ; 关闭 schtasks 默认电池禁启、拔电强杀与 72h 超时终止，避免笔记本拔电或长开机时误杀护航进程
      nsExec::ExecToStack 'powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "$$s = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Seconds 0); Set-ScheduledTask -TaskName FDClaudeGuard_AutoStart -Settings $$s | Out-Null"'
      Pop $0
      Pop $1
    ${Else}
      ; 覆盖升级时仅当原有自启任务存在且处于启用态（State != Disabled）才刷新路径与电源策略，绝不复活用户主动禁用的自启任务（使用反引号避免 NSIS 单引号 '' 词法分裂）
      nsExec::ExecToStack `powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "$$t = Get-ScheduledTask -TaskName FDClaudeGuard_AutoStart -ErrorAction SilentlyContinue; if ($$t -and $$t.State -ne 'Disabled') { exit 0 } else { exit 1 }"`
      Pop $0
      Pop $1
      ${If} $0 == 0
        nsExec::ExecToStack 'schtasks /Create /F /SC ONLOGON /RL HIGHEST /TN "FDClaudeGuard_AutoStart" /TR "\"$6\fd-claude-guard.exe\" --autostart"'
        Pop $0
        Pop $1
        nsExec::ExecToStack 'powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "$$s = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Seconds 0); Set-ScheduledTask -TaskName FDClaudeGuard_AutoStart -Settings $$s | Out-Null"'
        Pop $0
        Pop $1
      ${EndIf}
    ${EndIf}
  ${EndIf}
  ; 若覆盖升级时已存在旧桌面/开始菜单快捷方式（含旧版自定义目录迁回 Program Files 场景），刷新指向当前受保护主程序
  ${If} $UpdateMode == 1
  ${AndIf} $6 != ""
    ${If} ${FileExists} "$DESKTOP\FD Claude Guard.lnk"
      CreateShortCut "$DESKTOP\FD Claude Guard.lnk" "$6\fd-claude-guard.exe"
    ${EndIf}
    ${If} ${FileExists} "$SMPROGRAMS\FD Claude Guard.lnk"
      CreateShortCut "$SMPROGRAMS\FD Claude Guard.lnk" "$6\fd-claude-guard.exe"
    ${EndIf}
  ${EndIf}
  ; 安装进度条完成后自动跳到「安装完成」页，不再停留在 Completed 界面多点一次 Next
  SetAutoClose true
  ; 安装或覆盖升级完成后主动通知 Windows Shell 刷新桌面/任务栏图标缓存
  System::Call 'shell32::SHChangeNotify(i 0x08000000, i 0, i 0, i 0)'
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  nsExec::ExecToStack 'taskkill /F /T /IM fd-claude-guard.exe'
  Pop $0
  Pop $1
  Sleep 500
  ${If} $UpdateMode <> 1
    ; 必须带 /SD IDOK，防止静默卸载（/S）或 PREINSTALL 卸载旧 currentUser 版时弹窗阻塞卡死整个安装流程
    MessageBox MB_OK|MB_ICONINFORMATION "卸载提示：卸载 FD Claude 安全启动器将同步清空防火墙守护规则与开机自启计划任务，确保卸载后网络恢复正常。" /SD IDOK
    nsExec::ExecToStack 'netsh advfirewall firewall delete rule name="FDClaudeGuard_KillSwitch_BlockOut"'
    Pop $0
    Pop $1
    nsExec::ExecToStack 'netsh advfirewall firewall delete rule name="FDClaudeGuard_KillSwitch_BlockOut_NativeHost"'
    Pop $0
    Pop $1
    nsExec::ExecToStack 'netsh advfirewall firewall delete rule name="FDClaudeGuard_KillSwitch_BlockOut_Cli"'
    Pop $0
    Pop $1
    nsExec::ExecToStack 'netsh advfirewall firewall delete rule name="FDClaudeGuard_KillSwitch_BlockOut_CoworkSvc"'
    Pop $0
    Pop $1
    nsExec::ExecToStack 'netsh advfirewall firewall delete rule name="FDClaudeGuard_KillSwitch_BlockOut_Helper"'
    Pop $0
    Pop $1
    nsExec::ExecToStack 'netsh advfirewall firewall delete rule name="FDClaudeGuard_KillSwitch_WakeWindow"'
    Pop $0
    Pop $1
    nsExec::ExecToStack 'netsh advfirewall firewall delete rule name="FDClaudeGuard_KillSwitch_WakeWindow_NativeHost"'
    Pop $0
    Pop $1
    nsExec::ExecToStack 'netsh advfirewall firewall delete rule name="FDClaudeGuard_KillSwitch_WakeWindow_Cli"'
    Pop $0
    Pop $1
    nsExec::ExecToStack 'netsh advfirewall firewall delete rule name="FDClaudeGuard_KillSwitch_WakeWindow_CoworkSvc"'
    Pop $0
    Pop $1
    nsExec::ExecToStack 'netsh advfirewall firewall delete rule name="FDClaudeGuard_KillSwitch_WakeWindow_Helper"'
    Pop $0
    Pop $1
    nsExec::ExecToStack 'netsh advfirewall firewall delete rule name="FDClaudeGuard_KillSwitch_WakePreBlock_Helper"'
    Pop $0
    Pop $1
    nsExec::ExecToStack 'netsh advfirewall firewall delete rule name="FDClaudeGuard_KillSwitch_Probe"'
    Pop $0
    Pop $1
    nsExec::ExecToStack 'netsh advfirewall firewall delete rule name="FDGuard_Block_Claude_Out"'
    Pop $0
    Pop $1
    ; R2-P0-1 / P0-3：必须使用 NSIS 反引号包裹命令，避免单引号内 '' 词法分裂导致参数截断与栈失衡；按统一前缀通配清理所有多路径动态哈希防火墙规则（FDClaudeGuard_KillSwitch_*_<hash8>）
    nsExec::ExecToStack `powershell -NoProfile -NonInteractive -WindowStyle Hidden -Command "Get-NetFirewallRule -DisplayName 'FDClaudeGuard_KillSwitch_*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue"`
    Pop $0
    Pop $1
    nsExec::ExecToStack 'schtasks /Delete /F /TN "FDClaudeGuard_FirewallHelper"'
    Pop $0
    Pop $1
    nsExec::ExecToStack 'schtasks /Delete /F /TN "FDClaudeGuard_AutoStart"'
    Pop $0
    Pop $1
  ${EndIf}
!macroend
