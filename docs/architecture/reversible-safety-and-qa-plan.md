# 系统修改风险审计、三层可逆安全网与发布门禁基线

> 状态：已落地并过 Gate 0~5 验收（始于 `v0.2.8`）。目标：宿主与 Clash 改写**可精准撤回**，异常态提供**无门槛一键救网**，发版受 6 道硬门禁管控。

## 一、断网根因实证（2026-11-25 现场）

| 探针 | 实测结论 | 工程推论 |
| :--- | :--- | :--- |
| 物理网卡 `以太网` IPv4 DNS | 残留 `{127.0.0.1}`（关 TUN 后解析 `www.baidu.com` 连接重置，100% 断网） | Clash TUN 异常退出/被强杀时未还原 DHCP；改用路由器网关解析即秒通 |
| `Tcpip6\Parameters\DisabledComponents` | 原值 `8`（非空） | 禁盲写/盲删，改前必快照原值 `Option<u32>` |
| 非交互提权边界 | 非管理员 `Set-DnsClientServerAddress` 报 `PermissionDenied` | 管理员直调原生命令，非管理员明示权限不足禁静默吞错 |

- **根本禁令**：旧代码 `taskkill /F /IM clash-verge.exe` 会跳过 Clash 退出清理钩子致物理网卡永久锁死 `127.0.0.1`——**彻底废除对 `clash-verge.exe` 的硬杀**。

## 二、全仓 10 类持久化写操作与精准撤回矩阵

| 级别 | 写操作 | 破坏风险 | 治本 / 精准撤回方案 |
| :---: | :--- | :--- | :--- |
| **P0** | 1. 强杀 Clash Verge | 残留 `127.0.0.1` DNS / 悬空 `ProxyEnable=1` 全断网 | **废除 `taskkill /F`**；开 TUN 用 Mihomo `PATCH /configs` + 写 `verge.yaml` 热生效；缺服务仅引导官方安装 |
| **P0** | 2. 禁用 IPv6 + `DisabledComponents` | 破坏教育网/IPv6 专线/NAS/企业 VPN | 快照各物理网卡 `InterfaceIndex`/`ms_tcpip6` 与 `DisabledComponents` 原值；撤回逐卡 `Enable-NetAdapterBinding` 并还原/删除原键 |
| **P0** | 3. Defender 熔断规则 & 计划任务 | 退出/卸载后规则永久阻断 Claude 出网 | 纳入急救与全撤必清项，同时移除 `FDClaudeGuard_FirewallHelper`；NSIS 卸载钩子兜底清理 `FDClaudeGuard_KillSwitch_*` |
| **P1** | 4. Clash 配置（`Script.js`/`profiles.yaml`/`clash-verge.yaml`/`verge.yaml`） | 覆盖用户脚本、残留策略组；整文件回滚会抹掉新订阅 | **First-Write-Wins 基线 + 精准去痕**（禁整覆 `profiles.yaml`）：原无 `Script.js` 则删并仅移除 `uid: Script`，原有则还原；仅删 `selected` 中 `Claude-Fixed` 与注入规则块后 `PUT /configs` 热重载，**100% 保留后续新增订阅** |
| **P1** | 5. 浏览器 `WebRtcIPHandling` 策略 | 显示「由你的组织管理」且影响 WebRTC 语音/会议 | 快照 Chrome/Edge 原值 `Option<String>`；撤回恢复或删键值（空键一并清） |
| **P1** | 6. WinINET / 环境变量 / `settings.json` | 影响 `git`/`npm`/`pip` 原代理或致悬空端口断网 | 快照每个被改环境变量、WinINET 与 `settings.json` 原 `env`；单项可还原，急救可关悬空 `ProxyEnable` |
| **P2** | 7. 系统定位 & `lfsvc` 服务 | 影响天气/地图/自动时区 | 快照 3 处 `ConsentStore\location`（`HKLM`/`HKCU`/`NonPackaged`）与 `lfsvc` 原启动类型（通常 `3=Manual`），撤回逐一还原 |
| **免新增** | 8. Claude 目录清理 / 9. 死 DNS 恢复 DHCP / 10. `w32tm /resync` | — | 8 复用原子 ZIP 快照还原；9 为纠错不撤回成 `127.0.0.1`（日志留旧值）；10 幂等校准无需撤回 |

## 三、三层可逆安全网

1. **基线快照（First-Write-Wins）**：落盘 `~/.fd-claude-guard/system-baseline.json`（临时文件原子重命名，纳入脱敏诊断包）；已有 `original` 绝不覆盖，按 `touchedByGuard` 仅撤回本工具动过的项。
2. **两级撤回（「环境维护 → 系统改动与撤回中心」）**：
   - 6 项单项撤回（Clash 规则 / 物理网卡 IPv6 / 系统定位 / WebRTC / 系统代理与环境变量 / 防火墙与计划任务），每行展示「是否改动 / 当前 vs 原状 / 撤回按钮」。
   - **一键全撤安全逆序**：清防火墙与计划任务 → 剥离 Clash `Claude-Fixed` 并热重载 → 还原代理/环境变量 → 恢复 IPv6 → 恢复定位与 `lfsvc` → 恢复 WebRTC；每步独立 `Result` 容错并输出逐项回执。
3. **无门槛「一键网络急救」（不锁付费墙）**：入口位于「环境维护」顶部、未激活拦截页及死 DNS/防火墙告警区；4 步执行并现场直连验收：① 非虚拟物理网卡残留 `127.0.0.1` 按 `InterfaceIndex` 恢复 DHCP；② 悬空不可达 `WinINET ProxyEnable=1` 置 `0`；③ 清全部 `FDClaudeGuard_KillSwitch_*`；④ `ipconfig /flushdns` + 绕过代理直连探测国内连通性（`223.5.5.5` / `www.baidu.com` DNS + HTTP HEAD）。

## 四、6 道发布硬门禁（Gate 0 ~ Gate 5）

> 全量验收清单与命令详见 [`acceptance-checklist.md`](../standards/acceptance-checklist.md) 与 [`testing-standard.md`](../standards/testing-standard.md)。

- **Gate 0（写前评审）**：列清全部写操作，确保零不可逆系统改写、零强杀 Clash、敏感凭据禁裸连、关键 JSON 唯一临时文件原子写盘、高风险交互先对齐。
- **Gate 1（静态契约 + 单测）**：`npm run check:contracts` 全绿、`cargo test` 0 警告、`tsc --noEmit` 0 错、`npm test` 全过；遵循 **Bug-to-Test**（每修真机 Bug 必补复现单测）。
- **Gate 2（正向修 + 反向撤真机闭环）**：6 大可逆项逐一实测「初始态 → 正向生效 → 反向 100% 还原无残留」（重点核 Clash 撤回保留后续订阅、IPv6/定位/WebRTC/代理/防火墙零残留）。
- **Gate 3（新客户冷启动 5 项故障注入矩阵）**：

| 编号 | 破坏场景 | 必过实测结果 |
| :--- | :--- | :--- |
| **F-01** | Clash 服务模式（沙箱 `-d C:\ProgramData\clash-verge-service\...`）+ 非默认端口 `7897` + 无 `Claude-Fixed` | 命中 `%APPDATA%\io.github.clash-verge-rev.clash-verge-rev`，1 次热重载变绿 |
| **F-02** | `clash_verge_service` 未安装或已停用 | 未装时零盲装/零强杀/零雪崩，准确引导官方安装；已停安全拉起 |
| **F-03** | 物理网卡注 `127.0.0.1` + 关 TUN 复现断网 → 一键急救 | 恢复 DHCP，不开 TUN 下 `www.baidu.com` 与订阅域名解析/直连 100% 恢复 |
| **F-04** | 移除 `Claude-Fixed` + `GLOBAL=DIRECT` 跑体检 | 提示未建组走直连，绝不把 `CN` 写入海外节点缓存 |
| **F-05** | 中文网卡名（`以太网`/`WLAN`）+ 管理员/非管理员双视角 | UTF-8 零乱码；非管理员明示权限不足禁静默假成功 |

- **Gate 4（双主题交互验收）**：浅/暗主题无溢出截断、未激活态「一键网络急救」可用、撤回确认与回执完整、`console.error = 0`。
- **Gate 5（产物安全与实机冒烟）**：`.local-private\build-secrets.json` 参与构建；核版本号/体积/SHA-256、`HAS_REQUIRE_ADMIN=True`、`LEAK_OVERRIDE_PLAIN=False`；安装包真实安装走通全流程。
