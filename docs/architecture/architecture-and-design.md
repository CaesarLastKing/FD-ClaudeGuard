# FD Claude 安全启动器（FD Claude Guard）产品与架构设计

> 平台：Windows 11（MSIX Claude Desktop / Claude Code CLI + Clash Verge Rev）· 技术栈：Tauri v2（Rust + React 19 + TS + Tailwind CSS v4 + Zustand + Lucide）· 主窗副标题：`Fuck Dario！！！` · UI Tokens 见 [`ui-design-system.md`](../standards/ui-design-system.md)

## 1. 五大模块与交互铁律

| 模块 | 核心职责 |
| :--- | :--- |
| **控制台** | 启动前两级三边界实测体检、修复闭环、安全启动 Claude、联动「安全守则」抽屉 |
| **节点流量** | 双 AI 节点评分与主备推荐、三档容灾切换、Claude 实时连接流 |
| **日志分析** | 毫秒级日志监听、异常置顶与归因、行号定位、与「安全守则」联动 |
| **环境维护** | 进程树雷达与强杀、污染目录原子 ZIP 备份/还原、系统撤回与网络急救、脱敏诊断包 |
| **守卫配置** | 全手动 Toggle 守护策略、开机自启与仅显悬浮窗、Clash/Claude 自启只读监测 |

- **顶栏三纯图标按钮**（主窗右上 `─ □ ✕` 左侧，`32×28px`，`gap: 6px`，详见 [`ui-design-system.md`](../standards/ui-design-system.md)）：① 售后支持（耳机，QQ `2568515327` + 激活入口）；② 桌面悬浮窗开关（四端双向同步）；③ 消息提醒开关（`Bell/BellOff`，仅静音普通预警，**熔断与防裸奔不可静音**）。
- **悬浮窗铁律（`348px` 宽）**：仅做纯状态雷达与跳转入口（不直接执行业务）；三段式结构：① 出口节点 Hero（国码徽 + 节点/IP + 3 格延迟）；② 三维微卡片（两行精炼：`日志/流量/进程`）；③ 去重动态流 + 底部主 CTA（统一 HeroUI 蓝 `#006FEE`，熔断/失效态红）。支持整卡任意位置拖拽（`>5px` 死区防误触）与零偏移贴边隐藏（`20×84px` 耳标，共享纵坐标，切换禁单帧过渡）。
- **消警闭环（禁改原始日志）**：流量异常用滚动 `12h` 窗口（支持提前标已处理，熔断中禁清零）；日志异常仅亮近 `24h`/已读游标后增量（封号残留仍为硬门禁），提供「备份并重置目录」或「标为已读（推游标）」。
- **单一主焦点按钮**：主控制台同屏仅 1 个蓝 Primary CTA（`≥2` 项未过→「一键处理全部(N)」，仅剩 1 项→单项按钮，全绿→「安全启动 Claude」）；诊断包文字链保存 `%USERPROFILE%\Desktop\FDClaudeGuard-诊断包-YYYYMMDD-HHMM.zip` 并复制脱敏上下文。
- **双引擎巡检与三档提醒**：① 毫秒事件驱动（断连/漂移/裸奔/掐流/高危日志/切网与唤醒）；② `15min` 定时巡检（外网 IP/IPv6/Fake-IP/Anthropic 状态页/NTP）；③ 梯度提醒：危急（红框脉冲 + 滑出 `4.5s` + Win11 高优通知 + 托盘闪烁，不可静音）/ 预警（微卡脉冲 2 次 + 可静音通知）/ 静默（60s 同类合并）。

## 2. 启动前体检（按操作对象零交叉划分）

### 必须项（核心硬门禁，未过锁定「安全启动」）
| 边界 | 检查项 | 查 / 修闭环 |
| :--- | :--- | :--- |
| **代理与节点**（仅动 Clash） | 1. 引擎与端口独占 `[自动]` | 查命名管道存活、`7890` 监听、无 `12334/10808/7897` 冲突；拉起 Clash 或提示关冲突进程 |
| | 2. 策略组与全家桶规则 `[向导+实测]` | 查 `Claude-Fixed`(`select`)、域名/进程规则、`ipv6: false`；写入 `profiles\Script.js` 后 API 验收 |
| | 3. 虚拟网卡 TUN `[向导+实测]` | 查 `tun.enable == true` 且 Wintun 在线；引导开 TUN/Service Mode 后实测 |
| | 4. DNS Fake-IP `[向导+实测]` | 查 `enhanced-mode == fake-ip` 且 `claude.ai` 解析落 `198.18.0.0/15`；写 DNS 段后复测 |
| | 5. 出口合规与可达 `[自动/选节点]` | 查国家白名单、IP 漂移、ASN 纯净度、`api.anthropic.com`/`claude.ai` 无状态探测；漂移切热备或重选 |
| **Windows 系统**（仅动系统） | 6. 物理网卡禁用 IPv6 `[管理员一键]` | 查 `ms_tcpip6` + `DisabledComponents` + 外网 IPv6 不可达探针；禁用后实测出网失败 |
| | 7. 系统代理与环境变量 `[自动]` | 查冲突 `HTTP(S)/ALL/NO_PROXY`、第三方 `ANTHROPIC_BASE_URL`、WinINET 一致性；备份清理（不动 Claude 目录） |
| **Claude 卫生**（仅动 Claude） | 8. 封号污染残留 `[自动]` | 查 `account_banned` 残留；杀进程 → 原子 ZIP 备份 → 清 `%APPDATA%\Claude`、`%LOCALAPPDATA%\Claude`、`~/.claude/telemetry` |
| | 9. 单号卫生锁 `[引导确认]` | 查本机 `orgId` 与绑定主号一致；禁擅删，二选一：备份纯净重置 / 二次确认换绑 |
| | 10. 官方隐私降噪与遥测 `[自动]` | 查 `~/.claude/settings.json` 降噪字段与 telemetry `0 B`；合并写入并清缓存（不动登录态/聊天） |

- **原子快照规范**：按时间戳+来源（`clean`/`pre-restore`/`manual`）命名不覆盖；还原前先建安全点，校验 0 进程、ZIP 完整与 `2×` 磁盘余量，临时目录解压校验后原子重命名，默认保留最近 10 份。
- **官方状态与诊断元数据**：拉取 `https://status.anthropic.com/api/v2/summary.json` 区分官方 529 与本地风控；脱敏打包 `system-info.txt`、`vm-info.json`、`mcp-info.json`、`supported-features-info.json` 与 `settings.json`。

### 建议优化（不阻断启动）
1. **开机启动项顺序** `[只读]`：检测 Clash/Claude/本工具自启（禁擅删），Claude 自启时标黄并跳转系统「启动应用」复扫。
2. **NTP 时钟偏差** `[管理员一键]`：校验 UTC `±30s`，超限执行 `w32tm /resync /force` 复测。
3. **防火墙 Kill Switch 权限** `[管理员一键]`：追踪 MSIX `Claude.exe`，安装免 UAC 计划任务并实测读写 `FDClaudeGuard_KillSwitch_*` 探针规则。

## 3. 守卫开关与安全阀

1. 桌面悬浮窗（默认开，四端同步）· 2. 桌面预警提醒（默认开，危急不可静音）· 3. 开机自启（默认开）+ 仅显悬浮窗（默认开）· 4. **休眠唤醒/切网 5s 预阻断**（默认开，监听 `PBT_APMSUSPEND`/`PBT_APMRESUMEAUTOMATIC` 与网卡变更，复测白名单后毫秒放行）· 5. **防裸奔接管**（默认开，未过必须项 `<100ms` 拦截 `Claude.exe`）· 6. **4 层防回传**（默认开：① Clash `DELETE /connections` + Defender 封出站；② 强杀跳过 `onQuitCleanup` + 清 `telemetry/`；③ Clash `REJECT` 第三方遥测域名；④ 监测 Chrome 桥接/`get_device_info`）· 7. **防火墙防自锁安全阀**（固定前缀 `FDClaudeGuard_KillSwitch_*`；NSIS 卸载钩子全清；「环境维护」一键清规则；退出前检出残留弹窗确认）· 8. 安全退出防呆（默认开）· 9. 24h 冷静保护（默认关）。

## 4. 双 AI 节点评估、容灾切换与安全守则联动

- **双平台无状态探测**（零 Cookie/Token，并发限流+缓存）：① Claude（`api.anthropic.com`/`claude.ai` → `Claude ✓` / `CF 403` / `禁区`，硬门禁）；② Gemini/Google（`gemini.google.com`/`generativelanguage.googleapis.com` → `Gemini ✓` / `受限` / `送中`，仅加分不阻断）；③ ASN 纯净度（`ISP 住宅/静态` vs `机房/共享`）。Mihomo 状态文案禁写“已直连”，统一用 `管道已连接 (Claude-Fixed)` / `代理引擎在线`。
- **三档容灾弹窗 4 要素**：① 故障原因；② 当前状态（防火墙/进程数）；③ 建议等待时长（抖动 `1~2min` / 同区热备清进程即切 / 跨国 `15~30min`）；④ 主按钮安全路径 + 次级始终保留「忽略风险，立即执行」。
- **守则联动**：命中高并发/`429`/套餐跳变/第三方反代/切号竞态/地区报错/Claude 自启时，自动置顶对应守则卡片「当前已触发」并推悬浮窗（全文见 [`anti-ban-playbook.md`](./anti-ban-playbook.md)）。

## 5. Claude 进程防复活押运锁（Kill-Hold）

- **全触发源**：侧栏彻底退出、「环境维护」清理/还原、「节点流量」清进程切换、紧急熔断强杀。
- **两档策略**：① **短时押运**（默认 `45s`，可选 `30/45/60s`，每拦截一次顺延 `+15s`）：`250ms` 高频盯防 `Claude.exe`/`claude.exe`/`claude-code`/`chrome-native-host`，冒头即杀；② **事务全程押运（Operation Hold）**：清理/还原/切节点/熔断未恢复期间全程锁定直至事务完成。
- **无冲突释放**：点击「安全启动 Claude」前自动释放；侧栏与悬浮窗实时展示 `盯防中 (Xs · 已拦 N 次)` 并支持手动「解除盯防」。
