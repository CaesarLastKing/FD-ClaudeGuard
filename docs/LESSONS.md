# FDtools (FD Claude Guard) 项目专属教训库（LESSONS）

> **定位**：沉淀本项目在 Tauri + Rust + Clash Verge Rev + Claude Desktop/CLI 护航开发中的真实踩坑与架构底线（Git 跟踪，任意 worktree 可直接读取）。
> **原件保留**：完整设计反思长文见 [`design-lessons-and-reflections.md`](./architecture/design-lessons-and-reflections.md)，历史缺陷台账见 [`dev-issues-log.md`](./archive/audits/dev-issues-log.md)。

---

## 一、第三方客户端解析与状态跃迁
1. **禁止对着单态样本猜 schema**（2026-12-05）：
   - **踩坑**：曾仅凭 Free 号样本（`"u": {}`）猜测 Claude Desktop `plan-usage-history.json` 键名（`five_hour` / `5h`），漏掉真实 v2 压缩键名 `"fh"` / `"sd"`，导致纯桌面端 Pro 账号无 `sk` 时额度不更新。
   - **铁律**：解析第三方文件/日志必须标注实测样本态与未观测盲区；首次抓到新状态（如 Free→Pro、过期→重登）立即用真实字段校准解析器与单测。
2. **缓存与告警必须走查状态跃迁**：
   - **踩坑**：曾将 7 天内云端 `Free` 快照当成静态真源，同号在桌面端升级 Pro 后被旧 `Free` 缓存锁死且漏报 24h 支付敏感期；日志分析未识别后续重登恢复信号（`clearing latched session_stale_relogin` / `[remote-tools-device] authenticated`），导致历史告警持续误报。
   - **铁律**：凡涉缓存与日志告警，强制走查「`Free → 付费`（新证据戳覆盖旧快照并识别 `u:{} → fh/sd` 跃迁点亮 24h 敏窗）/ `付费 → 降级` / `异常 → 重登恢复`（自动消解旧告警）/ `纯桌面端无 CLI 凭据`」四条链路。

## 二、账户审计、防封与多端同源
3. **单一事实源（控制台与账户审计 100% 同源）**：
   - 凡在控制台与账户审计共同呈现的安全项（单号卫生锁、隐私降噪 4 项、归属地跨洲、官方端点防反代），后端强制收口到唯一共享检测与修复函数，严禁两套扫描口径。
4. **防封决策降噪与黑盒诚实度**：
   - 审计页只放直接/高频间接影响风控的指标，不把白名单 Token、MCP 数量混入制造焦虑；
   - 经验规则严禁写“必封/铁律”，按「官方红线 / 社区实证 / 经验观察窗」分级表述；未云端核验或超 7 天衰减时诚实封顶 `85` 分并标明盲区（发卡国/证件国不可查）。
5. **外连查分与 `sessionKey` 安全底线**：
   - 严禁后台定时轮询官方 `/usage` 或解密 DPAPI Cookie；`cloud_probe` 禁止 `curl.exe --location` 跟随跨站重定向，明文 `sessionKey` 与代理账密用完即焚零落盘（由 `scripts/check-contracts.mjs` 守卫）。

## 三、Windows 系统层、Clash 与可逆性
6. **编码、原子落盘与异步管道**：
   - `schtasks` / `netsh` 在中文 Windows 下必须使用 `MultiByteToWideChar(CP_ACP)` 或 UTF-8 输出编码，避免 GBK 乱码；
   - 关键配置/缓存统一使用 Win32 `MoveFileExW(REPLACE_EXISTING | WRITE_THROUGH)` 或唯一临时文件名原子替换，严禁固定 `.json.tmp` 竞态（由 `check-contracts.mjs` 守卫）；
   - Mihomo 命名管道使用异步 IOCP，防止超时阻塞线程泄漏。
7. **撤回可逆性与 First-Write-Wins**：
   - 首次系统改写前保留基线快照；CLI `statusLine` 桥接仅首次自动初始化一次，用户在「清理恢复」主动撤回后重启绝不静默写回；
   - 禁止对 `clash-verge.exe` 执行 `taskkill /F`；
   - **UTF-8 切片防 Panic**：处理含中文/Emoji 的 Clash 规则后缀（如 `,google-fixed`）时严禁裸用 `s[s.len() - N..]`，必须先对 `s.as_bytes()` 匹配 ASCII 字节再切片，并用中文/Emoji 策略组名回归单测兜底。

## 四、UI 视觉、文案纯洁性与实体验收底线
8. **注意力与层级克制**：
   - 正常态统一绿点 + 主白字，仅异常项上色，禁止满屏彩色边框；展开子面板「纯只读对照置顶、可操作格固定原位」；长文抽屉禁止卡片套卡片。
9. **零开发黑话泄露**：
   - UI 文案严禁出现 `手风琴`、`同源`、`T-058`、`monitoring_notice` 等开发沟通语或英文代码字段。
10. **实体验收零糊弄底线**：
    - 自动化浏览器/真机脚本返回任何 `null` / `false`（如选择器未命中）必须当场追查补测，严禁仅凭命令 `ok: true` 跳过宣称 `GO`；因 Windows UIPI 权限边界无法模拟点击管理员窗口的实操项，必须如实标明未测边界而非混称全测通过；
    - **发版后实机运行态验收目标版本硬门禁**（2026-12-06）：启动实机巡检前必须先核验运行中进程的 PE `FileVersion`、二进制 SHA-256 及当日启动日志 `FD Claude Guard vX.Y.Z 启动`，若本机尚未升级至目标版本必须立刻熔断等待升级，**严禁拿旧版运行进程以“内核一致”为由替代目标版本充数**；
    - **真机实测禁污染生产数据目录 + 额度窗口物理上界校验**（2026-12-06）：发版验收冒烟测试 `fd-quota-bridge.exe` 曾向生产 `%LOCALAPPDATA%\FDClaudeGuard\statusline-quota.json` 注入 mock JSON（`27.4% / 15.0%`、UTC 整点重置致 5h 倒计时显示 `20h21m`）且测后未清理，叠加读写链路未校验 `5h` 重置上界、UI 卡片藏匿来源标签，直接误导用户。**铁律**：真机冒烟必须隔离数据目录或测后实证还原零残留；所有额度解析与渲染必须校验物理窗口上界（5h 窗口重置不得超 `now + 5h15m`，7d 不得超 `now + 7d1h`）并显式标明「Claude」与本地来源。
    - **严禁未经明确指令推送远端与打发布 Tag**（2026-12-06）：用户仅指示“排查/修复”时，只允许在本地完成修改、门禁与本地打包验收；`git push` 与 `git tag` 触发云端正式 Release 属于不可逆对外发布动作，**必须获得用户明确“发布/推送上线”授权后方可执行**。

## 五、系统性根治与全自动红队收敛铁律
11. **严禁点状补丁，强制「单一原语全执行面收口 + 写读双向闭环 + 零记忆收敛至 `0 P0 + 0 P1`」**（2026-12-07）：
    - **铁律**：① Loading 与事件代际分离（`in-flight` 仅归 `try/finally`，全量状态写入统一受事件代际守卫）；② 凡抽安全原语必须全执行面同步收口（Rust + Sidecar + NSIS 钩子 + 静态门禁全量 `matchAll`，绝不留半截）；③ 凡改状态写入/新增参数强制追溯「写→读回」与所有调用方前置条件，安全校验严禁 Fail-Open（`.unwrap_or(true)` / 宽泛 `ends_with`）与次级回退反向覆盖主源；④ 过 4 条防手滑前检，每次修复后自动派全新零记忆红队复审，有 ≥1 项 P0/P1 就静默继续修，直到连续 1 轮实证 `0 P0 + 0 P1` 才准停手交付（流程见 [`pre-release-3pass-qa-prompt.md`](./prompts/pre-release-3pass-qa-prompt.md)）。
12. **产品策略必先拍板，发版必过全 6 道硬门禁**（2026-12-06）：
    - 涉及默认开关、留存期、安装限制等策略必须先获用户拍板；发版严格执行 `release-qa-gates` Gate 0 ~ Gate 5（含零干涉真机实测与产物 SHA-256/Manifest 校验）。
13. **外网心跳/上报事件驱动，禁短周期盲重试**（2026-12-06）：
    - 仅由「12 项自检全部通过」唯一事件驱动触发，失败即静默等下次通过，严禁固定间隔定时死循环重试。
14. **重要/安全修订版发版必带 `[重要]` 或 `[安全]` 标题标记**（2026-12-07）：
    - `WindowChrome.tsx` 顶栏 `✨ 新版本发布！！` 微标在同次版本号升级（如 `0.4.x -> 0.4.y`）时严格匹配 `notes` 中的 `(\[重要\]|\[安全\]|\[紧急\]|\[major\]|critical|security)`；凡用户要求发「重要更新」，`CHANGELOG.md` 标题与线上 `latest.json.notes` 必须显式包含 `[重要]`/`[安全]`，发版后实测线上 `latest.json` 命中正则为 `true` 才算交付完成。
