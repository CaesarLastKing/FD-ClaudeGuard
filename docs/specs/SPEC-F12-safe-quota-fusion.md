# SPEC-F12：Claude 5h/7d 额度「安全·准确·及时」三层零风控融合方案

> **关联需求表条目**：`F-12`（见 [feature-backlog.md](../active/feature-backlog.md)）  
> **当前阶段**：`代码已完·视觉与编译已验收（待用户确认是否跑全量测试）`  
> **最后更新**：2026-11-28（第 3 轮落地：F-12 全链路后端 + 账户审计 + 2+3 融合/迷你/折叠胶囊悬浮窗已全部落地验收）

---

## 1. 背景与核心目标（解决什么真实痛点）

- **现状痛点**：
  1. **不及时（时间戳优先级倒置）**：现有 `build_quota_summary`（[account_audit/mod.rs](../../src-tauri/src/account_audit/mod.rs#L2218-L2378)）存在两处硬编码顺序漏洞——① 只要存在历史手动 `cloud_probe` 快照，即使已过期数天也会直接返回，完全覆盖了刚刚更新的 Desktop `plan-usage-history.json` 或 CLI `~/.claude.json`；② CLI 与 Desktop 缓存之间也是写死优先 CLI，而非按采样时间择优。
  2. **缺少 Claude Code 秒级官方推送通道**：目前尚未接入 Claude Code（v2.1.80+）原生 `statusLine` 管道自动推送的 `rate_limits`（含 `five_hour` / `seven_day` 实时百分比与精确 `resets_at`）。
  3. **跨端过期校正存在误归零隐患**：现有代码在缓存超 5h 时，仅判断 CLI `.jsonl` 近 5h 为 0 轮就强行把 `5h` 校正为 `0%`；若用户**只用 Claude Desktop 聊天、没用 CLI**，刚聊完也会被误判为 `0%`。
  4. **界面感知滞后**：目前主要依赖手动切换/刷新账户审计页，缺少对本地额度文件的低开销 `mtime` 监听推送，也未直接展示精确重置倒计时（如 `2h 15m 后重置`）与清晰的数据来源标签。
- **最终目标**：
  - **绝对安全（零封号风险）**：**零后台外网轮询**、绝不解密 Chromium DPAPI Cookie、绝不复用 `sk-ant-oat01` 调 `/api/oauth/usage`、绝不落盘明文 `sessionKey`；所有写入 `~/.claude/settings.json` 的配置均受 **First-Write-Wins 首次基线快照 + 精准撤回** 保护。
  - **准确诚实**：多源官方真值按**同账号 + 最新时间戳**自动择优，过期窗口结合 **Desktop 日志活跃 + CLI `.jsonl` 活跃** 联判（杜绝误归零），且每一份数据都显式标注来源与采样时间。
  - **及时省心**：① Claude Code 用户通过官方 `statusLine` 桥接实现**每轮对话秒级同步**；② 纯 Desktop 用户通过监听 `plan-usage-history.json` 变动实现**落盘即刷新**；③ 主程序每 `20s` 仅做轻量 `stat(mtime/size)`（零外网、近乎零 CPU），一有变化立即推送到账户审计页。
- **核心使用场景**：
  - 场景 A：纯 Claude Desktop 订阅用户（Pro / Max），登录 Desktop 后日常聊天/使用 Cowork；
  - 场景 B：Claude Desktop + Claude Code 双修用户（共享同一账号 5h/7d 额度池）；
  - 场景 C：需要立刻强制核验当下精确余量或账号底牌时，用户手动点一次「云端核验」。

---

## 2. 已敲定的需求点与核心架构设计

### 2.1 三层零风控数据融合架构（核心设计）

```mermaid
flowchart TD
    S1["源 1：Claude Code statusLine 被动桥接<br/>%LOCALAPPDATA%/FDClaudeGuard/statusline-quota.json<br/>（秒级 · 官方 rate_limits）"]
    S2["源 2：Desktop 官方本地缓存<br/>%APPDATA%/Claude/plan-usage-history.json<br/>（低频 · 官方样本）"]
    S3["源 3：CLI 官方本地缓存<br/>~/.claude.json cachedUsageUtilization<br/>（中频 · 官方样本）"]
    S4["源 4：历史手动云端核验快照<br/>cloud_probe cache（仅手动触发）"]

    F1["同账号防串账过滤（orgPrefix8 / accountUuid 校验）<br/>+ 按 fetched_at_ms 时间戳择优取最新"]

    C1["跨端活跃联判校正器<br/>CLI ~/.claude/projects/*.jsonl + Desktop 会话 .jsonl<br/>+ Desktop 日志最后活跃时间"]

    UI["QuotaDisplaySummary 统一输出<br/>5h/7d 百分比 + 重置倒计时 + 溯源标签 + 过期诚实提示"]

    S1 --> F1
    S2 --> F1
    S3 --> F1
    S4 --> F1
    F1 --> C1
    C1 --> UI
```

### 2.2 逐项技术细节与开发任务清单

> 开发与验收过程中将原地逐项更新状态：`待确认` / `进行中` / `已完成`。

#### 阶段 1 · 多源时间戳择优与跨端防误归零（纯只读 · 零配置改动 · 优先落地）
- [ ] **T1.1 `QuotaCandidate` 统一抽象与时间戳择优**：
  - 将 `statusLine` 桥接快照、`plan-usage-history.json`、`~/.claude.json` `cachedUsageUtilization`、以及历史 `cloud_probe` 快照统一封装为 `QuotaCandidate { source, fetched_at_ms, org_prefix8, five_hour_pct, five_hour_resets_at, seven_day_pct, seven_day_resets_at, soft_locked }`。
  - 严格执行**同账号校验**（若某候选源带有 `org_prefix8` 且与当前活跃账号不符，直接剔除防串账），随后在剩余有效候选中**按 `fetched_at_ms` 降序取最新一条**（彻底解决“3 天前 `cloud_probe` 盖死 2 分钟前 Desktop 缓存”问题）。
  - 同时改进 `scan_desktop_plan_usage`（[local_scan.rs](../../src-tauri/src/account_audit/local_scan.rs#L1379)）：同步解析每条样本的 `org` 前缀（如有），过滤不属于当前活跃组织的旧号样本。
- [ ] **T1.2 Desktop 活跃时间戳采集 & 跨端联判防误归零**：
  - 在 `DesktopLogsSummary` 新增 `last_active_ms: Option<i64>`（扫描 `main.log` / `claude.ai-web.log` / `cowork_vm_node.log` 的最近有效日志时间戳与文件 `mtime`，结合当前 `Claude.exe` 是否运行）。
  - 修改 `build_quota_summary` 过期重置校正逻辑：
    - 若当前最新真值快照的 `5h` 已过 `five_hour_resets_at`（或 `now - fetched_at_ms > 5h`）：
      - **仅当** `cli_jsonl_5h_turns == 0` **且** `desktop_last_active_ms` 也在 5h 之前（或远早于 `resets_at`），才合理归零为 `0%`（标注「5h 窗口已重置 · 近 5h 无本地对话」）；
      - 若 **Desktop 近 5h 有活跃**（或 CLI 有轮次）但缓存尚未落盘刷新，则**不硬标 `0%`**，而是将 `five_hour_pct` 置为 `None`（前端展示 `待同步`）并给出悬停提示「原 5h 窗口已过重置点，检测到近期有活跃对话，待客户端刷新本地缓存或手动核验」。
    - `7d` 窗口采用同等诚实逻辑。
- [ ] **T1.3 DTO 扩展重置时间与明确数据溯源**：
  - `QuotaDisplaySummary`（前后端同步扩展，向后兼容 `#[serde(default)]`）：
    - 新增 `five_hour_resets_at: Option<String>`、`seven_day_resets_at: Option<String>`（ISO-8601 或剩余倒计时文案，如 `2h 18m 后重置`）；
    - 新增 `source_label: String`（如 `状态栏实时` / `桌面端缓存` / `CLI 缓存` / `手动核验` / `本地估算`）；
    - `DataSource` 枚举扩展 `StatusLineBridge`（序列化为 `"statusline_bridge"`），保留现有 4 枚举值完全兼容。

#### 阶段 2 · Claude Code `statusLine` 零依赖被动桥接（可选一键开启 · 100% 可逆）
- [ ] **T2.1 零外部依赖的纯原生桥接子命令（`fd-claude-guard.exe --statusline-bridge`）**：
  - 在 `src-tauri/src/main.rs` 最入口（**早于任何 Tauri / WebView / GUI 初始化**）拦截 `--statusline-bridge` 参数，走纯同步无窗 CLI 分支（毫秒级完成并 `std::process::exit(0)`）：
    1. 从 `stdin` 读取 Claude Code 推入的 JSON（限时/限长保护，最多 256KB，异常输入静默跳过绝不报错阻塞 Claude Code）；
    2. 仅提取脱敏白名单字段：`rate_limits.five_hour.{used_percentage, resets_at}`、`rate_limits.seven_day.{used_percentage, resets_at}`、`model.display_name`、`captured_at_ms`，**绝不落盘聊天文本、路径隐私或凭据**；
    3. 原子写入 `%LOCALAPPDATA%\FDClaudeGuard\statusline-quota.json`（临时文件 + rename，避免主程序读到半截 JSON）；
    4. **链式透传保护**：如果用户原本配置了自定义 `statusLine`（存放在单独的元数据文件 `statusline-chain.json` 中），将原始 `stdin` 完整管道转发给用户原命令并原样输出其 `stdout`；若用户原本无配置，则输出简洁单行状态（如 `5h 24% · 7d 12%`）或空输出，且任何子命令错误均静默吞掉保证 Claude Code 零卡顿。
- [ ] **T2.2 `~/.claude/settings.json` 无损安装 + First-Write-Wins 一键撤回**：
  - 提供纯函数 `patch_settings_json_statusline_bridge` 与 `unpatch_settings_json_statusline_bridge`：
    - 开启前先通过 `crate::rollback` 捕获 `original_claude_statusline` 首次基线（记录原 `statusLine` 字段的完整 JSON 原值或 `None`）；
    - 将用户原有 `statusLine` 命令记录到 `%LOCALAPPDATA%\FDClaudeGuard\statusline-chain.json` 实现无损透传，再将 `settings.json` 的 `statusLine` 指向当前 `fd-claude-guard.exe --statusline-bridge`；
    - 关闭或执行「清理与恢复 → 撤回 Claude 设置」时，精确恢复原 `statusLine` 字段（若原本没有则彻底移除），并清理链式元数据文件，做到 **100% 双向可逆**。
  - **路径迁移自愈**：若用户升级/重装改变了 `fd-claude-guard.exe` 所在路径，启动时检测到已开启桥接且路径失配时静默同步最新路径（或提示修复）。

#### 阶段 3 · 轻量本地文件变动监听 & 前端克制呈现
- [ ] **T3.1 零外网 `mtime` 轻量监视器（秒级同步）**：
  - 在后台现有守护循环中增加极轻量 `stat` 检查（每 `20s` 仅检查 `plan-usage-history.json`、`~/.claude.json`、`statusline-quota.json` 3 个文件的 `(mtime, size)`，**无变动时不读盘、不解析 JSON、零外网**）；
  - 任一文件发生变化且窗口未隐藏时，触发 `account_audit` 增量刷新并向前端推送事件，使「账户审计」页的 5h/7d 进度条与采样时间自动更新。
- [ ] **T3.2 前端「账户审计」额度区克制增强（遵守 UI v3.0 规范）**：
  - 保持现有双列进度条简洁布局（[AccountAuditPage.tsx](../../src/pages/AccountAuditPage.tsx#L1994-L2033)），不堆砌冗余卡片：
    - 卡片右上时间标签清晰显示来源 + 新鲜度（如 `状态栏 · 刚刚` / `桌面端 · 3分钟前` / `CLI · 12分钟前`）；
    - `5h 额度` / `7d 额度` 下方或悬停提示补齐**精确重置倒计时**（如 `2h 15m 后重置`）与「跨端活跃待同步」诚实提示；
    - 若本机检测到安装了 Claude Code CLI 且尚未开启 `statusLine` 实时桥接，在设置/审计页提供克制的一键开关（「开启 Claude Code 实时额度桥接 · 零请求可撤回」），未装 CLI 的纯 Desktop 用户不显示该开关以免打扰。

---

## 3. 明确不做与保护边界（Out-of-Scope / 严禁误伤）

- **严禁触碰的安全红线**：
  1. 严禁任何后台定时外网请求 Anthropic 接口（包括 `/api/oauth/usage` 与 `claude.ai/api/organizations/:id/usage`）；
  2. 严禁读取/解密 Windows Chromium DPAPI `Cookies` 或 `Local State`；
  3. 严禁读取或落盘 `.credentials.json` 中的 `accessToken` / `refreshToken` 或明文 `sessionKey`；
  4. 严禁本地 MITM 自签证书解密 HTTPS 或注入 `Claude.exe` 进程。
- **保护既有功能**：
  - 保留现有「手动输入 `sessionKey` 按需云端核验」作为用户主动兜底入口，不删减其功能，只修正其历史过期快照不再霸占最新本地缓存；
  - 保留现有 `ProfileContext` 路径参数化与 `profileId` 命名空间契约，绝不写死全局 `~/.claude` 路径；
  - 保留现有 `First-Write-Wins` 撤回体系，确保「一键撤回全部改动」可 100% 干净还原 `settings.json`。
- **本期不做**：
  - 本期不做 Manifest V3 浏览器伴侣扩展（分发/审核成本高且属 ToS 灰区，后续视纯 Web/Desktop 用户反馈再单独评估）。

---

## 4. 备选方案对比与已否决思路（优缺点强制对等）

| 方案 | 核心思路 | 优点 | 缺点 / 隐性代价 / 真实坑点 | 结论 |
| :--- | :--- | :--- | :--- | :---: |
| **本方案：纯本地三层融合（Desktop 缓存 + CLI 缓存 + `statusLine` 桥接 + `.jsonl`/日志联判）** | 零外网请求；多官方本地源按时间戳择优；Claude Code 用原生 `statusLine` 毫秒级落盘；后台 `20s` 轻量 `stat` 自动刷新。 | ① **绝对零封号风险**；<br>② **Claude Code 每轮对话秒级精确**；<br>③ **纯 Desktop 零配置开箱可用**；<br>④ 补齐跨端防误归零与倒计时。 | ① **纯 Desktop 聊天用户刷新节奏仍受限于 `plan-usage-history.json` 自身落盘频率**（可能滞后数分钟，且 Free 号为空）；<br>② `statusLine` 桥接需修改 `~/.claude/settings.json`（虽有链式透传和可逆撤回，但存在配置管理与卸载清理成本）；<br>③ 本地缓存文件属客户端内部格式，Anthropic 升级可能改字段导致临时失效。 | **`拟采用`** |
| **桥接脚本实现选型 A：`fd-claude-guard.exe --statusline-bridge`（原生 Rust 子命令）** | 在主程序 `main()` 最顶部拦截 CLI 参数，直接读 stdin 写 JSON 并透传原命令。 | ① **零外部依赖**（不要求用户装 `jq`/`node`/`bash`）；<br>② **无 PowerShell 黑窗闪烁与冷启动延迟**（`<10ms` 退出）；<br>③ 复用同一份 Rust 脱敏与原子写代码。 | ① 必须在 GUI/WebView 初始化前拦截参数，否则会误拉起应用窗口（需专门写 CLI 参数集成测试兜底）；<br>② 若用户移动绿色版目录或卸载软件，需同步更新/清理 `settings.json` 中的绝对路径。 | **`拟采用`** |
| **桥接脚本实现选型 B：PowerShell `.ps1` / `node` 脚本** | 在 `%LOCALAPPDATA%` 释放外部脚本，由 `settings.json` 调 `powershell -File ...` 或 `node ...`。 | 逻辑与主程序解耦，改脚本无需重编译主程序。 | ① Windows 下 PowerShell 冷启动 200~500ms 且易触发杀软/ExecutionPolicy 拦截与控制台闪窗；<br>② 调 `node` 依赖用户已安装 Node 且在 `PATH` 中，原生二进制版 Claude Code 用户可能没有 Node。 | **`已否决`** |
| **方案 C：Desktop 登录后后台每 15 分钟自动调 `/api/oauth/usage` 或 `/api/organizations/:id/usage`** | 自动读本机凭据或 Cookie，后台低频轮询官方接口。 | 无论用不用 CLI，每 15 分钟都能拿到最新值。 | ① Desktop Cookie 锁在 DPAPI，解密必被杀软报毒；<br>② 复用 CLI OAuth Token 属于明确条款红线，`/api/oauth/usage` 限流激进且无 `Retry-After`，存在真实封号风险。 | **`已否决`** |

---

## 5. 已拍板决策记录（2026-11-28 用户确认）

1. **`statusLine` 实时桥接开启方式 → 选项 A**：仅在账户审计 / 系统设置提供明确的一键开关（「开启 Claude Code 实时额度桥接 · 零请求可撤回」），由用户主动开启后再写入 `~/.claude/settings.json`（仅检测到已安装 CLI 时展示，纯 Desktop 用户零打扰）。
2. **悬浮窗 `HudCard` 同步重构展示额度 → 选项 B**：本期同步重新设计悬浮窗（v3.0 极简重构），坚持「该小的小、重要内容核心展示」，先出 1:1 单版单图效果图经用户认可后再落地开发。

### 阶段 4 · 桌面悬浮窗 `HudCard` v3.0 极简重构（待效果图确认后落地）
- [ ] **T4.1 视觉对齐 UI v3.0**：全面采用 `FD-Fine`（`400/500`）纤细字阶与最新 `theme.css` 双主题色板，淘汰旧版粗重 `600/700` 字重与独立厚灰块。
- [ ] **T4.2 核心焦点重排（重要内容核心展示）**：
  - 顶栏收薄至 `38px`，保留原 5 图标纯图标控制组；
  - **核心区 A（出口节点）**：精简 `28×28` 地区徽标 + 节点名 + 出口 IP + 右侧信号条延迟；
  - **核心区 B（5h / 7d 实时额度主卡片）**：主展示 5h/7d 双列进度条、百分比、精确重置倒计时与来源新鲜度（如 `桌面端 · 2m前` / `状态栏 · 刚刚`），点击直达账户审计页。
- [ ] **T4.3 次要信息极简收拢（该小的小）**：
  - 原 3 个独立灰框 `日志 / 流量 / 进程` 收拢为 1 条 `28px` 高一体化微状态带（静默正常、高亮异常/Kill-Hold 蓝态，保留独立点击跳转与原 `data-testid`）；
  - 去掉正常态冗余的 2 条长动态流（仅异常/熔断态浮现 1 条高优告警条），底部收敛为纤巧 `30px` 行动入口。
  - 折叠态保留「顶栏 + 节点单行 + 迷你 5h/7d 额度条」，极小体积兼顾核心监控。

---

## 6. 影响面、数据契约与验收标准

- **涉及模块 / 文件**：
  - Rust 后端：
    - [src-tauri/src/main.rs](../../src-tauri/src/main.rs)（入口拦截 `--statusline-bridge` 无窗 CLI 分支）
    - [src-tauri/src/account_audit/local_scan.rs](../../src-tauri/src/account_audit/local_scan.rs)（`statusline-quota.json` 读取、`plan-usage-history.json` 组织过滤、`DesktopLogsSummary.last_active_ms`）
    - [src-tauri/src/account_audit/mod.rs](../../src-tauri/src/account_audit/mod.rs)（`QuotaCandidate` 多源时间戳择优、跨端防误归零、`settings.json` `statusLine` 无损 patch/unpatch）
    - [src-tauri/src/account_audit/disambiguate.rs](../../src-tauri/src/account_audit/disambiguate.rs)（新增 `DataSource::StatusLineBridge`）
    - [src-tauri/src/rollback/mod.rs](../../src-tauri/src/rollback/mod.rs)（扩展 `original_claude_statusline` 首次基线快照与撤回）
    - [src-tauri/src/lib.rs](../../src-tauri/src/lib.rs)（新增 IPC 命令：`enable/disable_statusline_quota_bridge`、`20s` 轻量 `mtime` 监听推送）
  - TypeScript 前端：
    - [src/types/guard.ts](../../src/types/guard.ts)（扩展 `AuditDataSource` 与 `QuotaDisplaySummary` 可选字段）
    - [src/lib/ipc.ts](../../src/lib/ipc.ts)（同步 IPC 封装与浏览器预览 Mock）
    - [src/pages/AccountAuditPage.tsx](../../src/pages/AccountAuditPage.tsx)（来源标签、重置倒计时展示、Claude Code 桥接开关）
- **向后兼容与可撤回性**：
  - 所有新增 JSON 字段均加 `#[serde(default)]`，老版本缓存与历史档案 100% 兼容反序列化；
  - `settings.json` 写入前强制记录 First-Write-Wins 基线，支持在「系统设置 → 清理与恢复」或开关处一键 100% 还原原 `statusLine`（含用户原本无 `statusLine` 时彻底删除该键）。
- **验收判据（Done 的定义）**：
  1. **多源择优回归单测**：`cloud_probe`（3 天前）与 `plan-usage-history.json`（2 分钟前）并存时，优先展示 2 分钟前的 Desktop 数据；`statusline-quota.json`（10 秒前）更新后，立刻胜出成为主值；不同 `orgPrefix8` 样本被严格隔离不串账。
  2. **跨端防误归零回归单测**：旧缓存超 5h + CLI `.jsonl` 为 0 轮 + Desktop 日志 10 分钟前活跃 → 必须显示 `None`（「待同步」提示），严禁误归零为 `0%`；仅当双端近 5h 均无活跃时才归零为 `0%`。
  3. **真机双向闭环实测（Gate 2）**：
     - 初始态（无 `statusLine` / 有自定义 `statusLine` 两种场景）→ 一键开启桥接 → 模拟 stdin JSON 喂给 `fd-claude-guard.exe --statusline-bridge` 验证 `<50ms` 无窗退出、正确落盘且原 `statusLine` 输出完整透传 → 主程序 `20s` 内自动更新界面 → 一键关闭/撤回验证 `settings.json` 100% 干净还原。
  4. **双主题 UI 与零报错门禁**：浅/暗双主题截图核查来源标签、重置倒计时与开关排版无折行错位，全量前后端单测 0 警告。

---

## 7. 讨论增量日志

- **2026-11-28（轮次 1）**：完成 Claude 额度安全方案全谱系调研，结合现有 `FDtools` 已实现的 `plan-usage-history.json` 与 `~/.claude.json` 源码，发现两处准确度/及时性缺陷（历史 `cloud_probe` 盖死新缓存、纯 Desktop 聊天时按 CLI 0 轮误归零），确立「纯本地三层零风控融合 + 原生 `--statusline-bridge` 零依赖桥接」设计方案并落盘本 Spec。
- **2026-11-28（轮次 2）**：用户拍板 `1-A`（明确手动开关开启 `statusLine` 桥接）与 `2-B`（悬浮窗重新设计：简洁、该小的小、重要内容核心展示并接入 5h/7d 额度）；按视觉交付规范先出 1:1 单版单图悬浮窗效果图待审阅确认。
